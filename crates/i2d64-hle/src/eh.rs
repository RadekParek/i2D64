//! Real C++ exception forwarding.
//!
//! Guest `throw`/`catch` pairs are guest-internal control flow: the guest's
//! own `__cxa_throw` lands in our HLE (it is an imported symbol), and the
//! old handler stopped the whole session - so EVERY game that recovers from
//! a parse error with a C++ exception died at the first `throw`. The fix is
//! to use the host's real libc++abi: guest frames are native ARM64 frames
//! with real DWARF, so once each image's `__eh_frame` is registered with
//! the unwinder the host machinery can walk guest frames and land in the
//! guest's own `catch` blocks. When the host pieces are unavailable we keep
//! the old fatal behavior - never worse than before.

use std::sync::OnceLock;

/// Signatures of the libc++abi entry points we forward to.
pub struct HostEh {
    pub allocate_exception: unsafe extern "C" fn(u64) -> *mut u8,
    pub free_exception: unsafe extern "C" fn(*mut u8),
    pub throw: unsafe extern "C" fn(*mut u8, *mut u8, usize),
    pub begin_catch: unsafe extern "C" fn(*mut u8) -> *mut u8,
    pub end_catch: unsafe extern "C" fn(),
    pub rethrow: unsafe extern "C" fn(),
    pub current_exception: unsafe extern "C" fn() -> *mut u8,
    pub get_exception_ptr: unsafe extern "C" fn(*mut u8) -> *mut u8,
    /// `__gxx_personality_v0` - the C++ unwinder's personality routine;
    /// without it landing pads can never match.
    pub personality: unsafe extern "C" fn(i32, i32, u64, *mut u8, *mut u8) -> i32,
    /// GCC-compat eh_frame registration (whole blob per call).
    pub register_frame: Option<unsafe extern "C" fn(*const u8)>,
}

static HOST_EH: OnceLock<Option<HostEh>> = OnceLock::new();

/// Resolve the host EH machinery once (RTLD_DEFAULT first, then the NDK
/// C++ runtime explicitly). `None` = keep the legacy fatal behavior.
pub fn host_eh() -> Option<&'static HostEh> {
    HOST_EH.get_or_init(|| unsafe { resolve() }).as_ref()
}

unsafe fn resolve() -> Option<HostEh> {
    extern "C" {
        fn dlopen(path: *const core::ffi::c_char, flags: i32) -> *mut core::ffi::c_void;
        fn dlsym(handle: *mut core::ffi::c_void, sym: *const core::ffi::c_char)
            -> *mut core::ffi::c_void;
    }
    const RTLD_NOW: i32 = 2;
    const RTLD_DEFAULT: *mut core::ffi::c_void = 0 as *mut core::ffi::c_void;

    let mut lookup = |name: &str| -> *mut core::ffi::c_void {
        let cname = std::ffi::CString::new(name).ok();
        let Some(cname) = cname else {
            return std::ptr::null_mut();
        };
        let p = dlsym(RTLD_DEFAULT, cname.as_ptr());
        if !p.is_null() {
            return p;
        }
        for lib in ["libc++_shared.so", "libc++abi.so", "libc++.so"] {
            if let Ok(clib) = std::ffi::CString::new(lib) {
                let h = dlopen(clib.as_ptr(), RTLD_NOW);
                if !h.is_null() {
                    let p = dlsym(h, cname.as_ptr());
                    if !p.is_null() {
                        return p;
                    }
                }
            }
        }
        std::ptr::null_mut()
    };

    let sym = |name: &str| -> usize { lookup(name) as usize };

    let eh = HostEh {
        allocate_exception: std::mem::transmute(sym("__cxa_allocate_exception")),
        free_exception: std::mem::transmute(sym("__cxa_free_exception")),
        throw: std::mem::transmute(sym("__cxa_throw")),
        begin_catch: std::mem::transmute(sym("__cxa_begin_catch")),
        end_catch: std::mem::transmute(sym("__cxa_end_catch")),
        rethrow: std::mem::transmute(sym("__cxa_rethrow")),
        current_exception: std::mem::transmute(sym("__cxa_current_exception")),
        get_exception_ptr: std::mem::transmute(sym("__cxa_get_exception_ptr")),
        personality: std::mem::transmute(sym("__gxx_personality_v0")),
        register_frame: if sym("__register_frame") != 0 {
            Some(std::mem::transmute(sym("__register_frame")))
        } else {
            None
        },
    };
    // Critical set: throw + personality + the catch pair. Without these we
    // cannot promise anything and the old fatal path is strictly safer.
    if (eh.throw as usize) == 0
        || (eh.personality as usize) == 0
        || (eh.begin_catch as usize) == 0
        || (eh.allocate_exception as usize) == 0
    {
        i2d64_log::log_warn!(
            "EH forwarding unavailable (host libc++abi not found); guest C++ exceptions stay fatal"
        );
        return None;
    }
    i2d64_log::log_info!(
        "EH forwarding active: guest C++ exceptions unwind to guest catch blocks (frame registration: {})",
        if eh.register_frame.is_some() { "yes" } else { "no" }
    );
    Some(eh)
}

/// Register a guest image's `__eh_frame` blob with the host unwinder so its
/// frames can be walked during exception unwinding.
///
/// `eh_frame_size` is the Mach-O section size. GCC's `__register_frame`
/// parses CIE/FDE entries until a zero-length terminator, but Mach-O
/// `__eh_frame` sections are NOT required to carry one - when the parser
/// runs past the section it registers bogus FDEs built from whatever
/// bytes follow, and unwinding then "lands" in heap garbage (ABSW2's
/// JSON ParseError jumped to unmapped memory exactly this way). We
/// therefore register a private COPY of the section with an 8-byte zero
/// terminator appended; the copy is leaked because the unwinder may
/// consult it for the process lifetime.
pub fn register_eh_frame(eh_frame_runtime_addr: u64, eh_frame_size: u64) {
    if eh_frame_runtime_addr < 0x10000
        || eh_frame_size == 0
        || eh_frame_size > 64 * 1024 * 1024
    {
        return;
    }
    if let Some(eh) = host_eh() {
        if let Some(reg) = eh.register_frame {
            let size = eh_frame_size as usize;
            let mut blob: Vec<u8> = Vec::with_capacity(size + 8);
            // SAFETY: guest memory is identity-mapped host memory and the
            // loader mapped this section readable; the size is the section
            // header's own `size`, sanity-capped above.
            blob.extend_from_slice(unsafe {
                std::slice::from_raw_parts(eh_frame_runtime_addr as *const u8, size)
            });
            // The zero-length terminator entry the section may lack.
            blob.extend_from_slice(&[0u8; 8]);
            let blob: &'static [u8] = Box::leak(blob.into_boxed_slice());
            unsafe { reg(blob.as_ptr()) };
        }
    }
}
