/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
//! Guest pointer types.
//!
//! Guest code runs natively in this process, so a guest pointer *is* a
//! host pointer. The types exist to stop host code from mixing guest and
//! host pointers up, and to mirror touchHLE's `ConstPtr`/`MutPtr` API
//! with a 64-bit address type.
//!
//! Reads and writes through these pointers are `unsafe`: validating
//! every access against the memory map would defeat the point of native
//! execution. A bad guest pointer faults the host process, and the crash
//! handler turns that into a crash report (see `i2d64-log`). Host code
//! that walks untrusted guest structures should prefer the bounded
//! helpers in this module ([read_c_string] and friends).

use std::ffi::c_void;
use std::marker::PhantomData;

/// Equivalent of `usize` for guest memory.
pub type GuestUSize = u64;
/// Equivalent of `isize` for guest memory.
pub type GuestISize = i64;

/// [std::mem::size_of], but returning a [GuestUSize].
pub const fn guest_size_of<T: Sized>() -> GuestUSize {
    std::mem::size_of::<T>() as GuestUSize
}

/// Pointer type for guest memory. `MUT` distinguishes const from mut,
/// like touchHLE; prefer the [ConstPtr]/[MutPtr] aliases.
#[repr(transparent)]
pub struct Ptr<T, const MUT: bool>(GuestUSize, PhantomData<T>);

impl<T, const MUT: bool> Clone for Ptr<T, MUT> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<T, const MUT: bool> Copy for Ptr<T, MUT> {}
impl<T, const MUT: bool> PartialEq for Ptr<T, MUT> {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}
impl<T, const MUT: bool> Eq for Ptr<T, MUT> {}
impl<T, const MUT: bool> std::hash::Hash for Ptr<T, MUT> {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}
impl<T, const MUT: bool> PartialOrd for Ptr<T, MUT> {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl<T, const MUT: bool> Ord for Ptr<T, MUT> {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.0.cmp(&other.0)
    }
}
impl<T, const MUT: bool> Default for Ptr<T, MUT> {
    fn default() -> Self {
        Self::null()
    }
}
impl<T, const MUT: bool> std::fmt::Debug for Ptr<T, MUT> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.is_null() {
            write!(f, "(null)")
        } else {
            write!(f, "{:#x}", self.0)
        }
    }
}
impl<T, const MUT: bool> std::fmt::Pointer for Ptr<T, MUT> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:#x}", self.0)
    }
}

/// Constant guest pointer (like C's `const T *`).
pub type ConstPtr<T> = Ptr<T, false>;
/// Mutable guest pointer (like C's `T *`).
pub type MutPtr<T> = Ptr<T, true>;
/// Constant guest pointer-to-void (like C's `const void *`).
pub type ConstVoidPtr = ConstPtr<c_void>;
/// Mutable guest pointer-to-void (like C's `void *`).
pub type MutVoidPtr = MutPtr<c_void>;

impl<T, const MUT: bool> Ptr<T, MUT> {
    pub const fn null() -> Self {
        Ptr(0, PhantomData)
    }

    pub fn to_bits(self) -> GuestUSize {
        self.0
    }

    pub const fn from_bits(bits: GuestUSize) -> Self {
        Ptr(bits, PhantomData)
    }

    pub fn cast<U>(self) -> Ptr<U, MUT> {
        Ptr::<U, MUT>::from_bits(self.to_bits())
    }

    pub fn cast_void(self) -> Ptr<c_void, MUT> {
        self.cast()
    }

    pub fn is_null(self) -> bool {
        self.to_bits() == 0
    }

    /// Byte offset from this pointer (C pointer arithmetic).
    pub fn byte_offset(self, offset: GuestISize) -> Self {
        Ptr::from_bits((self.0 as GuestISize).wrapping_add(offset) as GuestUSize)
    }

    /// Pointer to the element `count` elements ahead.
    #[allow(clippy::should_implement_trait)] // pre-existing name, hot call sites
    pub fn add(self, count: GuestUSize) -> Self {
        self.byte_offset((count as GuestISize).wrapping_mul(std::mem::size_of::<T>() as GuestISize))
    }

    /// The raw host pointer. Only sound for mapped guest memory.
    ///
    /// # Safety
    /// The caller must ensure the address is valid mapped guest memory
    /// for the whole use of the returned pointer.
    pub unsafe fn as_host_ptr(self) -> *const T {
        self.0 as *const T
    }

    /// The raw host pointer, mutable. See [Ptr::as_host_ptr].
    ///
    /// # Safety
    /// Same requirements as [Ptr::as_host_ptr], plus exclusivity.
    pub unsafe fn as_host_mut_ptr(self) -> *mut T {
        self.0 as *mut T
    }
}

impl<T> ConstPtr<T> {
    pub fn cast_mut(self) -> MutPtr<T> {
        Ptr::from_bits(self.to_bits())
    }

    /// Read a `T` at this address.
    ///
    /// # Safety
    /// The address must point to a valid, mapped `T` for the read.
    pub unsafe fn read(self) -> T
    where
        T: Copy,
    {
        // SAFETY: caller guarantees a valid mapped `T` (see above).
        unsafe { std::ptr::read_unaligned(self.as_host_ptr()) }
    }
}

impl<T> MutPtr<T> {
    pub fn cast_const(self) -> ConstPtr<T> {
        Ptr::from_bits(self.to_bits())
    }

    /// Read a `T` at this address. See [ConstPtr::read].
    ///
    /// # Safety
    /// The address must point to a valid, mapped `T` for the read.
    pub unsafe fn read(self) -> T
    where
        T: Copy,
    {
        // SAFETY: caller guarantees a valid mapped `T` (see above).
        unsafe { std::ptr::read_unaligned(self.as_host_ptr()) }
    }

    /// Write a `T` at this address.
    ///
    /// # Safety
    /// The address must point to writable mapped memory holding a `T`.
    pub unsafe fn write(self, value: T)
    where
        T: Copy,
    {
        // SAFETY: caller guarantees writable mapped memory (see above).
        unsafe { std::ptr::write_unaligned(self.as_host_mut_ptr(), value) }
    }
}

/// Round `value` down to a multiple of `align` (a power of two).
pub const fn align_down(value: GuestUSize, align: GuestUSize) -> GuestUSize {
    value & !(align - 1)
}

/// Round `value` up to a multiple of `align` (a power of two).
pub const fn align_up(value: GuestUSize, align: GuestUSize) -> GuestUSize {
    (value + align - 1) & !(align - 1)
}

/// Check whether a 64-bit guest pointer is a plausible user-space address
/// (non-null, `>= 0x1000`, canonical 48-bit VA with optional Android `0xb4` TBI tag).
#[inline]
pub const fn is_valid_guest_ptr(addr: GuestUSize) -> bool {
    let top = addr >> 56;
    let untagged = addr & 0x00ff_ffff_ffff_ffff;
    (top == 0 || top == 0xb4) && untagged >= 0x1000 && untagged < (1u64 << 48)
}

/// Read a NUL-terminated byte string from guest memory, at most `max`
/// bytes. Returns `None` on a null pointer; an unterminated string is
/// truncated at `max` (callers treat that as "too long", like `strnlen`).
///
/// # Safety
/// The pointer must be valid mapped guest memory for `max` bytes, or
/// the string must terminate before the end of its mapping.
pub unsafe fn read_c_string(ptr: ConstVoidPtr, max: usize) -> Option<Vec<u8>> {
    if !is_valid_guest_ptr(ptr.to_bits()) || max == 0 {
        return None;
    }
    // SAFETY: caller guarantees the mapping (see above). The scan stops
    // at the first NUL, so a well-formed C string never reads past it.
    let bytes = unsafe { std::slice::from_raw_parts(ptr.as_host_ptr() as *const u8, max) };
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    Some(bytes[..end].to_vec())
}

/// Read a NUL-terminated UTF-8 string from guest memory, lossy.
///
/// # Safety
/// Same requirements as [read_c_string].
pub unsafe fn read_string(ptr: ConstVoidPtr, max: usize) -> Option<String> {
    // SAFETY: forwarded from the caller, see read_c_string.
    unsafe { read_c_string(ptr, max) }.map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
}

/// Write `bytes` plus a NUL terminator at `dst`.
///
/// # Safety
/// `dst` must point to writable guest memory with room for
/// `bytes.len() + 1` bytes.
pub unsafe fn write_c_string(dst: MutVoidPtr, bytes: &[u8]) -> bool {
    if !is_valid_guest_ptr(dst.to_bits()) {
        return false;
    }
    // SAFETY: caller guarantees the destination is large enough.
    unsafe {
        let out = std::slice::from_raw_parts_mut(dst.as_host_mut_ptr() as *mut u8, bytes.len() + 1);
        out[..bytes.len()].copy_from_slice(bytes);
        out[bytes.len()] = 0;
    }
    true
}

/// Maximum C string length we will read from guest memory without being
/// asked for more. Bounds damage from a guest bug feeding us garbage.
pub const MAX_C_STRING: usize = 1 << 20;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pointer_arithmetic() {
        let base: MutPtr<u32> = MutPtr::from_bits(0x1000);
        assert_eq!(base.add(3).to_bits(), 0x1000 + 12);
        assert_eq!(base.byte_offset(-8).to_bits(), 0x1000 - 8);
        assert!(MutPtr::<u32>::null().is_null());
        assert_eq!(base.cast::<u8>().to_bits(), 0x1000);
    }

    #[test]
    fn read_write_through_host_memory() {
        let mut backing = [0u32; 4];
        let ptr: MutPtr<u32> = MutPtr::from_bits(backing.as_mut_ptr() as usize as GuestUSize);
        // SAFETY: ptr points into `backing`, which outlives these calls.
        unsafe {
            ptr.write(0xdeadbeef);
            assert_eq!(ptr.read(), 0xdeadbeef);
            assert_eq!(backing[0], 0xdeadbeef);
            ptr.add(2).write(7);
        }
        assert_eq!(backing[2], 7);
    }

    #[test]
    fn c_string_round_trip() {
        let mut backing = [0u8; 32];
        let ptr: MutPtr<u8> = MutPtr::from_bits(backing.as_mut_ptr() as usize as GuestUSize);
        // SAFETY: backing is 32 writable bytes.
        unsafe {
            assert!(write_c_string(ptr.cast_void(), b"hello"));
            assert_eq!(
                read_c_string(ptr.cast_const().cast_void(), 32).unwrap(),
                b"hello"
            );
            assert_eq!(
                read_string(ptr.cast_const().cast_void(), 32).unwrap(),
                "hello"
            );
            assert!(read_c_string(ConstVoidPtr::null(), 32).is_none());
        }
    }

    #[test]
    fn align_helpers() {
        assert_eq!(align_up(0x1001, 0x4000), 0x4000);
        assert_eq!(align_up(0x4000, 0x4000), 0x4000);
        assert_eq!(align_down(0x4fff, 0x4000), 0x4000);
    }
}
