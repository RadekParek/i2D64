//! Scheduling hints for maximum throughput: pin the calling thread to the
//! fastest CPU cluster and try to raise its priority. The guest emulation is
//! latency-bound; under thermal or load pressure the scheduler otherwise
//! parks emulation threads on efficiency cores and the frame rate halves.
//!
//! This changes *where* threads run, never *what* they do - no locking,
//! ordering, or guest-visible semantics are affected.

#[cfg(any(target_os = "android", target_os = "linux"))]
pub fn pin_current_thread_to_fastest_cores() {
    // Read each core's advertised max frequency; the fastest cluster is
    // every core within 90% of the highest value (handles 1+3+4 layouts).
    let mut max_freq = 0u64;
    let mut freqs: Vec<(usize, u64)> = Vec::new();
    for cpu in 0..128usize {
        let path = format!("/sys/devices/system/cpu/cpu{cpu}/cpufreq/cpuinfo_max_freq");
        if let Ok(txt) = std::fs::read_to_string(&path) {
            let f: u64 = txt.trim().parse().unwrap_or(0);
            freqs.push((cpu, f));
            max_freq = max_freq.max(f);
        }
    }
    let mut mask = [0u64; 16]; // 1024 CPUs
    if max_freq > 0 {
        for (cpu, f) in &freqs {
            if *f * 10 >= max_freq * 9 {
                mask[cpu / 64] |= 1u64 << (cpu % 64);
            }
        }
    }
    if mask.iter().all(|w| *w == 0) {
        // Unknown topology - leave the scheduler alone.
        return;
    }
    #[allow(non_camel_case_types)]
    type pid_t = i32;
    extern "C" {
        fn sched_setaffinity(pid: pid_t, cpusetsize: usize, mask: *const u64) -> i32;
        fn setpriority(which: i32, who: pid_t, prio: i32) -> i32;
    }
    const PRIO_PROCESS: i32 = 0;
    unsafe {
        sched_setaffinity(0, 128, mask.as_ptr());
        // Raising priority needs privilege on some builds; failure is fine.
        setpriority(PRIO_PROCESS, 0, -10);
    }
}

#[cfg(not(any(target_os = "android", target_os = "linux")))]
pub fn pin_current_thread_to_fastest_cores() {}
