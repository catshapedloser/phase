// std/time.ph: Safe monotonic clock and sleep helpers (0 unsafe, 0 extern "C", 0 raw pointers).
// Reuses the compiler `now_ns()` builtin and delegates sleep to std/core/env_rt.ph.

use std::core::env_rt::{
  rt_monotonic_ns,
  rt_realtime_sec_nsec,
  rt_wall_time_sec,
  rt_sleep_us,
  rt_localtime_fields,
  rt_strftime_local
};

// Returns a monotonic timestamp in nanoseconds using the compiler builtin.
pub fn monotonic_ns() -> i64 {
  now_ns() as i64
}

// Returns CLOCK_MONOTONIC timestamp in nanoseconds via POSIX clock_gettime, or -1 on error.
pub fn clock_monotonic_ns() -> i64 {
  rt_monotonic_ns()
}

// Writes CLOCK_REALTIME (sec, nsec) into out[0..2]. Returns 0 on success, -1 on error.
pub fn clock_realtime_sec_nsec(out: &mut [i64]) -> i32 {
  rt_realtime_sec_nsec(out)
}

// Returns current Unix epoch timestamp in seconds, or -1 on error.
pub fn wall_time_sec() -> i64 {
  rt_wall_time_sec()
}

// Sleeps for at least `us` microseconds. Returns 0 on success, -1 on error.
pub fn sleep_us(us: u32) -> i32 {
  rt_sleep_us(us)
}

// Sleeps for at least `ms` milliseconds (clamped at u32::MAX microseconds).
pub fn sleep_ms(ms: u32) -> i32 {
  if ms > 4294967u32 {
    return -1i32
  }
  rt_sleep_us(ms * 1000u32)
}

// Breaks `epoch_sec` into 9 local calendar fields via localtime_r.
pub fn localtime_fields(epoch_sec: i64, out_fields: &mut [i32]) -> i32 {
  rt_localtime_fields(epoch_sec, out_fields)
}

// Formats `epoch_sec` in local timezone via strftime. Returns byte count or -1.
pub fn strftime_local(epoch_sec: i64, fmt: &[u8], out: &mut [u8]) -> i64 {
  rt_strftime_local(epoch_sec, fmt, out)
}
