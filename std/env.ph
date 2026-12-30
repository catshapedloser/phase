// std/env.ph: Safe environment variable helpers (0 unsafe, 0 extern "C", 0 raw pointers).
// Delegates OS boundary calls to audited adapters in std/core/env_rt.ph.

use std::core::env_rt::{
  rt_env_is_nonempty,
  rt_env_is_nonempty_bytes,
  rt_env_get_bytes,
  rt_env_get_bytes_key,
  rt_env_set,
  rt_env_set_bytes,
  rt_env_unset,
  rt_strerror_bytes,
  rt_user_name_by_uid,
  rt_group_name_by_gid,
  rt_csprng_fill_len,
  rt_sysctl_byname_bytes,
  rt_mach_vm_stats64,
  rt_cpu_ticks_sample,
  rt_sysctl_mib_bytes,
  rt_loadavg_f64,
  rt_mach_timebase,
  rt_hostname_bytes,
  rt_unix_time_secs,
  rt_sleep_ns,
  rt_macos_drop_bootstrap_port
};

// Returns true iff the variable `name` exists and has a non-empty value.
pub fn env_is_nonempty(name: str) -> bool {
  rt_env_is_nonempty(name)
}

// Returns true iff the byte-slice variable `name` exists and has a non-empty value.
pub fn env_is_nonempty_bytes(name: &[u8]) -> bool {
  rt_env_is_nonempty_bytes(name)
}

// Copies the value of environment variable `name` into `out` (up to `out.len()` bytes).
// Returns -1 if unset or invalid name; otherwise returns the copied byte count.
pub fn env_get_bytes(name: str, out: &mut [u8]) -> i64 {
  rt_env_get_bytes(name, out)
}

// Copies the value of byte-slice variable `name` into `out` (up to `out.len()` bytes).
// Returns -1 if unset or invalid name; otherwise returns the copied byte count.
pub fn env_get_bytes_key(name: &[u8], out: &mut [u8]) -> i64 {
  rt_env_get_bytes_key(name, out)
}

fn parse_i64_strict_prefix(buf: &[u8], len: usize, default_val: i64) -> i64 {
  let mut i: usize = 0usize
  while i < len && (buf[i] == 32u8 || buf[i] == 9u8) {
    i = i + 1usize
  }
  if i >= len {
    return default_val
  }
  let mut neg: bool = false
  if buf[i] == 45u8 {
    neg = true
    i = i + 1usize
  } else if buf[i] == 43u8 {
    i = i + 1usize
  }
  if i >= len || buf[i] < 48u8 || buf[i] > 57u8 {
    return default_val
  }
  let mut acc: u64 = 0u64
  let limit: u64 = if neg { 9223372036854775808u64 } else { 9223372036854775807u64 }
  while i < len && buf[i] >= 48u8 && buf[i] <= 57u8 {
    let d: u64 = (buf[i] - 48u8) as u64
    if acc > (limit - d) / 10u64 {
      return default_val
    }
    acc = acc * 10u64 + d
    i = i + 1usize
  }
  if neg {
    if acc == 9223372036854775808u64 {
      return -9223372036854775807i64 - 1i64
    }
    return -(acc as i64)
  }
  acc as i64
}

// Reads environment variable `name` as a signed 64-bit decimal integer.
// Returns `default_val` if unset, empty, malformed, or overflowing i64.
pub fn env_get_i64(name: str, default_val: i64) -> i64 {
  let mut buf = tensor<u8>[64usize](0u8)
  let n: i64 = rt_env_get_bytes(name, buf.as_flat_mut())
  if n <= 0i64 {
    return default_val
  }
  parse_i64_strict_prefix(buf.as_flat(), n as usize, default_val)
}

// Reads byte-slice environment variable `name` as a signed 64-bit decimal integer.
// Returns `default_val` if unset, empty, malformed, or overflowing i64.
pub fn env_get_i64_bytes(name: &[u8], default_val: i64) -> i64 {
  let mut buf = tensor<u8>[64usize](0u8)
  let n: i64 = rt_env_get_bytes_key(name, buf.as_flat_mut())
  if n <= 0i64 {
    return default_val
  }
  parse_i64_strict_prefix(buf.as_flat(), n as usize, default_val)
}

// Sets environment variable `name` = `val` (overwriting if present).
// Returns 0 on success, -1 on invalid input or OS error.
pub fn env_set(name: str, val: str) -> i32 {
  rt_env_set(name, val)
}

// Sets environment variable from byte slices (overwriting if present).
// Returns 0 on success, -1 on invalid input or OS error.
pub fn env_set_bytes(name: &[u8], val: &[u8]) -> i32 {
  rt_env_set_bytes(name, val)
}

// Removes environment variable `name`. Returns 0 on success, -1 on error.
pub fn env_unset(name: str) -> i32 {
  rt_env_unset(name)
}

// Copies POSIX strerror(errnum) into `out`. Returns byte len (>= 0), -2 if too small, or -1 on error.
pub fn strerror_bytes(errnum: i32, out: &mut [u8]) -> i64 {
  rt_strerror_bytes(errnum, out)
}

// Looks up username for `uid` via getpwuid(3). Returns byte len (> 0), -1 if missing, -2 if too small.
pub fn user_name_by_uid(uid: u32, out: &mut [u8]) -> i64 {
  rt_user_name_by_uid(uid, out)
}

// Looks up group name for `gid` via getgrgid(3). Returns byte len (> 0), -1 if missing, -2 if too small.
pub fn group_name_by_gid(gid: u32, out: &mut [u8]) -> i64 {
  rt_group_name_by_gid(gid, out)
}

// Fills the first `len` bytes of `out` with CSPRNG bytes via arc4random_buf.
pub fn csprng_fill_len(out: &mut [u8], len: usize) -> i32 {
  rt_csprng_fill_len(out, len)
}

// Queries macOS sysctlbyname(name, out, &len, NULL, 0). Returns byte count (>= 0) or -1/-2 on error.
pub fn sysctl_byname_bytes(name: &[u8], out: &mut [u8]) -> i64 {
  rt_sysctl_byname_bytes(name, out)
}

// Reads macOS HOST_VM_INFO64 statistics into `out_buf` (>= 160 bytes). Returns u32 word count or -1.
pub fn mach_vm_stats64(out_buf: &mut [u8]) -> i32 {
  rt_mach_vm_stats64(out_buf)
}

pub fn cpu_ticks_sample(out_ticks: &mut [u32]) -> i32 {
  rt_cpu_ticks_sample(out_ticks)
}

pub fn sysctl_mib_bytes(mib: &[i32], out: &mut [u8]) -> i64 {
  rt_sysctl_mib_bytes(mib, out)
}

pub fn loadavg_f64(out: &mut [f64]) -> i32 {
  rt_loadavg_f64(out)
}

pub fn mach_timebase(out: &mut [u32]) -> i32 {
  rt_mach_timebase(out)
}

pub fn hostname_bytes(out: &mut [u8]) -> i32 {
  rt_hostname_bytes(out)
}

pub fn unix_time_secs() -> i64 {
  rt_unix_time_secs()
}

pub fn sleep_ns(secs: i64, nsecs: i64) -> i32 {
  rt_sleep_ns(secs, nsecs)
}

pub fn macos_drop_bootstrap_port() -> i32 {
  rt_macos_drop_bootstrap_port()
}
