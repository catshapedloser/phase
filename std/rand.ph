// std/rand.ph: Safe OS CSPRNG byte generation (0 unsafe, 0 extern "C", 0 raw pointers).
// Delegates OS entropy calls to audited adapter std/core/env_rt.ph.

use std::core::env_rt::{rt_csprng_fill, rt_csprng_fill_len};

// Fills the first `len` bytes of `out` with cryptographically secure random bytes from the OS.
// Returns 0 on success, -1 if `len > out.len()`.
pub fn csprng_fill_len(out: &mut [u8], len: usize) -> i32 {
  rt_csprng_fill_len(out, len)
}

// Fills `out` with cryptographically secure random bytes from the OS.
// Returns 0 on success.
pub fn csprng_fill(out: &mut [u8]) -> i32 {
  rt_csprng_fill(out)
}

// Returns a cryptographically secure random u64 from the OS.
pub fn csprng_u64() -> u64 {
  let mut buf = tensor<u8>[8usize](0u8)
  let _rc: i32 = rt_csprng_fill(buf.as_flat_mut())
  let mut v: u64 = 0u64
  for i in 0usize..8usize {
    v = v | ((buf[i] as u64) << ((i * 8usize) as u64))
  }
  v
}
