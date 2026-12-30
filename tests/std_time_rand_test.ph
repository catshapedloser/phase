// Self-contained unit tests for std/time.ph and std/rand.ph.

use std::time::{monotonic_ns, clock_monotonic_ns, sleep_us, sleep_ms};
use std::rand::{csprng_fill, csprng_u64};

fn main() -> i32 {
  // Case 1: monotonic_ns advances across sleep_us
  let t0: i64 = monotonic_ns()
  let c0: i64 = clock_monotonic_ns()
  if t0 <= 0i64 || c0 <= 0i64 { return 1i32 }
  if sleep_us(5000u32) != 0i32 { return 2i32 }
  let t1: i64 = monotonic_ns()
  let c1: i64 = clock_monotonic_ns()
  if t1 < t0 || c1 <= c0 { return 3i32 }

  // Case 2: sleep_ms rejects huge overflow value
  if sleep_ms(5000000u32) != -1i32 { return 4i32 }

  // Case 3: csprng_fill handles empty slice and populates random bytes
  let mut empty = tensor<u8>[0usize](0u8)
  if csprng_fill(empty.as_flat_mut()) != 0i32 { return 5i32 }
  let mut r1 = tensor<u8>[32usize](0u8)
  let mut r2 = tensor<u8>[32usize](0u8)
  if csprng_fill(r1.as_flat_mut()) != 0i32 { return 6i32 }
  if csprng_fill(r2.as_flat_mut()) != 0i32 { return 7i32 }
  let mut diffs: i32 = 0i32
  for i in 0usize..32usize {
    if r1[i] != r2[i] { diffs = diffs + 1i32 }
  }
  if diffs == 0i32 { return 8i32 }

  // Case 4: csprng_u64 produces distinct values across calls
  let a: u64 = csprng_u64()
  let b: u64 = csprng_u64()
  if a == b { return 9i32 }

  println("STD_TIME_RAND_TEST_PASS cases=4 delta_ns={} diffs={}", c1 - c0, diffs)
  0i32
}
