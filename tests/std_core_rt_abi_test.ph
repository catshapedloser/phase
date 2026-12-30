// tests/std_core_rt_abi_test.ph
// Permanent Step 2 regression test (0 unsafe, links std/core/rt_abi.ph with 0-byte phase_rt.c):
// - Verifies monotonic now_ns(), deterministic prng_f64() in [0, 1) with distinct seeds
// - Verifies cli_arg_count() >= 1, cli_arg_bytes(0, ...) > 0, and out-of-bounds idx == -1
// - Verifies twin CLI args when invoked with extra arguments

fn main() -> i32 {
  let t0 = now_ns()
  let r1 = prng_f64(42u64, 7u64)
  let r2 = prng_f64(42u64, 7u64)
  let r3 = prng_f64(99u64, 13u64)
  let t1 = now_ns()
  if t1 < t0 {
    println("FAIL_CLOCK")
    return 1i32
  }
  if r1 < 0.0 || r1 >= 1.0 || r1 != r2 || r1 == r3 {
    println("FAIL_PRNG")
    return 2i32
  }
  let argc = cli_arg_count()
  if argc < 1i64 {
    println("FAIL_ARGC")
    return 3i32
  }
  let mut buf: [u8; 256] = [0u8; 256]
  let n0 = cli_arg_bytes(0usize, &mut buf)
  if n0 <= 0i64 {
    println("FAIL_ARGV0")
    return 4i32
  }
  let oob = cli_arg_bytes(999999usize, &mut buf)
  if oob != -1i64 {
    println("FAIL_OOB")
    return 5i32
  }
  if argc >= 3i64 {
    let n1 = cli_arg_bytes(1usize, &mut buf)
    let n2 = cli_arg_bytes(2usize, &mut buf)
    println(argc)
    println(n1)
    println(n2)
    if n1 <= 0i64 || n2 <= 0i64 {
      println("FAIL_EXTRA_ARGS")
      return 6i32
    }
  }
  println("STD_CORE_RT_ABI_TEST_PASS")
  0i32
}
