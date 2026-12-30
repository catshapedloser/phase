// prints: 64 0
// A program that reserves a big table and uses a little of it must not pay for
// all of it on every start. Counts pages brought into memory, not time.
// Clearing the 256 MB took over 16000 page faults. Only checked on Linux.
extern "C" {
  fn getrusage(who: i32, out: *mut u8) -> i32;
  fn sysconf(name: i32) -> i64;
}
fn faults() -> i64 {
  let mut u = [0u8; 256]
  if getrusage(0i32, &mut u[0] as *mut u8) != 0i32 { return -1 }
  let mut v = 0i64
  for i in 0..8 { v += (u[64 + i] as i64) << (i * 8) }
  v
}
fn main() -> i32 {
  let linux = sysconf(84i32) >= 1i64 && sysconf(30i32) >= 1i64
  let before = faults()
  let mut t = 0i64
  region r {
    let a = alloc<u64>(33554432) in r
    for i in 0..64 { t += a[i * 524288] as i64 + 1 }
  }
  let now = faults() - before
  print_i64(t)
  print_i64(if linux && now > 8000 { now } else { 0 })
  0
}
