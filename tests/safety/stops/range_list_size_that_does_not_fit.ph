// stops: index out of bounds
#noinline
fn f(i: u64) -> u64 {
  let mut s: u64 = 0
  region r {
    let m: u8 = 300
    let a: &mut [u64] = alloc<u64>(m) in r
    if i < 300 { s = a[i] }
  }
  return s
}
fn main() { println("{}", f(200)) }
