// prints: 7
fn f(d: &mut [u8], s: &[u8]) { d[0usize..2usize].copy_from(&s[1usize..3usize]) }
pub fn main() -> i32 {
  region r {
    let d = alloc<u8>(4usize) in r
    let s = alloc<u8>(4usize) in r
    s.fill(7u8)
    f(d, s)
    print_i64(d[1usize] as i64)
  }
  0i32
}
