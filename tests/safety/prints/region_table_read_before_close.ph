// prints: 48009
soa table P { x: i32, y: i32 }
fn f(n: usize) -> i64 {
  let mut acc: i64 = 0i64
  region r2 {
    let mut p = P::new(16usize) in r2
    for i in 0usize..16usize { p.x[i] = 1i32
      p.y[i] = 2i32 }
    region r3 {
      for i in 0usize..16usize { acc = acc + ((p.x[i] * 1000i32) as i64) }
      for i in 0usize..16usize { acc = acc + ((p.y[i] * 1000i32) as i64) }
    }
  }
  region r4 {
    let b: &mut [i32] = alloc<i32>(n) in r4
    for i in 0usize..n { b[i] = 9i32 }
    acc = acc + (b[0usize] as i64)
  }
  acc
}
pub fn main() -> i32 {
  print_i64(f(3usize))
  0i32
}
