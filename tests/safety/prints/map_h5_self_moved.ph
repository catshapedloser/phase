// prints: 7
struct H { a: [i64; 4], v: &[i64] }
fn change(h: H) -> i64 { let mut k = h
  k.a[0] = 50i64
  k.v[0] }
pub fn main() -> i32 { let c = [1i64; 4]
  let mut h = H([7i64; 4], &c[0usize..4usize])
  h.v = &h.a[0usize..4usize]
  print_i64(change(h))
  0i32 }
