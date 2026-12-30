// prints: 7
struct H { p: &[i64] }
fn put<@r>(h: &mut H@r, x: &[i64]@r) { h.p = x }
pub fn main() -> i32 { let c = [1i64, 5i64, 1i64, 1i64]
  let d = [7i64; 4]
  let mut h = H(&c[0usize..4usize])
  put(&mut h, &d[1usize..4usize])
  print_i64(h.p[0])
  0i32 }
