// refused: E_REGION_ESCAPE
struct H { p: &[i64] }
fn put(h: &mut H, x: &[i64]) { h.p = x }
pub fn main() -> i32 { let c = [1i64; 4]
  let mut h = H(&c[0usize..4usize])
  let d = [7i64; 4]
  put(&mut h, &d[1usize..4usize])
  print_i64(h.p[0])
  0i32 }
