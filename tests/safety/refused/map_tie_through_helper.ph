// refused: E_BORROW_ALIAS
struct H { a: [i64; 4], p: &[i64] }
fn first(h: &H) -> &[i64] { &h.a[0usize..4usize] }
fn tie(h: &mut H) { let v = first(h)
  h.p = v }
pub fn main() -> i32 { let c = [1i64; 4]
  let mut h = H([7i64; 4], &c[0usize..4usize])
  tie(&mut h)
  h.a[0] = 9i64
  print_i64(h.p[0])
  0i32 }
