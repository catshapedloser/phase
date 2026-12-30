// refused: E_BORROW_ALIAS
use std::collections::VecI64;
struct H { v: VecI64, n: i64 }
fn mkv(x: i64) -> VecI64 { let mut v = VecI64::new()
  v.push(x)
  v }
fn drop_v(v: VecI64) -> i64 { let mut w = v
  w.free()
  0i64 }
fn drop_h(h: H) -> i64 { drop_v(h.v) }
fn grow(v: &mut VecI64) -> i64 { for i in 0..5000 { v.push(i as i64) }
  0i64 }
fn first(s: &[i64], k: i64) -> i64 { s[0usize] + k }
fn addto(h: &mut H, k: i64) -> i64 { h.n = h.n + k
  h.n }
impl H { fn view(&self) -> &[i64] { self.v.as_slice() }
  fn eat(self) -> i64 { drop_h(self) } }
pub fn main() -> i32 {
  let mut h = H(mkv(1i64), 0i64)
  let r = &mut h
  let s = r.v.as_slice()
  grow(&mut r.v)
  print_i64(s[0usize])
  0i32 }
