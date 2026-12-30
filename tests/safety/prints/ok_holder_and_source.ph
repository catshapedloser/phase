// prints: 11
use std::collections::VecI64;
struct H { v: VecI64 }
struct B { s: &[i64], v: VecI64 }
fn mkv(x: i64) -> VecI64 { let mut v = VecI64::new()
  v.push(x)
  v }
fn drop_h(h: H) -> i64 { let mut w = h.v
  w.free()
  0i64 }
fn drop_b(b: B) -> i64 { let mut w = b.v
  w.free()
  0i64 }
fn look(r: &H, k: i64) -> i64 { r.v.get(0usize) + k }
fn first(s: &[i64], k: i64) -> i64 { s[0usize] + k }
fn two(r: &mut H, h: H) -> i64 { drop_h(h)
  r.v.get(0usize) }
fn part(r: &H, v: VecI64) -> i64 { let mut w = v
  w.free()
  r.v.get(0usize) }
fn grow(v: &mut VecI64) -> i64 { for i in 0..5000 { v.push(i as i64) }
  0i64 }
impl H { fn look(&self, k: i64) -> i64 { self.v.get(0usize) + k }
  fn with(&self, o: H) -> i64 { drop_h(o)
    self.v.get(0usize) }
  fn bump(&mut self, x: i64) -> i64 { self.v.push(x)
    self.v.get(0usize) } }
pub fn main() -> i32 {
  let a = [5i64, 6i64]
  let b = B(&a[0..2], mkv(1i64))
  print_i64(first(&a[0..2], b.s[1usize]))
  let mut w = b.v
  w.free()
  0i32 }
