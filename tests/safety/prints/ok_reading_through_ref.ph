// prints: 16
use std::collections::VecI64;
fn last(v: &VecI64) -> i64 { v.get(v.len - 1usize) }
fn add(v: &mut VecI64, x: i64) { v.push(x) }
struct P { x: i64, y: i64 }
fn px(p: &P) -> P { *p }
pub fn main() -> i32 {
  let mut v = VecI64::new()
  v.push(1i64)
  add(&mut v, 9i64)
  let p = P(3i64, 4i64)
  let q = px(&p)
  print_i64(last(&v) + q.x + p.y)
  v.free()
  0i32 }
