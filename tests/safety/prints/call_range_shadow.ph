// prints: 21 21 1 1
// A name bound by a pattern is not the variable of the same name outside it.
enum E { A(i64), B }
fn id(x: i64) -> i64 { x }
fn small(x: i64) -> i64 { if x > 100 { 1 } else { 2 } }
fn in_arm(e: E) -> i64 {
  let v = 3
  let a = small(v)
  match e { E::A(v) => a * 10 + small(v), E::B => a }
}
fn tiny(x: i64) -> i64 { if x > 100 { 1 } else { 2 } }
fn in_tuple(p: i64) -> i64 {
  let a = if p > 0 { let w = 3; tiny(w) } else { 0 }
  let (w, z) = (p, 1)
  a * 10 + tiny(w) + z - 1
}
fn mini(x: i64) -> i64 { if x > 100 { 1 } else { 2 } }
fn in_param<T>(t: T, p: i64) -> i64 {
  let a = mini(p)
  if p < 0 { let p = 3; mini(p) } else { a }
}
fn nano(x: i64) -> i64 { if x > 100 { 1 } else { 2 } }
fn reused(mut p: i64) -> i64 {
  let a = nano(p)
  p = 3
  if p > 100 { nano(p) } else { a }
}
pub fn main() -> i32 {
  print_i64(in_arm(E::A(id(400)))); print_i64(in_tuple(id(400)))
  print_i64(in_param(true, id(400))); print_i64(reused(id(400)))
  0i32
}
