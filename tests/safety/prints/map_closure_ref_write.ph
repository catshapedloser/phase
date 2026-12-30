// prints: 3
pub fn main() -> i32 { let mut n = 0i64
  let r = &mut n
  let add = |k| { *r = *r + k }
  add(3i64)
  print_i64(n)
  0i32 }
