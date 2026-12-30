// prints: 16
fn dot(p: &[i64], q: &[i64]) -> i64 { let mut s = 0i64
  for i in 0usize..p.len { s = s + p[i] * q[i] }
  s }
fn main() -> i32 { region r { let a = alloc<i64>(4) in r
  for i in 0usize..4usize { a[i] = 2i64 }
  print_i64(dot(a, a)) }
  0i32 }
