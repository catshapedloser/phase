// stops: index out of bounds
fn f(s: &[i64], u: &[i64], k: usize) -> i64 { let mut t = s
 assert(k < t.len)
 if u.len > 0usize { t = u }
 t[k] }
pub fn main() -> i32 { region r {
  let a = alloc<i64>(16) in r
  let b = alloc<i64>(4) in r
  for i in 0usize..16usize { a[i] = 1i64 }

print_i64(f(a, b, 9usize))
}
 0i32 }
