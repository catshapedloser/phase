// stops: index out of bounds
fn inc(p: &mut usize) { *p = *p + 50usize }
fn f(s: &[i64], n: usize) -> i64 { let mut i = n
 if i < s.len { inc(&mut i)
  return s[i] }
 0i64 }
pub fn main() -> i32 { region r {
  let a = alloc<i64>(16) in r
  let b = alloc<i64>(4) in r
  for i in 0usize..16usize { a[i] = 1i64 }

print_i64(f(b, 0usize))
}
 0i32 }
