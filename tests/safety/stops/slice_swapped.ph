// stops: index out of bounds
fn f(s: &[i64], u: &[i64]) -> i64 { let mut t = s
 let mut acc = 0i64
 for i in 0usize..t.len { t = u
  acc = acc + t[i] }
 acc }
pub fn main() -> i32 { region r {
  let a = alloc<i64>(16) in r
  let b = alloc<i64>(4) in r
  for i in 0usize..16usize { a[i] = 1i64 }

print_i64(f(a, b))
}
 0i32 }
