// stops: integer sub overflow
fn f(s: &[i64], n: usize) -> i64 { let mut acc = 0i64
 for i in 0usize..s.len { acc = acc + s[i - n] }
 acc }
pub fn main() -> i32 { region r {
  let a = alloc<i64>(16) in r
  let b = alloc<i64>(4) in r
  for i in 0usize..16usize { a[i] = 1i64 }

print_i64(f(b, 1usize))
}
 0i32 }
