// stops: index out of bounds
fn f(s: &[i64], n: usize) -> i64 requires n <= s.len { let mut m = n
 m = m + 2usize
 let mut acc = 0i64
 for i in 0usize..m { acc = acc + s[i] }
 acc }
pub fn main() -> i32 { region r {
  let a = alloc<i64>(16) in r
  let b = alloc<i64>(4) in r
  for i in 0usize..16usize { a[i] = 1i64 }

print_i64(f(b, 4usize))
}
 0i32 }
