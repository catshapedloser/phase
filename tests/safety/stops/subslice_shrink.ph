// stops: index out of bounds
fn f(s: &[i64], k: usize) -> i64 { let mut t = s
 let mut acc = 0i64
 let n = t.len
 for i in 0usize..n { acc = acc + t[i]
  if i == 2usize { t = t[0usize..k] } }
 acc }
pub fn main() -> i32 { region r {
  let a = alloc<i64>(16) in r
  let b = alloc<i64>(4) in r
  for i in 0usize..16usize { a[i] = 1i64 }

print_i64(f(a, 3usize))
}
 0i32 }
