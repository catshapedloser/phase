// stops: index out of bounds
fn f(s: &[i64], u: &[i64]) -> i64 { let mut p = s
 let q = s
 assert(p.len == q.len)
 p = u
 let mut acc = 0i64
 for i in 0usize..q.len { acc = acc + p[i] }
 acc }
pub fn main() -> i32 { region r {
  let a = alloc<i64>(16) in r
  let b = alloc<i64>(4) in r
  for i in 0usize..16usize { a[i] = 1i64 }

print_i64(f(a, b))
}
 0i32 }
