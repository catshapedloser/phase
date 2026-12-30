// stops: index out of bounds
struct S { pub i: usize }
fn f(s: &[i64], c: &mut S) -> i64 { if c.i < s.len { c.i = c.i + 7usize
  return s[c.i] }
 0i64 }
pub fn main() -> i32 { region r {
  let a = alloc<i64>(16) in r
  let b = alloc<i64>(4) in r
  for i in 0usize..16usize { a[i] = 1i64 }

let mut c = S(1usize)
 print_i64(f(b, &mut c))
}
 0i32 }
