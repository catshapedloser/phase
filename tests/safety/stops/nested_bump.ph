// stops: index out of bounds
fn f(s: &[i64], k: usize) -> i64 { let mut i = 0usize
 let mut acc = 0i64
 while i < s.len { let mut j = 0usize
  while j < k { i = i + 1usize
   j = j + 1usize }
  acc = acc + s[i]
  i = i + 1usize }
 acc }
pub fn main() -> i32 { region r {
  let a = alloc<i64>(16) in r
  let b = alloc<i64>(4) in r
  for i in 0usize..16usize { a[i] = 1i64 }

print_i64(f(b, 5usize))
}
 0i32 }
