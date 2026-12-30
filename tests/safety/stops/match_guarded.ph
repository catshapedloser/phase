// stops: index out of bounds
fn f(s: &[i64], o: Option<usize>) -> i64 { let mut i = 0usize
 match o { Some(k) => { i = k }, None => {} }
 let mut acc = 0i64
 for j in 0usize..2usize { acc = acc + s[i]
  i = i + 2usize }
 acc }
pub fn main() -> i32 { region r {
  let a = alloc<i64>(16) in r
  let b = alloc<i64>(4) in r
  for i in 0usize..16usize { a[i] = 1i64 }

print_i64(f(b, Some(3usize)))
}
 0i32 }
