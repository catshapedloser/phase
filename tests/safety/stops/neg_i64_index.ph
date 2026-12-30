// stops: index out of bounds
fn f(s: &[i64], k: i64) -> i64 { let mut acc = 0i64
 for i in 0i64..4i64 { acc = acc + s[(i - k) as usize] }
 acc }
pub fn main() -> i32 { region r {
  let a = alloc<i64>(16) in r
  let b = alloc<i64>(4) in r
  for i in 0usize..16usize { a[i] = 1i64 }

print_i64(f(b, 2i64))
}
 0i32 }
