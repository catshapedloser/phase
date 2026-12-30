// stops: integer mul overflow
fn f(s: &[i64], n: i32) -> i64 { let mut acc = 0i64
 for i in 0i32..n { let j = i * 1000000000i32
  acc = acc + s[(j as usize) % s.len] }
 acc }
pub fn main() -> i32 { region r {
  let a = alloc<i64>(16) in r
  let b = alloc<i64>(4) in r
  for i in 0usize..16usize { a[i] = 1i64 }

print_i64(f(b, 5i32))
}
 0i32 }
