// stops: index out of bounds
fn f(s: &[i64], w: usize, h: usize) -> i64 { let mut acc = 0i64
 if w * h <= s.len { for y in 0usize..h { for x in 0usize..w { acc = acc + s[y * w + x + 1usize] } } }
 acc }
pub fn main() -> i32 { region r {
  let a = alloc<i64>(16) in r
  let b = alloc<i64>(4) in r
  for i in 0usize..16usize { a[i] = 1i64 }

print_i64(f(a, 4usize, 4usize))
}
 0i32 }
