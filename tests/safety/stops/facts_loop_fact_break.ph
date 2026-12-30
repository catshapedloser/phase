// stops: integer mul overflow
fn f(v0: i32, n: usize) -> i32 { let mut v = v0
  for i in 0usize..5usize { if i >= n { break }
    v = (i as i32) }
  v * 1000i32 }
pub fn main() -> i32 { print_i64(f(2000000000i32, 0usize) as i64)
  0i32 }
