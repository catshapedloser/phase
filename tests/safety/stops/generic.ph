// stops: integer add overflow
fn g<T: Num>(a: T, b: T) -> T { a + b }
pub fn main() -> i32 { print_i64(g(2147483647i32, 1i32) as i64)
  0i32 }
