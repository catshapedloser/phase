// stops: integer add overflow
const K: i32 = 2147483647i32
fn f() -> i32 { K + 1i32 }
pub fn main() -> i32 { print_i64(f() as i64)
  0i32 }
