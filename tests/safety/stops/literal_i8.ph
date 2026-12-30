// stops: integer add overflow
fn f() -> i8 { let x = 100i8
  let y = 100i8
  x + y - 100i8 }
pub fn main() -> i32 { print_i64(f() as i64)
  0i32 }
