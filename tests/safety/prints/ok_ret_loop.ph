// prints: 4
fn f() -> i64 { for i in 0..9 { if i == 4 { return i } }
0 }
pub fn main() -> i32 {
  print_i64(f())
  0i32
}
