// refused: E_UNREACHABLE_ARM
// A misspelled variant is a new name that takes every value.
enum Color { Red, Green, Blue }
fn f(c: Color) -> i64 { match c { Rad => 1i64, Color::Green => 2i64, Color::Blue => 3i64 } }
fn main() { print_i64(f(Color::Blue))
  print_i64(f(Color::Red)) }
