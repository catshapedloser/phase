// refused: E_UNBOUND_VAR
// Only a module goes in front of `::`. The compiler written in Phase once dropped any other word and called `twice`.
fn twice(x: i64) -> i64 { x * 2i64 }
fn main() { print_i64(nowhere::twice(3i64)) }
