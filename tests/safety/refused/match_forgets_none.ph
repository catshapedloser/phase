// refused: E_NON_EXHAUSTIVE_MATCH
fn f(x: Option<i64>) -> i64 { match x { Some(v) => v } }
fn main() { print_i64(f(None)) }
