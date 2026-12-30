// refused: E_UNKNOWN_VARIANT
fn f(o: Option<i64>) -> i64 { match o { Sme(x) => x, None => 2i64, _ => 9i64 } }
fn main() { print_i64(f(Some(5i64))) }
