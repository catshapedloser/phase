// refused: E_TYPE_MISMATCH
fn g(n: i64) -> i64 { n }
fn f(n: i64) requires g(n) { print_i64(n) }
fn main() -> i32 {
f(3)
return 0
}
