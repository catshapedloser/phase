// stops: index out of bounds
#noinline
fn f(i: u128, s: str) -> u8 { return s[i] }
fn main() { println("{}", f(18446744073709551617, "hello")) }
