// stops: index out of bounds
#noinline
fn f(i: u128, s: &[u64]) -> u64 { return s[i] }
fn main() { let t: [u64; 16] = [1; 16]
 println("{}", f(18446744073709551617, &t)) }
