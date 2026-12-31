// stops: index out of bounds
#noinline
fn f(i: u128, s: &mut [u64]) { s[i] = 7 }
fn main() { let mut t: [u64; 16] = [1; 16]
 f(18446744073709551617, &mut t)
 println("{}", t[1]) }
