// stops: index out of bounds
#noinline
fn f(a: u128, b: u128, s: &[u64]) -> u64 {
    let t = s[a..b]
    return t.len * 100 + t[0]
}
fn main() { let t: [u64; 16] = [1; 16]
 println("{}", f(18446744073709551617, 18446744073709551620, &t)) }
