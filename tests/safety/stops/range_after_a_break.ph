// stops: index out of bounds
#noinline
fn f(b: u64, l: u64, s: &[u64]) -> u64 {
    while b + l <= s.len { break }
    let mut t: u64 = 0
    for d in 0..l { t = t + s[b + d] }
    return t
}
fn main() { let t: [u64; 16] = [1; 16]
 println("{}", f(100, 5, &t)) }
