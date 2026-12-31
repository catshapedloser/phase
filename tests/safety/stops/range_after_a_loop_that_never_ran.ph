// stops: index out of bounds
#noinline
fn f(k: u64, l: u64, b: u64, s: &[u64]) -> u64 {
    let mut z: u64 = 0
    for q in 0..k { assert(b + l <= s.len) }
    for d in 0..l { z = z + s[b + d] }
    return z
}
fn main() { let t: [u64; 16] = [1; 16]
 println("{}", f(0, 10, 150, &t)) }
