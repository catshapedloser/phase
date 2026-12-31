// stops: index out of bounds
#noinline
fn f(c: bool, b: u64, l: u64, k: u64, s: &[u64]) -> u64 {
    let mut d: u64 = k
    if b + l <= s.len {
        let mut z: u64 = 0
        if c { z = 1 } else { assert(d < l) }
        return s[b + d] + z
    }
    return 0
}
fn main() { let t: [u64; 16] = [1; 16]
 println("{}", f(true, 3, 5, 200, &t)) }
