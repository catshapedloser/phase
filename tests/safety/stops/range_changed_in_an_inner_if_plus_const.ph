// stops: index out of bounds
#noinline
fn f(c: bool, n: u64, k: u64, s: &[u64]) -> u64 {
    if n > s.len { return 0 }
    let mut i: u64 = k
    let mut z: u64 = 0
    if i + 2 < n {
        if c { i = 500 }
        z = s[i + 2]
    }
    return z
}
fn main() { let t: [u64; 16] = [1; 16]
 println("{}", f(true, 16, 3, &t)) }
