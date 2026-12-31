// stops: index out of bounds
#noinline
fn f(c: bool, b: u64, l: u64, k: u64, s: &[u64]) -> u64 {
    let mut d: u64 = k
    if b + l <= s.len {
        if d < l {
            if c { d = 1000 }
            return s[b + d]
        }
    }
    return 0
}
fn main() { let t: [u64; 16] = [1; 16]
 println("{}", f(true, 3, 5, 2, &t)) }
