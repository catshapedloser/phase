// stops: index out of bounds
#noinline
fn f(k: u64, s: &mut [u64]) -> u64 {
    let mut z: u64 = 0
    if s.len < 8 { z = 1 }
    s[k % 8] = 5
    return z
}
fn main() { let mut t: [u64; 2] = [1; 2]
 println("{}", f(7, &mut t)) }
