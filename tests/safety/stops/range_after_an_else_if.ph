// stops: index out of bounds
#noinline
fn f(k: u64, s: &[u64]) -> u64 {
    let mut z: u64 = 0
    if k == 3 { z = 1 } else if s.len < 8 { z = 2 } else { z = 3 }
    return z + s[k & 7]
}
fn main() { let t: [u64; 2] = [1; 2]
 println("{}", f(7, &t)) }
