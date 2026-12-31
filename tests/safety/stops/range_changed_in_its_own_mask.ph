// stops: index out of bounds
#noinline
fn f(k: usize, s: &[u64]) -> u64 {
    let mut m: usize = k
    let slot = m & ({ m = 3; 4095 })
    if m < s.len { return s[slot] }
    return 0
}
fn main() { let t: [u64; 26] = [1; 26]
 println("{}", f(2000, &t)) }
