// stops: index out of bounds
#noinline
fn f(k: usize, s: &[u64]) -> u64 {
    let mut n: usize = k
    let mut t: u64 = 0
    if s.len < 16 { return 0 }
    for i in 0..(n + ({ n = 1; n } & 7)) { t += s[i] }
    return t
}
fn main() { let t: [u64; 16] = [1; 16]
 println("{}", f(200, &t)) }
