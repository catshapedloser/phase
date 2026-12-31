// stops: index out of bounds
#noinline
fn f(k: usize, s: &[u64]) -> u64 {
    let mut i: usize = k
    if s.len < 8 { return 0 }
    let j = i + ({ i = 0; i } & 7)
    return s[j]
}
fn main() { let t: [u64; 16] = [1; 16]
 println("{}", f(200, &t)) }
