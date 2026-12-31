// stops: index out of bounds
#noinline
fn f(k: usize, s: &[u64]) -> u64 {
    let mut i: usize = k
    let mut j: usize = 0
    if s.len < 8 { return 0 }
    j = i + ({ i = 0; i } & 7)
    return s[j]
}
fn main() { let t: [u64; 26] = [1; 26]
 println("{}", f(2000, &t)) }
