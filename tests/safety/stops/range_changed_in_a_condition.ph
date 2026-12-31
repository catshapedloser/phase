// stops: index out of bounds
#noinline
fn f(s: &[u64], k: usize) -> u64 {
    let mut i: usize = k
    if s.len < 8 { return 0 }
    if s[i + ({ i = 0; i } & 7)] == 1 { return 1 }
    return 2
}
fn main() { let t: [u64; 26] = [1; 26]
 println("{}", f(&t, 200000000)) }
