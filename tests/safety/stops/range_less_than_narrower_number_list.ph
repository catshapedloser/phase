// stops: index out of bounds
#noinline
fn f(n: u8, i: u64, t: &[u64]) -> u64 {
    if t.len < n as usize { return 0 }
    if n > i { return t[i] }
    return 0
}
fn main() { let t: [u64; 16] = [1; 16]
 println("{}", f(9, 257, &t)) }
