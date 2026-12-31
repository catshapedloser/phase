// stops: index out of bounds
#noinline
fn f(a: u8, b: u64, t: &[u64; 256]) -> u64 {
    if a == b { return t[b] }
    return 0
}
fn main() { let t: [u64; 256] = [1; 256]
 println("{}", f(1, 257, &t)) }
