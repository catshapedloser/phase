// stops: index out of bounds
#noinline
fn f(n: u8, i: u64, t: &[u64; 256]) -> u64 {
    if n > i { return t[i] }
    return 0
}
fn main() { let t: [u64; 256] = [1; 256]
 println("{}", f(9, 257, &t)) }
