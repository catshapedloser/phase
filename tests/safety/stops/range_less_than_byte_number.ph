// stops: index out of bounds
#noinline
fn f(i: u64, t: &[u64; 16]) -> u64 {
    if 9u8 > i { return t[i] }
    return 0
}
fn main() { let t: [u64; 16] = [1; 16]
 println("{}", f(257, &t)) }
