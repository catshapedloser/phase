// stops: index out of bounds
#noinline
fn f(x: u8, d: u64, t: &[u64; 16]) -> u64 {
    if d < 200 { return 0 }
    return t[(x / d) as usize]
}
fn main() { let t: [u64; 16] = [1; 16]
 println("{}", f(200, 257, &t)) }
