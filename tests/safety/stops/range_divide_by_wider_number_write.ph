// stops: index out of bounds
#noinline
fn f(x: u8, d: u64, t: &mut [u64; 16]) -> u64 {
    if d < 200 { return 0 }
    t[(x / d) as usize] = 7
    return 1
}
fn main() { let mut t: [u64; 16] = [1; 16]
 println("{}", f(200, 257, &mut t)) }
