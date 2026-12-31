// stops: index out of bounds
#noinline
fn f(x: u8, t: &[u64; 16]) -> u64 { return t[(x / 300) as usize + 13] }
fn main() { let t: [u64; 16] = [1; 16]
 println("{}", f(200, &t)) }
