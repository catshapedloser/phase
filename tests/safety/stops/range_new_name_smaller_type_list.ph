// stops: index out of bounds
#noinline
fn f(x: u64, t: &[u64]) -> u64 {
    if t.len < 16 { return 0 }
    let x: u8 = (x >> 4) as u8
    return t[x as usize]
}
fn main() { let t: [u64; 16] = [1; 16]
 println("{}", f(4095, &t)) }
