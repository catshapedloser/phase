// stops: index out of bounds
#noinline
fn f(y: i128, t: &[u64; 16]) -> u64 {
    if y > 5 {
        let h: u64 = (y >> 64) as u64
        if h < 9 { return t[h * 2] }
    }
    return 0
}
fn main() { let t: [u64; 16] = [1; 16]
 println("{}", f((8 as i128) << 64, &t)) }
