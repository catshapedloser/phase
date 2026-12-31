// stops: index out of bounds
#noinline
fn f(i: u64, t: &[u64; 16]) -> u64 {
    let mut x: u8 = 0
    let j: i64 = 0 - (i as i64)
    if j > 3 { return 0 }
    x = j
    return t[x as usize]
}
fn main() { let t: [u64; 16] = [1; 16]
 println("{}", f(2, &t)) }
