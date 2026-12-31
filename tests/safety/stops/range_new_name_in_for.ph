// stops: index out of bounds
#noinline
fn f(c: u64, t: &[u64; 16]) -> u64 {
    let mut s: u64 = 0
    let x: u64 = c
    for x in 0..8 { s = s + x }
    return t[x]
}
fn main() { let t: [u64; 16] = [1; 16]
 println("{}", f(200, &t)) }
