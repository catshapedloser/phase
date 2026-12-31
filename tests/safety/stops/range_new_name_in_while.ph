// stops: index out of bounds
#noinline
fn f(c: u64, t: &[u64; 16]) -> u64 {
    let x: u64 = c
    let mut k: u64 = 0
    while k < 2 { let x: u64 = 3
      k = k + x }
    return t[x]
}
fn main() { let t: [u64; 16] = [1; 16]
 println("{}", f(200, &t)) }
