// stops: index out of bounds
#noinline
fn f(c: u64, t: &[u64; 16]) -> u64 {
    let mut x: u64 = 0
    let p = &mut x
    let mut s: u64 = 0
    while x < 16 {
        *p = c
        s = s + t[x]
        *p = 100
    }
    return s
}
fn main() { let t: [u64; 16] = [1; 16]
 println("{}", f(60, &t)) }
