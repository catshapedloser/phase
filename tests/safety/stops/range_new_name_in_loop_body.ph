// stops: index out of bounds
#noinline
fn f(c: u64, t: &[u64; 16]) -> u64 {
    let mut x: u64 = c
    let mut i: u64 = 0
    let mut s: u64 = 0
    while i < 3 {
        if x < 16 { s = s + t[x] }
        x = x + 100
        let x: u64 = x & 7
        i = i + 1
        s = s + t[x]
    }
    return s + t[x]
}
fn main() { let t: [u64; 16] = [1; 16]
 println("{}", f(200, &t)) }
