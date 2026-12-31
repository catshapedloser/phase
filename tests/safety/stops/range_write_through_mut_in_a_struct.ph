// stops: index out of bounds
struct H { p: &mut u64 }
#noinline
fn f(c: u64, t: &[u64; 16]) -> u64 {
    let mut x: u64 = 3
    let h = H { p: &mut x }
    if x < 10 {
        *h.p = c
        return t[x]
    }
    return 0
}
fn main() { let t: [u64; 16] = [1; 16]
 println("{}", f(200, &t)) }
