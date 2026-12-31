// stops: index out of bounds
const K: u64 = 3
#noinline
fn f(c: u64, t: &[u64; 16]) -> u64 {
    let K: u64 = c
    return t[K]
}
fn main() { let t: [u64; 16] = [1; 16]
 println("{}", f(200, &t)) }
