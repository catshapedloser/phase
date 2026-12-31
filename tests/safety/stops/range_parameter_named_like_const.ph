// stops: index out of bounds
const n: u64 = 3
#noinline
fn f(n: u64, t: &[u64; 16]) -> u64 {
    return t[n]
}
fn main() { let t: [u64; 16] = [1; 16]
 println("{}", f(200, &t)) }
