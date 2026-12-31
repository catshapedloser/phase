// stops: index out of bounds
#noinline
fn f(a: i64, t: &[u64; 16]) -> u64 {
    let mut s: u64 = 0
    for i in a..4 { s = s + t[i as u64] }
    return s
}
fn main() { let t: [u64; 16] = [1; 16]
 println("{}", f(-2, &t)) }
