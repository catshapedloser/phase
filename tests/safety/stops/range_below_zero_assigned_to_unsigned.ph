// stops: index out of bounds
#noinline
fn f(i: i64, t: &[u64; 16]) -> u64 {
    let mut x: u64 = 0
    let j: i64 = if i > 3 { 3 } else { i }
    x = j
    return t[x]
}
fn main() { let t: [u64; 16] = [1; 16]
 println("{}", f(-2, &t)) }
