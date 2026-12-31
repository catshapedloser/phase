// stops: index out of bounds
#noinline
fn f(i: i64, t: &[u64]) -> u64 {
    if t.len < 16 { return 0 }
    let x: u64 = i % 8
    return t[x]
}
fn main() { let t: [u64; 16] = [1; 16]
 println("{}", f(-2, &t)) }
