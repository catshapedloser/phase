// stops: index out of bounds
#noinline
fn f(i: i64, t: &mut [u64]) -> u64 {
    if t.len < 16 { return 0 }
    let x: u64 = i % 8
    t[x] = 7
    return 1
}
fn main() { let mut t: [u64; 16] = [1; 16]
 println("{}", f(-2, &mut t)) }
