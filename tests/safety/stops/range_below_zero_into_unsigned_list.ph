// stops: index out of bounds
#noinline
fn f(i: i64, t: &[u64]) -> u64 {
    if t.len < 16 { return 0 }
    let j: i64 = if i > 3 { 3 } else { i }
    let x: u8 = j
    return t[x as usize]
}
fn main() { let t: [u64; 16] = [1; 16]
 println("{}", f(-2, &t)) }
