// stops: index out of bounds
#noinline
fn f(i: i64, t: &mut [u64; 16]) -> u64 {
    let j: i64 = if i > 3 { 3 } else { i }
    let x: u8 = j
    t[x as usize] = 7
    return 1
}
fn main() { let mut t: [u64; 16] = [1; 16]
 println("{}", f(-2, &mut t)) }
