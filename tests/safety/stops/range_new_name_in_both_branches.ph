// stops: index out of bounds
#noinline
fn f(c: u8, t: &[u64; 16]) -> u64 {
    let x: u8 = c
    if x > 100 {
      let x: u8 = 3
    } else {
      let x: u8 = 4
    }
    return t[x as usize]
}
fn main() { let t: [u64; 16] = [1; 16]
 println("{}", f(200, &t)) }
