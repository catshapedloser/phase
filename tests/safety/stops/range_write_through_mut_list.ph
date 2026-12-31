// stops: index out of bounds
#noinline
fn f(c: u8, t: &[u64]) -> u64 {
    if t.len < 16 { return 0 }
    let mut x: u8 = 5
    let p: &mut u8 = &mut x
    if x < 10 {
        *p = c
        return t[x as usize]
    }
    return 0
}
fn main() { let t: [u64; 16] = [1; 16]
 println("{}", f(255, &t)) }
