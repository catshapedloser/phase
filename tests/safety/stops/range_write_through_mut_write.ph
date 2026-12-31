// stops: index out of bounds
#noinline
fn f(c: u8, t: &mut [u64; 16]) -> u64 {
    let mut x: u8 = 5
    let p: &mut u8 = &mut x
    if x < 10 {
        *p = c
        t[x as usize] = 7
        return 1
    }
    return 0
}
fn main() { let mut t: [u64; 16] = [1; 16]
 println("{}", f(255, &mut t)) }
