// stops: integer add overflow
#noinline
fn f(a: &[u8]) -> u64 {
    let mut x: u8 = 0
    let mut s: u64 = 0
    let p: &mut u8 = &mut x
    for i in 0..a.len {
        if x > 9 { continue }
        *p = a[i]
        s = s + (x + 100) as u64
    }
    return s
}
fn main() { let a: [u8; 3] = [1, 2, 250]
 println("{}", f(&a)) }
