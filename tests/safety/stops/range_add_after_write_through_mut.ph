// stops: integer add overflow
#noinline
fn f(c: u8) -> u8 {
    let mut x: u8 = 5
    let p: &mut u8 = &mut x
    if x < 10 { *p = c
    return x + 10 }
    return 0
}
fn main() { println("{}", f(250)) }
