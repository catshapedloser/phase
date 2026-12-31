// stops: integer add overflow
#noinline
fn f(x: u64) -> u8 {
    let x: u8 = (x >> 4) as u8
    return x + 200
}
fn main() { println("{}", f(4095)) }
