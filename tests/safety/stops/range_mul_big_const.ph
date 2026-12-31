// stops: integer mul overflow
const BIG: u64 = 18446744073709551615
#noinline
fn f(a: u64) -> i64 {
    let k: i64 = (((BIG as i128) + 8) >> 2) as i64
    return k * 4 + (a & 1) as i64
}
fn main() { println("{}", f(5)) }
