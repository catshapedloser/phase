// stops: integer add overflow
const BIG: u64 = 18446744073709551615
#noinline
fn f(y: i128) -> i64 {
    if y < BIG as i128 { if y >= -10 { return (y as i64) + 9223372036854775807 } }
    return 0
}
fn main() { println("{}", f(5)) }
