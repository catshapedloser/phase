// stops: integer mul overflow
#noinline
fn f(y: i128) -> i64 {
    if y > 5 {
        let h: i64 = (y >> 64) as i64
        return h * 2
    }
    return 0
}
fn main() { println("{}", f((9223372036854775807 as i128) << 64)) }
