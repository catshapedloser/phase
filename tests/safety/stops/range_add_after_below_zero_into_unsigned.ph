// stops: integer add overflow
#noinline
fn f(n: i64) -> u64 {
    let left: i64 = n % 8
    if left > 3 { return 0 }
    let gap: u64 = left
    return gap + 5
}
fn main() { println("{}", f(-2)) }
