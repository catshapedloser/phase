// stops: index out of bounds
#noinline
fn two(a: u64) -> (u64, u64) { return (a, a) }
#noinline
fn f(c: u64, t: &[u64; 16]) -> u64 {
    let x: u64 = c % 8
    let (x, y) = two(200)
    return t[x] + y
}
fn main() { let t: [u64; 16] = [1; 16]
 println("{}", f(3, &t)) }
