// stops: index out of bounds
#noinline
fn f(x: u64, n: i64, s: &[u64]) -> u64 {
    if s.len < n { return 0 }
    return s[x % n]
}
fn main() { let t: [u64; 16] = [1; 16]
 println("{}", f(200, -5, &t)) }
