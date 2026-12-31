// stops: index out of bounds
#noinline
fn f(n: usize, a: &[u64]) -> u64 {
    let i: usize = n % 8
    if a.len < 8 { return 0 }
    let s: u64 = a[i]
    let r: u64 = par reduce(+, 0u64) for i in 0..n { a[i] }
    return r + s
}
fn main() { let t: [u64; 16] = [1; 16]
 println("{}", f(200, &t)) }
