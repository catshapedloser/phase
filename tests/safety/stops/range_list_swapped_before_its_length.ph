// stops: index out of bounds
#noinline
fn f(a: &[u64], b: &[u64], k: usize) -> u64 {
    let mut s = a
    return s[({ s = b; k }) % s.len]
}
fn main() { let t: [u64; 2] = [1; 2]
 let u: [u64; 400] = [2; 400]
 println("{}", f(&t, &u, 300)) }
