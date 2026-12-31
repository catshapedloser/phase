// stops: index out of bounds
#noinline
fn f(a: &[u64], b: &[u64]) -> u64 {
    let mut s = a
    return s[150 + ({ s = b; assert(s.len >= 200); 0 } & 7)]
}
fn main() { let t: [u64; 16] = [1; 16]
 let u: [u64; 300] = [2; 300]
 println("{}", f(&t, &u)) }
