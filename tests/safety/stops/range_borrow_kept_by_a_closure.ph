// stops: index out of bounds
#noinline
fn f(k: usize, s: &[u64]) -> u64 {
    let mut d: usize = 0
    let mut i: usize = 3
    let mut q = &mut d
    let h = &mut q
    let g = |x: &mut usize| { *h = x }
    g(&mut i)
    if i < s.len {
        *q = k
        return s[i]
    }
    return 0
}
fn main() { let t: [u64; 16] = [1; 16]
 println("{}", f(200, &t)) }
