// stops: index out of bounds
struct H { p: &mut &mut &[u64] }
#noinline
fn stash(h: H, x: &mut &[u64]) { *h.p = x }
#noinline
fn f(a: &[u64], b: &[u64], i: usize) -> u64 {
    let mut d = a
    let mut s = a
    let mut q = &mut d
    let h = H { p: &mut q }
    stash(h, &mut s)
    if i < s.len {
        *q = b
        return s[i]
    }
    return 0
}
fn main() { let t: [u64; 300] = [1; 300]
 let u: [u64; 4] = [2; 4]
 println("{}", f(&t, &u, 200)) }
