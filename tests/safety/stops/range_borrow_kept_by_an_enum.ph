// stops: index out of bounds
enum H { P(&mut &mut usize), Z }
#noinline
fn stash(h: H, x: &mut usize) { match h { H::P(p) => { *p = x }, H::Z => {}, } }
#noinline
fn f(k: usize, s: &[u64]) -> u64 {
    let mut d: usize = 0
    let mut i: usize = 3
    let mut q = &mut d
    stash(H::P(&mut q), &mut i)
    if i < s.len {
        *q = k
        return s[i]
    }
    return 0
}
fn main() { let t: [u64; 16] = [1; 16]
 println("{}", f(200, &t)) }
