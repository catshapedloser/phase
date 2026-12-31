// stops: index out of bounds
struct H { p: &mut &mut usize }
impl H {
  fn stash(self, x: &mut usize) { *self.p = x }
}
#noinline
fn f(s: &[u64], k: usize) -> u64 {
    let mut d: usize = 0
    let mut q = &mut d
    let h = H { p: &mut q }
    let mut i: usize = 3
    h.stash(&mut i)
    if i < s.len {
        *q = k
        return s[i]
    }
    return 0
}
fn main() { let t: [u64; 16] = [1; 16]
 println("{}", f(&t, 200)) }
