// stops: index out of bounds
#noinline
fn apply(g: aff fn(&mut usize) -> (), x: &mut usize) { g(x) }
#noinline
fn f(s: &[u64], k: usize) -> u64 { let mut z: usize = 0
 let mut q: &mut usize = &mut z
 let h = &mut q
 let mut i: usize = 1
 apply(|x: &mut usize| { *h = x }, &mut i)
 if i < s.len { *q = k
 return s[i] }
 return 0 }
fn main() { let t: [u64; 26] = [1; 26]
 println("{}", f(&t, 2000)) }
