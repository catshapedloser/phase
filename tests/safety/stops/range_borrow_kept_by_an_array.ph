// stops: index out of bounds
#noinline
fn stash(h: [&mut &mut usize; 1], x: &mut usize) { *h[0] = x }
#noinline
fn f(s: &[u64], k: usize) -> u64 { let mut z: usize = 0
 let mut q: &mut usize = &mut z
 let mut i: usize = 1
 stash([&mut q], &mut i)
 if i < s.len { *q = k
 return s[i] }
 return 0 }
fn main() { let t: [u64; 26] = [1; 26]
 println("{}", f(&t, 2000)) }
