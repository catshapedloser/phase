// stops: index out of bounds
#noinline
fn g(a: u64) -> u64 { return a }
#noinline
fn f(s: &[u64], k: usize) -> u64 { if s.len < 8 { return 0 }
 let mut i = k
 return g(match k { 1 => 1, _ => s[i + ({ i = 0; i } & 7)] }) + 1 }
fn main() { let t: [u64; 26] = [1; 26]
 println("{}", f(&t, 2000)) }
