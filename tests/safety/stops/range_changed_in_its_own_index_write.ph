// stops: index out of bounds
#noinline
fn f(k: usize, s: &mut [u64]) {
    let mut i: usize = k
    if s.len < 8 { return }
    s[i + ({ i = 0; i } & 7)] = 77
}
fn main() { let mut t: [u64; 16] = [1; 16]
 let mut u: [u64; 16] = [1; 16]
 f(17, &mut t)
 println("{} {}", t[0], u[1]) }
