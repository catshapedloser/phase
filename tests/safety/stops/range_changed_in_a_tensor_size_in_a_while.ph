// stops: index out of bounds
#noinline
fn f(k: usize, s: &[u64]) -> u64 {
    let mut i: usize = 3
    let mut t: u64 = 0
    let mut j: usize = 0
    if s.len < 16 { return 0 }
    while j < k {
        t += s[i]
        let z = tensor<f32>[({ i = 200; 4 })](0.0)
        j += 1
    }
    return t
}
fn main() { let t: [u64; 16] = [1; 16]
 println("{}", f(3, &t)) }
