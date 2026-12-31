// stops: index out of bounds
#noinline
fn f(n: u8, i: u64, t: &mut [u64; 256]) -> u64 {
    if n > i {
        t[i] = 7
        return 1
    }
    return 0
}
fn main() { let mut t: [u64; 256] = [1; 256]
 println("{}", f(9, 257, &mut t)) }
