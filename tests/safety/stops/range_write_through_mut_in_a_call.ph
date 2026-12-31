// stops: index out of bounds
#noinline
fn set(p: &mut u64, v: u64) { *p = v }
#noinline
fn f(c: u64, t: &[u64; 16]) -> u64 {
    let mut x: u64 = 3
    let p = &mut x
    if x < 10 {
        set(p, c)
        return t[x]
    }
    return 0
}
fn main() { let t: [u64; 16] = [1; 16]
 println("{}", f(200, &t)) }
