// stops: index out of bounds
#noinline
fn f(n: u128) -> u64 {
    let mut t: u64 = 0
    region r {
        let s: &mut [u64] = alloc<u64>(n) in r
        for i in 0..n {
            t = t + s[i]
            if i > 400 { return t }
        }
    }
    return t
}
fn main() { println("{}", f(18446744073709551620)) }
