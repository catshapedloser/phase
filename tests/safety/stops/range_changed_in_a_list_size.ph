// stops: index out of bounds
#noinline
fn f(k: usize) -> u64 {
    region r {
        let mut n: usize = 4
        let a = alloc<u64>(n + ({ n = 1000; n } & 7)) in r
        if k < 1000 { return a[k] }
    }
    return 0
}
fn main() { println("{}", f(900)) }
