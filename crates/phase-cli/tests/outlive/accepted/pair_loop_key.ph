// prints: 5|16|1
// The key is used in its own round, and copied when it has to last.
fn main() -> i32 {
    let mut words = sm_new()
    sm_add(&mut words, "one", 1)
    let mut all = sl_new()
    for (k, n) in words {
        if n > 0 { sl_push(&mut all, k.as_flat()) }
    }
    let list = [5i64, 6]
    for (i, x) in list { print_i64(i * 10 + x) }
    print_i64(all.n as i64)
    0
}
