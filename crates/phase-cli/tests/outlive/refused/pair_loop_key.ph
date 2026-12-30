// `k` is a copy of the key that is freed after each round.
fn main() -> i32 {
    let mut words = sm_new()
    sm_add(&mut words, "a long first name", 1)
    let mut last = ""
    for (k, n) in words {
        if n > 0 { last = bytes_to_str(k.as_flat(), k.len) }
    }
    println(last)
    0
}
