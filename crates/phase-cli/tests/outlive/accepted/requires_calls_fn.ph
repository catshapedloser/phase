// prints: 4
fn good(n: i64) -> bool { n > 0 }
fn half(n: i64) -> i64 requires good(n) { n / 2 }
fn main() -> i32 { let n = cli_arg_count() as i64; println("{half(n + 7)}"); 0 }
