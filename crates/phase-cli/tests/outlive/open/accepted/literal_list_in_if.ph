// prints: 2
fn main() -> i32 { let n = cli_arg_count(); let s: &[i64] = if n > 0 { &[1, 2] } else { &[3, 4] }; println("{s[n]}"); 0 }
