// prints: 4
fn main() -> i32 { let n = cli_arg_count(); let s: &[i64] = match n { 0 => &[1, 2], _ => &[3, 4] }; println("{s[n]}"); 0 }
