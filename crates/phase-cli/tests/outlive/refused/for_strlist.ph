// the items of a library list are new in each round, the check takes them for part of the list
fn main() -> i32 { let mut xs = sl_new(); sl_push_str(&mut xs, "AAAA"); let z = tensor<u8>[64](1); let mut s = z.as_flat(); for q in xs { s = q.as_flat() }; println("{s[1]}"); 0 }
