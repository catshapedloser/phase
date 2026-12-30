struct P { s: &[u8], m: &mut tensor<u8>[64] }
fn go(p: P) -> i64 { *p.m = tensor<u8>[64](66); p.s[1] as i64 }
fn main() -> i32 { let mut k = tensor<u8>[64](65); let s = k.as_flat(); println("{go(P(s, &mut k))}"); 0 }
