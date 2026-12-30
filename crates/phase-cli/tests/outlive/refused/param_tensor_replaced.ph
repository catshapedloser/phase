fn go(b: &mut tensor<u8>[64]) -> i64 { let s = b.as_flat(); *b = tensor<u8>[64](7); s[1] as i64 }
fn main() -> i32 { let mut b = tensor<u8>[64](1); println("{go(&mut b)}"); 0 }
