type V = &[u8]
fn go(t: &tensor<u8>[64]) -> V { t }
fn main() -> i32 { let mut t = tensor<u8>[64](65); let r = &mut t; let s = go(r); *r = tensor<u8>[64](66); println("{s[1]}"); 0 }
