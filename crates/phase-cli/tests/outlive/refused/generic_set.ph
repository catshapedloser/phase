fn set<T>(a: &mut T, b: T) { *a = b }
fn main() -> i32 { let mut t = tensor<u8>[64](65); let s = t.as_flat(); set(&mut t, tensor<u8>[64](66)); println("{s[1]}"); 0 }
