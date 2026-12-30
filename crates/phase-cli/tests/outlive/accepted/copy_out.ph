// prints: 65
fn mk() -> tensor<u8>[64] { let b = tensor<u8>[64](65); let s = b.as_flat(); let mut o = tensor<u8>[64](0); for i in 0..64 { o[i] = s[i] }; o }
fn main() -> i32 { let t = mk(); println("{t[3]}"); 0 }
