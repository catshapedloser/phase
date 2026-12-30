// prints: 65 66
fn main() -> i32 { let b = tensor<u8>[64](65); let s = b.as_flat(); let b = tensor<u8>[64](66); println("{s[0]} {b[0]}"); 0 }
