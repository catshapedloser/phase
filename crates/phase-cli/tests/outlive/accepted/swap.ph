// prints: 2 1
fn main() -> i32 { let mut a = tensor<u8>[64](1); let mut b = tensor<u8>[64](2); let t = a; a = b; b = t; println("{a[0]} {b[0]}"); 0 }
