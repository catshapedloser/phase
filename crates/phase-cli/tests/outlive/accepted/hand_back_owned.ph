// prints: 66
fn make() -> tensor<u8>[8] { let mut b = tensor<u8>[8](65); { let mut m = b.as_flat_mut(); m[0] = 66 }; b }
fn main() -> i32 { let t = make(); println("{t[0]}"); 0 }
