type V = &[u8]
fn main() -> i32 { let z = tensor<u8>[64](1); let mut s = z.as_flat(); if true { let t = tensor<u8>[64](65); let q: V = t; s = q }; println("{s[1]}"); 0 }
