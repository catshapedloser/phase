fn r(n: i64, b: &[u8]) -> &[u8] { if n == 0 { b } else { let t = tensor<u8>[64](65); r(n - 1, t.as_flat()) } }
fn main() -> i32 { let z = tensor<u8>[64](1); let s = r(2, z.as_flat()); println("{s[1]}"); 0 }
