// prints: [AAAA]
fn view(b: &[u8]) -> str { bytes_to_str(b, b.len) }
fn main() -> i32 { let b = tensor<u8>[4](65); let s = view(b.as_flat()); println("[{s}]"); 0 }
