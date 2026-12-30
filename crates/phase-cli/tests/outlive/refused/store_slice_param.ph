fn fill(d: &mut [str]) { let b = tensor<u8>[64](65); d[0] = bytes_to_str(b.as_flat(), 64) }
fn main() -> i32 { let mut n = ["a", "b"]; fill(&mut n[0..2]); println("[{n[0]}]"); 0 }
