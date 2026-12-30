fn view(b: &[u8]) -> str { bytes_to_str(b, b.len) }
fn mk() -> str { let b = tensor<u8>[64](65); b.as_flat() |> view() }
fn main() -> i32 { let s = mk(); println("[{s}]"); 0 }
