fn same(b: &[u8]) -> &[u8] { b }
fn apply(f: fn(&[u8]) -> &[u8], b: &[u8]) -> &[u8] { f(b) }
fn mk() -> &[u8] { let b = tensor<u8>[64](65); apply(same, b.as_flat()) }
fn main() -> i32 { let s = mk(); println("{s[1]}"); 0 }
