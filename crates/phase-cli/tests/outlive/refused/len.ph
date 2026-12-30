struct Q { len: str }
fn main() -> i32 { let mut b = tensor<u8>[64](65); let q = Q(bytes_to_str(b.as_flat(), 4)); b = tensor<u8>[64](66); let s = q.len; println("{s}"); 0 }
