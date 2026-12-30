struct C { name: str }
fn set(c: &mut C, s: str) { c.name = s }
fn go(c: &mut C) { let b = tensor<u8>[64](65); set(c, bytes_to_str(b.as_flat(), 64)) }
fn main() -> i32 { let mut c = C("x"); go(&mut c); println("[{c.name}]"); 0 }
