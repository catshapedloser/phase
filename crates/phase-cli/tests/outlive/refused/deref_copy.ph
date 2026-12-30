// `let a = *r` copies something that owns memory, so two values free it
fn main() -> i32 { let mut x = tensor<u8>[64](65); let r = &mut x; let a = *r; *r = tensor<u8>[64](66); println("{a[1]}"); 0 }
