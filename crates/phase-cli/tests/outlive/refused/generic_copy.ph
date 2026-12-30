fn get<T>(a: &T) -> T { *a }
fn main() -> i32 { let mut t = tensor<u8>[64](65); let a = get(&t); t = tensor<u8>[64](66); println("{a[1]}"); 0 }
