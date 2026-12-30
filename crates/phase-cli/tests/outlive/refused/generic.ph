fn id<T>(x: T) -> T { x }
fn make() -> str { let b = tensor<u8>[64](65); id(bytes_to_str(b.as_flat(), 64)) }
fn main() -> i32 { let s = make(); println("[{s}]"); 0 }
