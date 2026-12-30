// `&mut A` with A = str is opened one level too far
fn put<A>(x: &mut A, a: A) { *x = a }
fn main() -> i32 { let mut c = "a"; if true { let t = tensor<u8>[64](65); put(&mut c, bytes_to_str(t.as_flat(), 4)) }; println("{c}"); 0 }
