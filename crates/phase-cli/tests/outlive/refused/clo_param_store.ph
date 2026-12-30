struct Card { name: str, n: i64 }
fn main() -> i32 { let mut c = Card("x", 1); let f = |q: &mut Card| { let b = tensor<u8>[64](65); q.name = bytes_to_str(b.as_flat(), 4); 1 }; println("{f(&mut c)}"); println("{c.name}"); 0 }
