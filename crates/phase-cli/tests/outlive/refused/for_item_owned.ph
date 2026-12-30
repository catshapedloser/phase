// a loop hands out items that own memory, and the list still frees them
fn eat(t: tensor<u8>[64]) -> i64 { t[0] as i64 }
fn main() -> i32 { let ts = [tensor<u8>[64](65)]; for t in ts { eat(t) }; println("{ts[0][1]}"); 0 }
