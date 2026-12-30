fn mkt(v: u8) -> tensor<u8>[64] { tensor<u8>[64](v) }
fn main() -> i32 { let mut b = mkt(65); let x = b[{ b = mkt(66); 1 }]; println("{x}"); 0 }
