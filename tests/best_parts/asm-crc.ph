// Assembly | one chip instruction, called safely
// prints: 3421780262
use std::arch::{crc32}
fn main() -> i32 {
  let t = "123456789"
  let c = crc32(&t)
  println("{c}")
  0
}
