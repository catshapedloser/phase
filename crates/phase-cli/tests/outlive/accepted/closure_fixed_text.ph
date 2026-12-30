// prints: other|letter|other|other
fn txt(s: &[u8]) -> str { bytes_to_str(s, s.len) }
fn main() -> i32 {
  let kind = |b: &[u8]| { if b[0] == 65 { "letter" } else { "other" } }
  let mut last = "none"
  for i in 0..3 {
    let line = tensor<u8>[4](64 + i as u8)
    last = kind(line.as_flat())
    println("{last}")
  }
  println("{last}")
  0
}
