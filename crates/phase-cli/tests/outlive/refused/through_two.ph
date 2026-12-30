fn inner(b: &tensor<u8>[64]) -> &[u8] { b.as_flat() }
fn outer(b: &tensor<u8>[64]) -> &[u8] { inner(b) }
fn main() -> i32 {
  let z = tensor<u8>[64](1)
  let mut s = outer(&z)
  for i in 0..2 { let q = tensor<u8>[64](7); s = outer(&q) }
  println("{s[1]}")
  0
}
