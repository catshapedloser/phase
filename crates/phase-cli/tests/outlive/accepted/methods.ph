// prints: 66 66|67|65|67|9 1|66
struct Keep { t: tensor<u8>[64], n: i64 }

impl Keep {
  fn reset(&mut self) { self.t = tensor<u8>[64](66) }
  fn swap(&mut self, t: tensor<u8>[64]) { self.t = t }
  fn look(&self) -> &[u8] { self.t.as_flat() }
  fn index(&self, i: i64) -> &[u8] { self.t.as_flat() }
  fn take(self) -> i64 { self.n }
  fn having(self, n: i64) -> Keep { Keep(self.t, n) }
  fn twin(&self) -> Keep { Keep(tensor<u8>[64](self.t[0]), self.n) }
  fn at(&self, s: &[u8], n: i64) -> u8 { s[n] }
}

fn twice(k: &mut Keep) -> u8 { k.reset(); let a = k.look()[1]; k.reset(); a }

fn main() -> i32 {
  let mut k = Keep(tensor<u8>[64](65), 1)
  let i = k.n
  k.reset()
  let s = k.look()
  println("{s[i]} {s[i + 1]}")
  k.swap(tensor<u8>[64](67))
  println("{k.look()[i]}")
  println("{Keep(tensor<u8>[64](65), 1).look()[i]}")
  let t = k[2]
  println("{t[i]}")
  let m = k.twin().having(9).take()
  println("{m} {k.twin().take()}")
  println("{twice(&mut k)}")
  0
}
