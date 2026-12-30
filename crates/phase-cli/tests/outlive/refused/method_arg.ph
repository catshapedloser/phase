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

fn renew(k: &mut Keep) -> i64 { k.reset(); 1 }

fn main() -> i32 {
  let mut k = Keep(tensor<u8>[64](65), 1)
  let i = k.n
  let q = k.twin()
  println("{q.at(k.look(), renew(&mut k))}")
  0
}
