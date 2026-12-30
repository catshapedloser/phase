// Go | tasks that talk through a channel
// prints: 45
fn main() -> i32 {
  let ch = channel<i64>(4)
  go { for i in 0..10 { ch.send(i) } ch.close() }
  let mut n = 0
  for v in ch { n += v }
  println("{n}")
  0
}
