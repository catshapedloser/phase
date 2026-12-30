// prints: a 198 65
struct Row { name: str, body: &[u8], n: i64 }
fn mkt(v: u8) -> tensor<u8>[64] { tensor<u8>[64](v) }
fn main() -> i32 {
  let t = mkt(65)
  let mut r = Row("a", t.as_flat(), 0)
  for i in 0..3 {
    let tmp = mkt(66)
    r.body = tmp.as_flat()
    r.n += r.body[0] as i64
    r.body = t.as_flat()
  }
  println("{r.name} {r.n} {r.body[1]}")
  0
}
