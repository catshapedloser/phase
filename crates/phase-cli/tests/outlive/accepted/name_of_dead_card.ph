// prints: kept
struct Card { name: str, n: i64 }
fn name_of(c: &Card) -> str { c.name }
fn main() -> i32 {
  let mut s = "x"
  if true { let c = Card("kept", 1); s = name_of(&c) }
  println("{s}")
  0
}
