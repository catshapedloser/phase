// prints: bb 2 seven 7
// fixed: 0be5cfe constant tables hold words, characters and choices
enum Op { Add, Num(i64) }
struct Key { ch: char, op: Op, name: str }
const PAIRS: [(str, i64); 2] = [("a", 1i64), ("bb", 2i64)]
const KEYS: [Key; 2] = [Key { ch: '+', op: Op::Add, name: "plus" }, Key { ch: '7', op: Op::Num(7i64), name: "seven" }]
fn value(op: Op) -> i64 { match op { Op::Add => 0i64, Op::Num(n) => n } }
fn main() -> i32 {
  let (word, n) = PAIRS[1]
  println(word)
  println(n)
  println(KEYS[1].name)
  println(value(KEYS[1].op))
  return 0
}
