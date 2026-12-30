// Test 41: Top-level type aliases, enum declarations, and nested lexical block expressions
type Word = i64
type Count = usize

enum StageKind {
  Lex,
  Parse,
  Emit
}

pub fn add_words(a: Word, b: Word) -> Word {
  let base: Word = a + b;
  {
    let bonus: Word = 100
    let inner: Word = base * 2 + bonus
    inner
  }
}

#test
fn test_type_enum_and_blocks() {
  assert(add_words(10, 15) == 150)
  let mut s: Word = 0;
  {
    let step: Word = 7
    s += step * 3
  }
  assert(s == 21)
}

pub fn main() -> Word {
  let x: Word = add_words(10, 15)
  let mut acc: Word = 0
  for i in 0usize..4usize {
    {
      let v: Word = (i as Word) * 10
      acc += v
    }
  }
  // x = 150, acc = 0+10+20+30 = 60 -> 210
  x + acc
}
