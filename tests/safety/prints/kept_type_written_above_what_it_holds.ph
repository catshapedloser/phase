// prints: 1 4 2 8 1234 9
// fixed: 1c2bfd4 a type written above the one it holds counted 8 bytes for it
pub struct Hold { pub how: i32, pub big: Big }
pub enum Pick { Yes(Big), No }
pub struct Big { pub a: i64, pub b: i64, pub c: i64, pub d: i64 }
fn worth(p: Pick) -> i64 { match p { Pick::Yes(b) => b.a * 1000 + b.b * 100 + b.c * 10 + b.d, Pick::No => 9 } }
pub fn main() -> i32 {
  let h = Hold(1i32, Big(1, 2, 3, 4)); let g = Hold(2i32, Big(5, 6, 7, 8))
  println("{h.big.a} {h.big.d} {g.how} {g.big.d}")
  println("{worth(Pick::Yes(Big(1, 2, 3, 4)))} {worth(Pick::No)}")
  0
}
