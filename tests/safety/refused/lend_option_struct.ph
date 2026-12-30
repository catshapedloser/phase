// refused: E_TYPE_MISMATCH
struct P { x: i32 }
fn poke(h: Option<&mut P>) { match h { Some(p) => { p.x = 2i32 }, None => {} } }
pub fn main() -> i32 {
  let mut p = P { x: 1i32 }
  poke(Some(&p))
  print_i64(p.x as i64)
  0i32
}
