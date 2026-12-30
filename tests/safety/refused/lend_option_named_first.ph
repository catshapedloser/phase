// refused: E_TYPE_MISMATCH
fn poke(h: Option<&mut [i32]>) -> bool { match h { Some(p) => { p[1usize] = 2i32
  true }, None => false } }
fn mid(q: &[i32]) -> bool { let s = Some(q)
  poke(s) }
pub fn main() -> i32 {
  let mut a: [i32; 8] = [1i32; 8]
  if mid(&a) { print_i64(0i64) }
  0i32
}
