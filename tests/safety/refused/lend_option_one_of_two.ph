// refused: E_TYPE_MISMATCH
fn poke(h: Option<&mut [i32]>) -> bool { match h { Some(p) => { p[1usize] = 2i32
  true }, None => false } }
fn mid(q: Option<&[i32]>, n: i64) -> bool { let r = if n > 1 { q } else { None }
  poke(r) }
pub fn main() -> i32 {
  let mut a: [i32; 8] = [1i32; 8]
  if mid(Some(&a), 3i64) { print_i64(0i64) }
  0i32
}
