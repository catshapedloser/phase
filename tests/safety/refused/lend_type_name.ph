// refused: E_TYPE_MISMATCH
type V = Option<&mut [i32]>
fn poke(h: V) -> bool { match h { Some(p) => { p[1usize] = 2i32
  true }, None => false } }
pub fn main() -> i32 {
  let mut a: [i32; 8] = [1i32; 8]
  if poke(Some(&a)) { print_i64(0i64) }
  0i32
}
