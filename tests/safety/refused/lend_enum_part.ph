// refused: E_TYPE_MISMATCH
enum Slot { Full(&mut [i32]), Empty }
fn poke(h: Slot) -> bool { match h { Slot::Full(p) => { p[1usize] = 2i32
  true }, Slot::Empty => false } }
pub fn main() -> i32 {
  let mut a: [i32; 8] = [1i32; 8]
  if poke(Slot::Full(&a[0usize..8usize])) { print_i64(0i64) }
  0i32
}
