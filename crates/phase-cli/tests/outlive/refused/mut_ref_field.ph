struct Box2 { t: tensor<u8>[64] }
fn swap_in(b: &mut Box2) { b.t = tensor<u8>[64](9) }
fn main() -> i32 {
  let mut b = Box2(tensor<u8>[64](1))
  let s = b.t.as_flat()
  swap_in(&mut b)
  println("{s[0]}")
  0
}
