fn more(b: &mut StrBuf) { for i in 0..99 { sb_push_str(b, "xxxxxxxx") } }
fn main() -> i32 {
  let mut b = sb_new()
  sb_push_str(&mut b, "hello")
  let s = b.data.as_flat()
  more(&mut b)
  println("{s[0]}")
  0
}
