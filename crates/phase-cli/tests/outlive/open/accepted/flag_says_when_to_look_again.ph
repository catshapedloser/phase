// a flag makes sure that the view is taken again, and the check does not follow flags
fn txt(s: &[u8]) -> str { bytes_to_str(s, s.len) }
fn view(b: &StrBuf) -> str { txt(b.data.as_flat()[0..b.n]) }
fn main() -> i32 {
  let mut data = sb_new()
  sb_push_str(&mut data, "abc")
  let mut cached = ""
  let mut dirty = true
  for i in 0..10 {
    if dirty { cached = view(&data); dirty = false }
    println("{cached}")
    if i % 3 == 0 { sb_push_str(&mut data, "0123456789012345678901234567890"); dirty = true }
  }
  0
}
