// prints: alpha
fn txt(s: &[u8]) -> str { bytes_to_str(s, s.len) }
fn view(b: &StrBuf) -> str { txt(b.data.as_flat()[0..b.n]) }
fn main() -> i32 {
  let mut bufs = [sb_new(), sb_new()]
  sb_push_str(&mut bufs[0], "alpha")
  let a = view(&bufs[0])
  sb_push_str(&mut bufs[1], "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx")
  println("{a}")
  0
}
