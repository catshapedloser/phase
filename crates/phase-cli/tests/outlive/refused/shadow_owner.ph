fn main() -> i32 {
  let mut s = "x"
  for i in 0..2 { let l = sb_new(); s = bytes_to_str(l.data.as_flat(), 3) }
  println("[{s}]")
  0
}
