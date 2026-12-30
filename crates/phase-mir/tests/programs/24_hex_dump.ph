let s = stdin()
let mut off = 0
while off < s.len {
  let ch = slice_copy(s, off, off + 16)
  println("{off:08x}  {format_hex(ch)}{repeat(' ', (16 - ch.len) * 3)}  |{ascii_preview(ch)}|")
  off += 16
}
