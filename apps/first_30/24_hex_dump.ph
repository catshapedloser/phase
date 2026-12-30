let s = stdin()
for row in 0..(s.len + 15) / 16 {
  let ch = s.slice(row * 16, row * 16 + 16)
  println("{row * 16:08x}  {format_hex(ch)}{repeat(' ', (16 - ch.len) * 3)}  |{ascii_preview(ch)}|")
}
