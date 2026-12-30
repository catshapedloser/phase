let rows = text_lines()
if !rows.valid { return 1 }
for i in 0..rows.n {
  let s = rows.line(i)
  println("{if s.len == 0 { 0 } else { count_char(s, ',') + 1 }}")
}
