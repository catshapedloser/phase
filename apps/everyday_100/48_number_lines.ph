let rows = text_lines()
if !rows.valid { return 1 }
for i in 0..rows.n { println("{i + 1}: {rows.line(i)}") }
