let rows = text_lines()
if !rows.valid { return 1 }
for i in 0..rows.n { sayln(&rows.line(rows.n - 1 - i)) }
