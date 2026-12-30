let rows = text_lines()
if !rows.valid { return 1 }
if rows.n == 0 { return }
let b = rows.longest()
println("{rows.width[b]}: {rows.line(b)}")
