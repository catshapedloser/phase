let rows = text_lines()
if !rows.valid { return 1 }
if rows.n == 0 || rows.width[0] == 0 { return }
let ch = utf8_first_cp(&rows.line(0))
println("{rows.count_cp(1, ch)}")
