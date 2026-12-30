let rows = text_lines()
if !rows.valid { return 1 }
if rows.n == 0 { return }
println(if rows.is_sorted() { "yes" } else { "no" })
