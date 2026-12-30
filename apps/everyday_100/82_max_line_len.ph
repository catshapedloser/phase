let rows = text_lines()
if !rows.valid { return 1 }
if rows.n > 0 { println("{rows.width.max()}") }
