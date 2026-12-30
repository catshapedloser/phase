let rows = text_lines()
if !rows.valid { return 1 }
if rows.n == 0 { return }
let mut lim = 0
if !try_saturating_int(&rows.line(0), &mut lim) { return 1 }
for i in 1..rows.n {
  if rows.width[i] > lim { sayln(&rows.line(i)) }
}
