let mut col = -1
let mut ln = 0
let mut tot = 0.0
for s in lines() {
  if trim(s).len == 0 { continue }
  if ln == 0 { col = parse_int(s) }
  else if ln >= 2 {
    let ps = s.fields(',')
    if col >= 0 && (col as usize) < ps.n { tot += get_float(&ps, col as usize) }
  }
  ln += 1
}
if ln > 0 { println("{tot:.2}") }
