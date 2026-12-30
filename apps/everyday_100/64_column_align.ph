let mut rows = list()
let mut widths = vec()
for s in lines() {
  if trim(s).len == 0 { continue }
  push_str(&mut rows, s)
  let ps = s.fields(',')
  for j in 0..ps.n {
    let w = get(&ps, j).len
    if j >= widths.n { widths.push(w as i64) }
    else if w as i64 > widths[j] { widths.set(j, w as i64) }
  }
}
for r in rows {
  let mut out = list()
  let ps = r.fields(',')
  for j in 0..ps.n {
    push_str(&mut out, pad_right(get(&ps, j), widths[j] as usize, b' '))
  }
  let joined = out.join("  ")
  println("{trim_end_ws(joined)}")
}
