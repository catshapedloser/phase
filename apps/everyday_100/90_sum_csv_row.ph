for s in lines() {
  let t = trim(s)
  if t.len == 0 { continue }
  let mut sum = 0
  for f in t.fields(',') {
    let x = trim(f)
    if x.len > 0 { sum += parse_int(x) }
  }
  println("{sum}")
}
