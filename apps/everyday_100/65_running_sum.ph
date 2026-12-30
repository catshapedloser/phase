let mut tot = 0
for s in lines() {
  let t = trim(s)
  if t.len == 0 { continue }
  tot += parse_int(t)
  println("{tot}")
}
