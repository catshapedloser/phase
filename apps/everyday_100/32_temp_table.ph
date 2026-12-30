for s in lines() {
  let w = s.words()
  if w.n < 3 { continue }
  let mut c = get_int(&w, 0)
  let end = get_int(&w, 1)
  let step = get_int(&w, 2)
  while c <= end {
    let f = (c as f64) * 9.0 / 5.0 + 32.0
    println("{c}C = {f:.1}F")
    c += step
  }
}
