for s in lines() {
  let w = s.words()
  if w.n < 3 { continue }
  let bill = get_float(&w, 0)
  let tip = bill * get_float(&w, 1) / 100.0
  let total = bill + tip
  let each = total / (get_int(&w, 2) as f64)
  println("tip={tip:.2} total={total:.2} each={each:.2}")
}
