for l in trimmed_lines() {
  let w = words(l)
  if w.n < 5 { continue }
  let a = parse_int(w[1])
  let b = parse_int(w[3])
  for k in 1..=parse_int(w[0]) {
    if k > 1 { print(" ") }
    if k % a == 0 { print("{w[2]}") }
    if k % b == 0 { print("{w[4]}") }
    if k % a != 0 && k % b != 0 { print("{k}") }
  }
  println("")
}
