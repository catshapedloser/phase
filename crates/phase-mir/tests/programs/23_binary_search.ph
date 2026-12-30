let ls = trimmed_lines()
if ls.n == 0 { return }
let arr = ints(ls[0])
for i in 1..ls.n {
  let q = int(ls[i])
  let idx = bsearch(&arr, q)
  if idx >= 0 { println("{q}: found at {idx}") } else { println("{q}: missing") }
}
