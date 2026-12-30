let ls = trimmed_lines()
if ls.n == 0 { return }
let xs = ls[0].ints()
for l in ls.from(1) {
  let i = xs.bsearch(l.int())
  if i >= 0 { println("{l}: found at {i}") } else { println("{l}: missing") }
}
