let ls = lines()
if ls.n == 0 { return }
let pat = get(&ls, 0)
for i in 1..ls.n {
  let s = get(&ls, i)
  if s.contains(pat) { println("{s}") }
}
