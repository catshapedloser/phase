let ls = lines()
if ls.n == 0 { return }
let sep = get(&ls, 0)
for i in 1..ls.n {
  let s = get(&ls, i)
  if sep.len == 0 { println("{s}") }
  else { for p in s.split(sep) { println("{p}") } }
}
