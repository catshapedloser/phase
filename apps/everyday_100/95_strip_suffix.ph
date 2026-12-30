let ls = lines()
if ls.n == 0 { return }
let suf = get(&ls, 0)
for i in 1..ls.n {
  println("{strip_suffix_bytes(get(&ls, i), suf)}")
}
