let ls = lines()
if ls.n == 0 { return }
let pre = get(&ls, 0)
for i in 1..ls.n {
  println("{strip_prefix_bytes(get(&ls, i), pre)}")
}
