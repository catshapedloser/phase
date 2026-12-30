let ls = lines()
if ls.n < 2 { return }
let old = get(&ls, 0)
let rep = get(&ls, 1)
for i in 2..ls.n {
  println("{replace_all(get(&ls, i), old, rep)}")
}
