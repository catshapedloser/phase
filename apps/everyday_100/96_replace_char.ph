let ls = lines()
if ls.n < 2 { return }
let l0 = get(&ls, 0)
let l1 = get(&ls, 1)
if l0.len == 0 || l1.len == 0 { return }
for i in 2..ls.n {
  println("{replace_all(get(&ls, i), l0[0..1], l1[0..1])}")
}
