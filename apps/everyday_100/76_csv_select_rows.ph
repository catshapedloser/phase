let ls = lines()
if ls.n < 2 { return }
let col = get_int(&ls, 0)
let val = get(&ls, 1)
for i in 2..ls.n {
  let s = get(&ls, i)
  let ps = s.fields(',')
  if col >= 0 && (col as usize) < ps.n && eq(get(&ps, col as usize), val) {
    println("{s}")
  }
}
