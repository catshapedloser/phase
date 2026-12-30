let ls = lines()
if ls.n == 0 { return }
let col = get_int(&ls, 0)
for i in 1..ls.n {
  let ps = get(&ls, i).fields(',')
  if col >= 0 && (col as usize) < ps.n { println("{get(&ps, col as usize)}") }
  else { println("") }
}
