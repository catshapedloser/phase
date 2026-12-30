let ls = lines()
if ls.n == 0 { return }
let key = get(&ls, 0)
for i in 1..ls.n {
  let s = get(&ls, i)
  if s.contains("=") && eq(s.before("="), key) {
    println("{s.after(\"=\")}")
    break
  }
}
