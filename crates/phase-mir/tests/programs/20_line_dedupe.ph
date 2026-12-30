let ls = nonempty_lines()
let mut seen = set()
for l in ls {
  if ss_add(&mut seen, l) { println("{l}") }
}
println("unique: {seen.items.n} dropped: {ls.n - seen.items.n}")
