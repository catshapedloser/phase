let ls = nonempty_lines()
if ls.n == 0 { return }
let h = ls[0].ints()
let mut g = grid_of(&ls.slice(1, h[1] + 1), '#')
for step in 0..h[0] {
  let mut next = grid(h[1], h[2])
  for r in 0..h[1] { for c in 0..h[2] { next.set(r, c, ((g.neighbors(r, c) | g.get(r, c)) == 3) as i64) } }
  g = next
}
println(g.draw(".#"))
println("alive: {g.sum()}")
