let ls = trimmed_lines()
if ls.n == 0 { return }
let h = nums(ls[0])
let mut g = grid(h[1], h[2])
for r in 0..h[1] {
  let row = ls[r + 1]
  for c in 0..min(h[2], row.len) { if row[c] == '#' { grid_set(&mut g, r, c, 1) } }
}
for st in 0..h[0] {
  let mut nxt = grid(h[1], h[2])
  for r in 0..h[1] {
    for c in 0..h[2] {
      let nb = grid_neighbors(&g, r, c)
      if nb == 3 || (nb == 2 && grid_get(&g, r, c) == 1) { grid_set(&mut nxt, r, c, 1) }
    }
  }
  g = nxt
}
let mut alive = 0
for r in 0..h[1] {
  for c in 0..h[2] {
    let v = grid_get(&g, r, c)
    alive += v
    if v == 1 { print("#") } else { print(".") }
  }
  println("")
}
println("alive: {alive}")
