let mut bd = ".........".trim()
let mut turn = "X"
let mut win = ""
for p in stdin().ints() {
  if p < 0 || p >= 9 || bd[p] != '.' || win != "" { continue }
  bd[p] = str_byte(turn, 0)
  for l in "012 345 678 036 147 258 048 246".words() {
    let n = l.int()
    if bd[n / 100] == bd[p] && bd[n / 10 % 10] == bd[p] && bd[n % 10] == bd[p] { win = turn }
  }
  turn = if turn == "X" { "O" } else { "X" }
}
for r in 0..3 { println("{bd[r * 3] as char}|{bd[r * 3 + 1] as char}|{bd[r * 3 + 2] as char}") }
if win != "" { println("Winner: {win}") } else { println(if bd.contains(".") { "IN_PROGRESS" } else { "DRAW" }) }
