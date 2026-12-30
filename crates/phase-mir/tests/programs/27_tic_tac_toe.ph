let mut bd = tensor<char>[9]('.')
let mut sc = tensor<i64>[8](0)
let mut moves = 0
let mut d = 1
let mut win = '.'
for l in trimmed_lines() {
  let p = parse_int(l)
  if win == '.' && p >= 0 && p < 9 && bd[p] == '.' {
    let t = if d > 0 { 'X' } else { 'O' }
    bd[p] = t
    moves += 1
    let r = p / 3
    let c = p % 3
    sc[r] += d
    sc[3 + c] += d
    if r == c { sc[6] += d }
    if r + c == 2 { sc[7] += d }
    for k in 0..8 {
      if sc[k] == 3 * d { win = t }
    }
    d = -d
  }
}
for r in 0..3 { println("{bd[r * 3]}|{bd[r * 3 + 1]}|{bd[r * 3 + 2]}") }
if win != '.' { println("Winner: {win}") }
else if moves == 9 { println("DRAW") }
else { println("IN_PROGRESS") }
