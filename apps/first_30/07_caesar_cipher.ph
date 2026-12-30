fn turn(c: u8, first: char, n: i64) -> u8 { ((c - first as u8) as i64 + n) % 26 as u8 + first as u8 }
let ls = lines()
let n = if ls.n > 0 { (ls[0].int() % 26 + 26) % 26 } else { 0 }
for l in ls.from(1) {
  println(l.map(|c| if is_upper(c) { turn(c, 'A', n) } else if is_lower(c) { turn(c, 'a', n) } else { c }))
}
