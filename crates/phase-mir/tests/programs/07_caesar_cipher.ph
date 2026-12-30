let ls = lines()
if ls.n == 0 { return }
let sh = ((int(ls[0]) % 26 + 26) % 26) as u8
for i in 1..ls.n {
  let l = ls[i]
  for j in 0..l.len {
    let mut c = l[j]
    if is_alpha(c) {
      let b = if is_upper(c) { 'A' as u8 } else { 'a' as u8 }
      c = b + (c - b + sh) % 26
    }
    print("{c as char}")
  }
  println("")
}
