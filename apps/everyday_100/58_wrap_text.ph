let ls = lines()
if ls.n == 0 { return }
let w = get_int(&ls, 0)
for i in 1..ls.n {
  let mut out = buf()
  let mut col = 0
  for wd in get(&ls, i).words() {
    let wl = wd.len as i64
    if col == 0 { out.push_bytes(wd); col = wl }
    else if col + 1 + wl <= w { out.push(b' '); out.push_bytes(wd); col += 1 + wl }
    else { out.push(b'\n'); out.push_bytes(wd); col = wl }
  }
  println("{out.bytes()}")
}
