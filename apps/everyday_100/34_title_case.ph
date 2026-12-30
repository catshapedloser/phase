let mut out = buf()
let mut nw = true
for c in stdin() {
  if c == b'\r' { continue }
  if is_alpha(c) {
    out.push(if nw { upper_byte(c) } else { lower_byte(c) })
    nw = false
  } else { out.push(c); nw = true }
}
say(&out.bytes())
