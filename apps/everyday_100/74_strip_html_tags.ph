let mut out = buf()
let mut in_tag = false
for c in stdin() {
  if c == b'\r' { continue }
  if c == b'<' { in_tag = true }
  else if c == b'>' { in_tag = false }
  else if !in_tag { out.push(c) }
}
say(&out.bytes())
