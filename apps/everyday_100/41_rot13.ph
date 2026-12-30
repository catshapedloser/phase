let mut out = buf()
for c in stdin() {
  if c == b'\r' { continue }
  if is_upper(c) { out.push(b'A' + (c - b'A' + 13) % 26) }
  else if is_lower(c) { out.push(b'a' + (c - b'a' + 13) % 26) }
  else { out.push(c) }
}
say(&out.bytes())
