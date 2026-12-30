fn rval(b: u8) -> i64 {
  if b == b'I' { 1 } else if b == b'V' { 5 } else if b == b'X' { 10 }
  else if b == b'L' { 50 } else if b == b'C' { 100 }
  else if b == b'D' { 500 } else if b == b'M' { 1000 } else { 0 }
}
fn main() {
  for raw in lines() {
    let s = to_upper(trim(raw))
    if s.len == 0 { continue }
    let mut tot = 0
    let mut ok = true
    for i in 0..s.len {
      let v = rval(s[i])
      if v == 0 { ok = false; break }
      let nv = if i + 1 < s.len { rval(s[i + 1]) } else { 0 }
      tot += if nv > v { -v } else { v }
    }
    if ok { println("{s} = {tot}") } else { println("{s} = INVALID") }
  }
}
