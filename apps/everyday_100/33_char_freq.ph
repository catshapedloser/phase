let s = stdin()
let t = s.lower()
if s.len > 0 && t.len == 0 { return 1 }
let mut c = zeros(26)
for ch in t { if is_lower(ch) { c[(ch - b'a') as usize] += 1 } }
let az = "abcdefghijklmnopqrstuvwxyz".as_bytes()
for i in 0..26 { if c[i] > 0 { println("{az[i..(i + 1)]}: {c[i]}") } }
