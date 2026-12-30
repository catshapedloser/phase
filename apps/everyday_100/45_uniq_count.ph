let mut prev = buf()
let mut has = false
let mut cnt = 0
for s in lines() {
  if has && eq(prev.bytes(), s) { cnt += 1 }
  else {
    if has { println("{cnt} {prev.bytes()}") }
    prev.clear()
    prev.push_bytes(s)
    cnt = 1
    has = true
  }
}
if has { println("{cnt} {prev.bytes()}") }
