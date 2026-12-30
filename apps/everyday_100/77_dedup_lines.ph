let mut seen = set()
for s in lines() {
  if seen.add(s) { println("{s}") }
}
