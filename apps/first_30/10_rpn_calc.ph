for l in trimmed_lines() {
  let mut st = fvec()
  for t in l.words() {
    if is_float(t) { st.push(t.float()); continue }
    if st.n < 2 { st.push(1.0 / 0.0); break }
    let (b, a) = (st.pop(), st.pop())
    st.push(match t { "+" => a + b, "-" => a - b, "*" => a * b, "/" => a / b, _ => 1.0 / 0.0 })
  }
  if st.n == 1 && is_finite(st.last()) { println("{st.last():.2}") } else { println("ERR") }
}
