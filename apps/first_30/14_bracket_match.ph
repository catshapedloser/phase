for l in lines() {
  let mut st = vec()
  let mut bad = l.len
  for (i, c) in l {
    let k = index_str(c, "([{)]}")
    if k >= 0 && k < 3 { st.push(k + 3) }
    else if k >= 3 && (st.n == 0 || st.pop() != k) {
      bad = i
      break
    }
  }
  if bad < l.len || st.n > 0 { println("BAD {bad}") } else { println("OK") }
}
