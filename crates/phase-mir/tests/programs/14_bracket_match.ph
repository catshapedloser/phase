for l in lines() {
  let mut st = vec()
  let mut bad = l.len
  for j in 0..l.len {
    let k = index_str(l[j], "([{)]}")
    if k >= 0 {
      if k < 3 { vi_push(&mut st, k + 1) }
      else if vi_pop(&mut st) != k - 2 {
        bad = j
        break
      }
    }
  }
  if bad < l.len || st.n > 0 { println("BAD {bad}") }
  else { println("OK") }
}
