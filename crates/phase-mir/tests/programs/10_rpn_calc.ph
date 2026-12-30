for l in trimmed_lines() {
  let ws = words(l)
  let mut st = fvec()
  for t in ws {
    let mut v = 0.0
    if !try_float(t, &mut v) {
      if st.n < 2 {
        st.n = 0
        break
      }
      let b = vf_pop(&mut st)
      let a = vf_pop(&mut st)
      v = match t {
        "+" => a + b
        "-" => a - b
        "*" => a * b
        "/" => a / b
        _ => {
          st.n = 0
          break
        }
      }
    }
    if !is_finite(v) {
      st.n = 0
      break
    }
    vf_push(&mut st, v)
  }
  if st.n == 1 { println("{round_to(st.data[0], 2):.2}") }
  else { println("ERR") }
}
