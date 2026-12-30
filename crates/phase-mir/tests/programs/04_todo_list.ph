let mut st = buf()
let mut texts = list()
for l in nonempty_lines() {
  let p = first_field(l, ' ').len + 1
  let cmd = head(l, p)
  let arg = tail(l, p)
  match &cmd {
    "add " => {
      sb_push_ch(&mut st, ' ')
      sl_push(&mut texts, arg)
      println("added #{st.n}: {arg}")
    }
    "done " | "del " => {
      let tid = parse_int(arg)
      let idx = tid - 1
      if tid >= 1 && idx < st.n && st.data[idx] != '-' {
        if cmd == "done " {
          st.data[idx] = 'x' as u8
          println("done #{tid}")
        } else {
          st.data[idx] = '-' as u8
          println("deleted #{tid}")
        }
      } else {
        println("missing #{tid}")
      }
    }
    "list" => {
      let mut empty = true
      for j in 0..st.n {
        if st.data[j] != '-' {
          println("[{st.data[j] as char}] #{j + 1}: {texts[j]}")
          empty = false
        }
      }
      if empty { println("(empty)") }
    }
    _ => println("unknown: {l}")
  }
}
