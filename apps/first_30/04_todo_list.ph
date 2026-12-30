let mut texts = list()
let mut marks = list()
for l in nonempty_lines() {
  let cmd = l.before(" ")
  let arg = l.after(" ")
  let i = if cmd == "done" || cmd == "del" { arg.int() - 1 } else { 0 }
  match &cmd {
    "add" => {
      texts.push(arg)
      marks.push(" ")
      println("added #{texts.n}: {arg}")
    }
    "done" | "del" => {
      if i < 0 || i >= marks.n || marks[i] == "-" { println("missing #{i + 1}") }
      else if cmd == "done" {
        marks.set(i, "x")
        println("done #{i + 1}")
      } else {
        marks.set(i, "-")
        println("deleted #{i + 1}")
      }
    }
    "list" => {
      for (i, m) in marks { if m != "-" { println("[{m}] #{i + 1}: {texts[i]}") } }
      if marks.all(|m| m == "-") { println("(empty)") }
    }
    _ => println("unknown: {l}")
  }
}
