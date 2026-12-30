let code = stdin() |> filter_bytes_in("+-><[].")
let mut jump = tensor<i64>[code.len](0)
let mut st = vec()
for i in 0..code.len {
  if code[i] == '[' { vi_push(&mut st, i) }
  else if code[i] == ']' {
    let j = vi_pop(&mut st)
    jump[i] = j
    jump[j] = i
  }
}
let mut tape = tensor<u8>[30000](0)
let mut ptr = 0
let mut ip = 0
while ip < code.len {
  match code[ip] {
    '+' => { tape[ptr] += 1 }
    '-' => { tape[ptr] -= 1 }
    '>' => { ptr = (ptr + 1) % 30000 }
    '<' => { ptr = (ptr + 29999) % 30000 }
    '.' => print("{tape[ptr] as char}")
    '[' => if tape[ptr] == 0 { ip = jump[ip] }
    ']' => if tape[ptr] != 0 { ip = jump[ip] }
    _ => {}
  }
  ip += 1
}
