// prints: 1 2 3 7
// A struct's name in front of `{` is not always a struct: here it is a variable, and the `{` opens a block.
copy struct step { kind: i64, out: i64 }
fn main() {
  let mut step = 5i64
  if 6i64 < step { print_i64(0i64) } else { print_i64(1i64) }
  if 4i64 < step {
  } else {
  }
  while 4i64 < step { print_i64(2i64)
    step = 2i64 }
  for i in 1i64..step { print_i64(i + 2i64) }
  print_i64(step { kind: 7i64, out: 1i64 }.kind)
}
