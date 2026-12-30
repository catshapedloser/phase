// prints: ann BOB 3 ann 13 7
// The build copies the text so far before a call in the braces runs, `stop` ends an arm, and
// what `a..b` was worked out from is freed with the block around the loop.
fn grow(xs: &mut StrList) -> i64 {
  xs.push("more")
  xs.n
}

fn main() {
  let mut names = "ann bob".words()
  let first = format("{names[0]}")
  let line = format("{first} {names[1].upper()} {grow(&mut names)} {names[0]}")
  let size = match line.len {
    0 => stop("nothing to say: {first.upper()}"),
    n => n,
  }
  for i in 0..format("{first}!").len {
    names.push(format("{i}{first.upper()}{line.lower()}"))
  }
  println("{line} {size} {names.n}")
}
