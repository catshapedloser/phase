for l in trimmed_lines() {
  let w = words(l)
  if w.n != 3 {
    eprintln("expected: <val> <src> <dst>")
    return 1
  }
  let mut v = 0.0
  if !try_float(w[0], &mut v) {
    eprintln("expected a number")
    return 1
  }
  let a = w[1]
  let b = w[2]
  let out = match (&a, &b) {
    ("C", "F") => v * 9.0 / 5.0 + 32.0
    ("F", "C") => (v - 32.0) * 5.0 / 9.0
    ("C", "K") => v + 273.15
    ("K", "C") => v - 273.15
    ("km", "mi") => v * 0.621371
    ("mi", "km") => v / 0.621371
    ("m", "ft") => v * 3.28084
    ("ft", "m") => v / 3.28084
    ("kg", "lb") => v * 2.20462
    ("lb", "kg") => v / 2.20462
    _ => {
      eprintln("unsupported: {a} -> {b}")
      return 1
    }
  }
  if !is_finite(out) {
    eprintln("number too large")
    return 1
  }
  println("{w[0]} {a} = {round_to(out, 2):.2} {b}")
}
