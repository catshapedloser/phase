for l in trimmed_lines() {
  let w = l.words()
  let v = w[0].float()
  let out = match (w[1], w[2]) {
    ("C", "F") => v * 9.0 / 5.0 + 32.0, ("F", "C") => (v - 32.0) * 5.0 / 9.0,
    ("C", "K") => v + 273.15, ("K", "C") => v - 273.15,
    ("km", "mi") => v * 0.621371, ("mi", "km") => v / 0.621371,
    ("m", "ft") => v * 3.28084, ("ft", "m") => v / 3.28084,
    ("kg", "lb") => v * 2.20462, ("lb", "kg") => v / 2.20462,
    _ => stop("unsupported: {w[1]} -> {w[2]}")
  }
  println("{w[0]} {w[1]} = {out:.2} {w[2]}")
}
