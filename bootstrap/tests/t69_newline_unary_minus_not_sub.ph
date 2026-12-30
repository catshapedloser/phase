// Deterministic parity test: newline-separated unary minus inside blocks and
// if/else expressions without semicolons must not be parsed as binary subtraction,
// while same-line binary subtraction continues to work identically.

fn neg_branch(x: i64, limit: i64) -> i64 {
  let base: i64 = limit - x
  if x <= 0 {
    0
  } else if x >= limit {
    -1
  } else {
    let over: i64 = x - 1
    let span: i64 = base + 1
    -(over - span)
  }
}

fn main() -> i64 {
  let a: i64 = neg_branch(5, 80)
  let b: i64 = neg_branch(90, 80)
  let c: i64 = neg_branch(0, 80)
  // base = 75, over = 4, span = 76 -> -(4 - 76) = 72; b = -1; c = 0; 72 + (-1) - 2 = 69
  return a + b + c - 2
}
