/* outer comment /* inner comment /* deep comment */ still inner */ still outer */
fn compute(/* inline /* nested */ param */ a: i64, b: i64) -> i64 {
  /* multi-line nested
     /* inner line 1
        inner line 2 */
     after inner */
  let x: i64 = a /* mid-expr /* nested */ */ + b
  /*/*/ */ */
  let y: i64 = x
  /* newline inside nested block comment
     /* inner */
     ends here */
  -y + (x * 2)
}

fn main() -> i32 {
  let r: i64 = compute(40, 31)
  r as i32
}
