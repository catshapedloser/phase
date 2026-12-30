// C, minus its worst part | a number too big stops, never wraps quietly
// stops
fn main() -> i32 { let mut x = 9223372036854775807; for w in "a b".words() { x += 1 } println("{x}"); 0 }
