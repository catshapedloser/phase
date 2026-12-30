// refused: E_REGION_ESCAPE
fn bad_ref() -> &i64 { let x = 42; &x }
fn main() { let r = bad_ref(); print_i64(*r); }
