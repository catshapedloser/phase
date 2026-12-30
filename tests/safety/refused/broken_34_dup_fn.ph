// refused: E_DUPLICATE_NAME
fn helper() -> i64 { 1 }
fn helper() -> i64 { 2 }
fn main() { print_i64(helper()); }
