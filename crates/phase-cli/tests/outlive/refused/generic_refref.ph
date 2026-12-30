fn id<T>(x: T) -> T { x }
fn main() -> i32 { let q = "ok"; let mut r = &q; for i in 0..3 { let t = if i == 0 { "abc" } else { "xyz" }; if i == 0 { r = id(&t) } }; println("{*r}"); 0 }
