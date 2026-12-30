// Swift, Kotlin | forgetting the "nothing there" case is refused
// refused: E_NON_EXHAUSTIVE
fn f(x: Option<i64>) -> i64 { match x { Some(v) => v } }
println("{f(None)}")
