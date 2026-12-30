// Erlang | one part crashes, the rest carry on
// prints: 1 failed, 9 fine
fn job(i: i64) -> i64 { if i == 3 { stop("boom") } i }
let r = supervise for i in 0..10 { job(i) }
println("{r.failed} failed, {r.fine} fine")
