// refused: E_TYPE_MISMATCH
struct Own { t: tensor<i64>[0] }
fn get<copy T>(x: &T) -> T { *x }
fn main() -> i32 {
let o = Own(tensor<i64>[4](7))
let f = |q: &Own| get(&q.t)[0]
print_i64(f(&o))
print_i64(o.t[0])
return 0
}
