// stops: index out of bounds
fn f(n: usize) -> i64 { let a: [i64; 4] = [1,2,3,4]
let mut k: i64 = 0
while n >= 4 { k = k + 1
break
}
return a[n] + k
}
fn main() -> i32 { print_i64(f(50))
return 0
}
