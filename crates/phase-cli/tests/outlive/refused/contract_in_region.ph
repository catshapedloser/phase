struct K { t: tensor<f64>[2, 2], n: i64 }
fn put(k: &mut K, t: tensor<f64>[2, 2]) { k.t = t }
fn main() -> i32 { let n = cli_arg_count() as i64; let s = tensor<f64>[2, 2](2.0); let u = tensor<f64>[2, 2](3.0); let mut k = K(tensor<f64>[2, 2](1.0), n); region a { put(&mut k, contract(s[i, j] * u[j, k] -> [i, k])) }; region b { let w = alloc<f64>(8 * n as usize) in b; for j in 0..w.len { w[j] = 90.0 }; println("{k.t[n, n]} {w[1]}") }; 0 }
