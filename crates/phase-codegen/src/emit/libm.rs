//! `sin`, `cos` and `pow`: the system library's own answer at every optimization level.
//!
//! Told that a call is `sin`, `cos` or `pow`, LLVM swaps it for something close but not equal once it
//! optimizes: `sin(x)` next to `cos(x)` becomes one paired call, `pow(2.0, x)` becomes `exp2(x)`. On
//! macOS those differ in the last digit. `nobuiltin` keeps the call as written. The other math
//! functions have no such swaps and stay intrinsics.
use super::*;

const PURE: &str = "nobuiltin nounwind willreturn memory(none)";

/// Whether a function declared by the program itself is one LLVM would swap.
pub(super) fn is_swapped_by_llvm(name: &str) -> bool {
    matches!(name, "sin" | "sinf" | "cos" | "cosf" | "pow" | "powf")
}

impl ModuleEmitter {
    /// Declares `sin`, `cos` or `pow` and returns the name to call.
    pub(super) fn libm(&mut self, name: &str, is_f32: bool, fast_math: bool) -> String {
        let f_ir = if is_f32 { "float" } else { "double" };
        let params = if name == "pow" { format!("{f_ir}, {f_ir}") } else { f_ir.to_string() };
        // `#fast_math` asked for the quicker one, and a GPU has no system library to call.
        let (symbol, attrs) = if fast_math || self.is_nvptx() {
            (format!("llvm.{name}.{}", if is_f32 { "f32" } else { "f64" }), "")
        } else {
            (format!("{name}{}", if is_f32 { "f" } else { "" }), PURE)
        };
        self.declare_extern_raw(&symbol, format!("declare {f_ir} @{symbol}({params}) {attrs}").trim_end().to_string());
        symbol
    }
}
