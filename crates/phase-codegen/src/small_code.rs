//! `phasec build --small`.

/// `-Oz` alone still copies every `alwaysinline` helper into its callers. Asking for small code on
/// each function, and dropping that force, took a real game from 84 KB to 51 KB of WebAssembly.
pub(crate) fn ask_for_small_code(ir: &str) -> String {
    let mut out = String::with_capacity(ir.len() + ir.len() / 16);
    for line in ir.lines() {
        if line.starts_with("define ") && line.ends_with(" {") {
            out.push_str(&line[..line.len() - 2]);
            out.push_str(" minsize optsize {");
        } else if line.starts_with("attributes #") {
            out.push_str(&line.replace(" alwaysinline", "").replace(" inlinehint", ""));
        } else {
            out.push_str(line);
        }
        out.push('\n');
    }
    out
}

#[test]
fn every_function_is_asked_for_small_code() {
    let ir = "define internal i32 @f(i32 %x) #1 {\n  ret i32 %x\n}\nattributes #1 = { nounwind alwaysinline }\n";
    let small = ask_for_small_code(ir);
    assert!(small.contains("@f(i32 %x) #1 minsize optsize {"));
    assert!(small.contains("attributes #1 = { nounwind }"));
}
