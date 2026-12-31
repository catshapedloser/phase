//! `phasec build --small`.

/// `-Oz` alone still copies every `alwaysinline` helper into its callers. Asking for small code on
/// each function, and dropping that force, took a real game from 84 KB to 51 KB of WebAssembly.
pub(crate) fn ask_for_small_code(ir: &str) -> String {
    // LLVM rejects optsize/minsize on optnone helpers. Preserve both inline
    // and grouped attributes, including groups defined after the function.
    let unoptimized: std::collections::HashSet<_> = ir.lines()
        .filter(|line| line.starts_with("attributes #") && line.split_whitespace().any(|a| a == "optnone"))
        .filter_map(|line| line.split_whitespace().nth(1))
        .collect();
    let mut out = String::with_capacity(ir.len() + ir.len() / 16);
    for line in ir.lines() {
        if line.starts_with("define ") && line.ends_with(" {")
            && !line.split_whitespace().any(|a| a == "optnone" || unoptimized.contains(a))
        {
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

#[test]
fn small_keeps_unoptimized_helpers_valid() {
    let ir = "define void @helper() noinline optnone nounwind {\n  ret void\n}\ndefine void @slow() #2 {\n  ret void\n}\nattributes #2 = { noinline optnone }\n";
    assert_eq!(ask_for_small_code(ir), ir);
}
