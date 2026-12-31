use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::fs;
use std::io::Write as IoWrite;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

use phase_ast::ItemBody;
use phase_codegen::{CompileOptions, Target, emit_llvm_ir_with_options};
use phase_graph::{ast_to_graph_with_hir, encode_binary};
use phase_hir::check_program;
use phase_lexer::tokenize;
use phase_parser::parse_as_written;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SrcLang {
    C,
    Cpp,
    Rust,
    Python,
    Go,
    Js,
}

impl SrcLang {
    pub fn from_path(p: &Path) -> Result<Self, String> {
        match p
            .extension()
            .and_then(|s| s.to_str())
            .map(|s| s.to_ascii_lowercase())
            .as_deref()
        {
            Some("c") => Ok(Self::C),
            Some("cpp" | "cc" | "cxx" | "hpp") => Ok(Self::Cpp),
            Some("rs") => Ok(Self::Rust),
            Some("py") => Ok(Self::Python),
            Some("go") => Ok(Self::Go),
            Some("js" | "mjs" | "cjs") => Ok(Self::Js),
            other => Err(format!(
                "unsupported source extension `{}` (expected .c, .cpp, .rs, .py, .go, or .js)",
                other.unwrap_or("")
            )),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::C => "C",
            Self::Cpp => "C++",
            Self::Rust => "Rust",
            Self::Python => "Python",
            Self::Go => "Go",
            Self::Js => "JavaScript",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum MType {
    Void,
    Bool,
    I8,
    U8,
    I16,
    U16,
    I32,
    U32,
    I64,
    U64,
    Usize,
    F32,
    F64,
    Slice { is_mut: bool, elem: Box<MType> },
    Ref { is_mut: bool, elem: Box<MType> },
    Array { elem: Box<MType>, len: usize },
    Tuple(Vec<MType>),
    FnPtr(Vec<MType>, Box<MType>),
    Struct(String),
}

impl MType {
    fn to_phase(&self) -> String {
        match self {
            MType::Void => "()".into(),
            MType::Bool => "bool".into(),
            MType::I8 => "i8".into(),
            MType::U8 => "u8".into(),
            MType::I16 => "i16".into(),
            MType::U16 => "u16".into(),
            MType::I32 => "i32".into(),
            MType::U32 => "u32".into(),
            MType::I64 => "i64".into(),
            MType::U64 => "u64".into(),
            MType::Usize => "usize".into(),
            MType::F32 => "f32".into(),
            MType::F64 => "f64".into(),
            MType::Slice { is_mut, elem } => {
                if *is_mut {
                    format!("&mut [{}]", elem.to_phase())
                } else {
                    format!("&[{}]", elem.to_phase())
                }
            }
            MType::Ref { is_mut, elem } => {
                if *is_mut {
                    format!("&mut {}", elem.to_phase())
                } else {
                    format!("&{}", elem.to_phase())
                }
            }
            MType::Array { elem, len } => format!("[{}; {}]", elem.to_phase(), len),
            MType::Tuple(elems) => {
                let inner: Vec<String> = elems.iter().map(|t| t.to_phase()).collect();
                format!("({})", inner.join(", "))
            }
            MType::FnPtr(args, ret) => {
                let inner: Vec<String> = args.iter().map(|t| t.to_phase()).collect();
                format!("fn({}) -> {}", inner.join(", "), ret.to_phase())
            }
            MType::Struct(n) => n.clone(),
        }
    }

    fn is_scalar_numeric(&self) -> bool {
        matches!(
            self,
            MType::I8 | MType::U8 | MType::I16 | MType::U16 | MType::I32 | MType::U32 | MType::I64 | MType::U64 | MType::Usize | MType::F32 | MType::F64
        )
    }

    fn is_float(&self) -> bool {
        matches!(self, MType::F32 | MType::F64)
    }

    fn is_int(&self) -> bool {
        matches!(self, MType::I8 | MType::U8 | MType::I16 | MType::U16 | MType::I32 | MType::U32 | MType::I64 | MType::U64 | MType::Usize)
    }
}

#[derive(Debug, Clone)]
struct MigratedStruct {
    name: String,
    fields: Vec<(String, MType)>,
}

#[derive(Debug, Clone)]
struct MigratedFn {
    name: String,
    params: Vec<(String, MType)>,
    cpp_vec_params: BTreeSet<usize>,
    ret: MType,
    body_lines: Vec<String>,
}

#[derive(Debug, Clone)]
struct MigratedModule {
    lang: SrcLang,
    structs: Vec<MigratedStruct>,
    fns: Vec<MigratedFn>,
    py_consts: Vec<(String, MType, String)>,
    needs_py_floordiv: bool,
    needs_py_floormod: bool,
    needs_py_ffloormod: bool,
    needs_py_ipow: bool,
    needs_py_fminmax: bool,
    needs_py_id_i64: bool,
    needs_py_str_helpers: bool,
    needs_c_le_helpers: bool,
    rust_option_types: BTreeSet<String>,
    needs_rust_utf8_iter: bool,
}

#[derive(Debug, Clone, Default)]
struct PyHelpersNeeded {
    floordiv: bool,
    floormod: bool,
    ffloormod: bool,
    ipow: bool,
    fminmax: bool,
    id_i64: bool,
    str_helpers: bool,
}

fn strip_c_like_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    let mut in_str = false;
    while i < bytes.len() {
        if !in_str && i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        if !in_str && i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        let ch = src[i..].chars().next().unwrap();
        if ch == '"' {
            in_str = !in_str;
        } else if ch == '\\' && in_str && i + 1 < bytes.len() {
            out.push(ch);
            i += ch.len_utf8();
            let nxt = src[i..].chars().next().unwrap();
            out.push(nxt);
            i += nxt.len_utf8();
            continue;
        }
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn parse_c_type(raw: &str, known_structs: &BTreeSet<String>) -> Option<MType> {
    let mut s = raw.trim().to_string();
    for strip in [
        "static", "inline", "extern", "constexpr", "volatile", "__restrict", "restrict", "struct",
    ] {
        s = remove_word(&s, strip);
    }
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    // Check pointer / slice `const T *` or `T *` or `const std::vector<T>&`
    if s.contains('*') {
        let is_const = has_word(s, "const");
        let base = remove_word(&s.replace('*', " "), "const");
        let elem = parse_c_type(base.trim(), known_structs)?;
        // In C/C++, `void *` / `const void *` parameters are untyped byte buffers.
        let safe_elem = if elem == MType::Void { MType::U8 } else { elem };
        return Some(MType::Slice {
            is_mut: !is_const,
            elem: Box::new(safe_elem),
        });
    }
    if let Some(rest) = s.find("vector<").map(|i| &s[i + 7..]) {
        if let Some(gt) = rest.find('>') {
            let is_const = has_word(s, "const");
            let elem = parse_c_type(rest[..gt].trim(), known_structs)?;
            return Some(MType::Slice {
                is_mut: !is_const,
                elem: Box::new(elem),
            });
        }
    }
    let norm = remove_word(s, "const")
        .replace('&', " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    match norm.as_str() {
        "void" => Some(MType::Void),
        "bool" | "_Bool" => Some(MType::Bool),
        "int8_t" | "signed char" => Some(MType::I8),
        "uint8_t" | "unsigned char" => Some(MType::U8),
        "int16_t" | "short" | "short int" | "signed short" => Some(MType::I16),
        "uint16_t" | "unsigned short" | "unsigned short int" => Some(MType::U16),
        "int" | "signed" | "signed int" | "int32_t" => Some(MType::I32),
        "unsigned" | "unsigned int" | "uint32_t" => Some(MType::U32),
        "long" | "long int" | "long long" | "long long int" | "int64_t" => Some(MType::I64),
        "unsigned long" | "unsigned long long" | "uint64_t" => Some(MType::U64),
        "size_t" => Some(MType::Usize),
        "float" => Some(MType::F32),
        "double" => Some(MType::F64),
        other => {
            if known_structs.contains(other) {
                Some(MType::Struct(other.to_string()))
            } else {
                None
            }
        }
    }
}

fn parse_c_header_type_fallback(raw: &str) -> Option<MType> {
    let mut s = raw.trim().to_string();
    for strip in [
        "static", "inline", "extern", "constexpr", "volatile", "__restrict", "restrict", "struct",
    ] {
        s = remove_word(&s, strip);
    }
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    if s.contains('*') {
        let is_const = has_word(s, "const");
        let base = remove_word(&s.replace('*', " "), "const");
        let name = base.trim();
        if !name.is_empty()
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            && name.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        {
            return Some(MType::Slice {
                is_mut: !is_const,
                elem: Box::new(MType::Struct(name.to_string())),
            });
        }
        return None;
    }
    let norm = remove_word(s, "const")
        .replace('&', " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if !norm.is_empty()
        && norm.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && norm.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && !matches!(norm.as_str(), "if" | "else" | "for" | "while" | "return" | "switch" | "case" | "default")
    {
        Some(MType::Struct(norm))
    } else {
        None
    }
}

fn parse_rust_type(raw: &str, known_structs: &BTreeSet<String>) -> Option<MType> {
    let s = raw.trim();
    if s.is_empty() || s == "()" {
        return Some(MType::Void);
    }
    if let Some(rest) = s.strip_prefix("&mut [").and_then(|x| x.strip_suffix(']')) {
        return Some(MType::Slice {
            is_mut: true,
            elem: Box::new(parse_rust_type(rest, known_structs)?),
        });
    }
    if let Some(rest) = s.strip_prefix("&[").and_then(|x| x.strip_suffix(']')) {
        return Some(MType::Slice {
            is_mut: false,
            elem: Box::new(parse_rust_type(rest, known_structs)?),
        });
    }
    if let Some(inner) = s.strip_prefix('[').and_then(|x| x.strip_suffix(']')) {
        if let Some((elem_s, len_s)) = inner.split_once(';') {
            if let Ok(len) = len_s.trim().parse::<usize>() {
                return Some(MType::Array {
                    elem: Box::new(parse_rust_type(elem_s.trim(), known_structs)?),
                    len,
                });
            }
        }
    }
    if s == "str" || s == "&str" {
        return Some(MType::Struct("str".to_string()));
    }
    if let Some(rest) = s.strip_prefix("&mut ") {
        return Some(MType::Ref {
            is_mut: true,
            elem: Box::new(parse_rust_type(rest.trim(), known_structs)?),
        });
    }
    if let Some(rest) = s.strip_prefix('&') {
        return Some(MType::Ref {
            is_mut: false,
            elem: Box::new(parse_rust_type(rest.trim(), known_structs)?),
        });
    }
    if let Some(inner) = s.strip_prefix("Option<").and_then(|x| x.strip_suffix('>')) {
        let it = parse_rust_type(inner.trim(), known_structs)?;
        if it.is_scalar_numeric() || it == MType::Bool {
            return Some(MType::Struct(format!("Option_{}", it.to_phase())));
        }
        return None;
    }
    match s {
        "bool" => Some(MType::Bool),
        "i8" => Some(MType::I8),
        "u8" => Some(MType::U8),
        "i16" => Some(MType::I16),
        "u16" => Some(MType::U16),
        "i32" => Some(MType::I32),
        "u32" => Some(MType::U32),
        "i64" => Some(MType::I64),
        "u64" => Some(MType::U64),
        "usize" => Some(MType::Usize),
        "isize" => Some(MType::I64),
        "f32" => Some(MType::F32),
        "f64" => Some(MType::F64),
        other => {
            if known_structs.contains(other) {
                Some(MType::Struct(other.to_string()))
            } else {
                None
            }
        }
    }
}

fn parse_python_type(raw: &str, known_structs: &BTreeSet<String>) -> Option<MType> {
    let s = raw.trim();
    if s.is_empty() || s == "None" {
        return Some(MType::Void);
    }
    if let Some(inner) = s
        .strip_prefix("list[")
        .or_else(|| s.strip_prefix("List["))
        .and_then(|x| x.strip_suffix(']'))
    {
        return Some(MType::Slice {
            is_mut: false,
            elem: Box::new(parse_python_type(inner, known_structs)?),
        });
    }
    if let Some(inner) = s
        .strip_prefix("tuple[")
        .or_else(|| s.strip_prefix("Tuple["))
        .and_then(|x| x.strip_suffix(']'))
    {
        let mut elems = Vec::new();
        for part in split_top_level_commas(inner) {
            let pt = part.trim();
            if !pt.is_empty() {
                elems.push(parse_python_type(pt, known_structs)?);
            }
        }
        return if elems.is_empty() {
            Some(MType::Void)
        } else {
            Some(MType::Tuple(elems))
        };
    }
    match s {
        "str" | "bytes" => Some(MType::Slice {
            is_mut: false,
            elem: Box::new(MType::U8),
        }),
        "bool" => Some(MType::Bool),
        "int" | "i64" => Some(MType::I64),
        "i32" => Some(MType::I32),
        "u32" => Some(MType::U32),
        "u64" => Some(MType::U64),
        "float" | "f64" => Some(MType::F64),
        "f32" => Some(MType::F32),
        other => {
            if known_structs.contains(other) {
                Some(MType::Struct(other.to_string()))
            } else {
                None
            }
        }
    }
}

fn has_word(s: &str, w: &str) -> bool {
    s.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .any(|tok| tok == w)
}

fn remove_word(s: &str, w: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    let bytes = s.as_bytes();
    while i < bytes.len() {
        if bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let word = &s[start..i];
            if word != w {
                out.push_str(word);
            }
        } else {
            let ch = s[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn replace_word(s: &str, from: &str, to: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    let bytes = s.as_bytes();
    while i < bytes.len() {
        if bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let word = &s[start..i];
            if word == from {
                out.push_str(to);
            } else {
                out.push_str(word);
            }
        } else {
            let ch = s[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn find_top_level_char(s: &str, target: char) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut depth = 0i32;
    let mut i = 0usize;
    let mut in_str: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_str {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q {
                in_str = None;
            }
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' {
            in_str = Some(b);
            i += 1;
            continue;
        }
        if matches!(b, b'(' | b'[' | b'{') {
            depth += 1;
        } else if matches!(b, b')' | b']' | b'}') {
            if depth > 0 {
                depth -= 1;
            }
        } else if depth == 0 && b as char == target && target.is_ascii() {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn find_matching_delim(s: &str, open_idx: usize, open_ch: char, close_ch: char) -> Option<usize> {
    let mut depth = 0i32;
    let mut in_str = false;
    let bytes = s.as_bytes();
    let mut i = open_idx;
    while i < bytes.len() {
        let ch = s[i..].chars().next()?;
        if ch == '"' {
            in_str = !in_str;
        } else if ch == '\\' && in_str {
            i += ch.len_utf8();
            if i < bytes.len() {
                let nxt = s[i..].chars().next()?;
                i += nxt.len_utf8();
            }
            continue;
        } else if !in_str {
            if ch == open_ch {
                depth += 1;
            } else if ch == close_ch {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
        }
        i += ch.len_utf8();
    }
    None
}

fn split_top_level_commas(s: &str) -> Vec<&str> {
    let bytes = s.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut depth = 0i32;
    let mut in_str = false;
    let mut in_chr = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_str = false;
            }
        } else if in_chr {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'\'' {
                in_chr = false;
            }
        } else {
            match b {
                b'"' => in_str = true,
                b'\'' => in_chr = true,
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => depth -= 1,
                b',' if depth == 0 => {
                    parts.push(&s[start..i]);
                    start = i + 1;
                }
                _ => {}
            }
        }
        i += 1;
    }
    parts.push(&s[start..]);
    parts
}

fn contains_char_outside_strings(s: &str, needle: u8) -> bool {
    let bytes = s.as_bytes();
    let mut in_str = false;
    let mut in_chr = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_str = false;
            }
        } else if in_chr {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'\'' {
                in_chr = false;
            }
        } else {
            if b == b'"' {
                in_str = true;
            } else if b == b'\'' {
                in_chr = true;
            } else if b == needle {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn find_top_level_ternary(s: &str) -> Option<(usize, usize)> {
    let bytes = s.as_bytes();
    let mut depth = 0i32;
    let mut q_pos = None;
    let mut nested_q = 0i32;
    let mut in_str = false;
    let mut in_chr = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if in_chr {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'\'' {
                in_chr = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'\'' => in_chr = true,
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            b'?' if depth == 0 => {
                if q_pos.is_none() {
                    q_pos = Some(i);
                } else {
                    nested_q += 1;
                }
            }
            b':' if depth == 0 && q_pos.is_some() => {
                // Skip `::`
                let is_double = (i > 0 && bytes[i - 1] == b':')
                    || (i + 1 < bytes.len() && bytes[i + 1] == b':');
                if !is_double {
                    if nested_q == 0 {
                        return Some((q_pos.unwrap(), i));
                    }
                    nested_q -= 1;
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Translates C/C++ expressions into clean Phase expressions (casts, ternary, math calls, float suffixes).
fn translate_c_expr(expr: &str, var_types: &BTreeMap<String, MType>, target_ty: Option<&MType>) -> String {
    let trimmed_in = expr.trim();
    if trimmed_in.starts_with('(') && trimmed_in.ends_with(')') {
        if find_matching_delim(trimmed_in, 0, '(', ')') == Some(trimmed_in.len() - 1) {
            let inner = &trimmed_in[1..trimmed_in.len() - 1];
            if find_top_level_ternary(inner).is_some() {
                return format!("({})", translate_c_expr(inner, var_types, target_ty));
            }
        }
    }
    if let Some((q_pos, c_pos)) = find_top_level_ternary(trimmed_in) {
        let cond = translate_c_expr(trimmed_in[..q_pos].trim(), var_types, Some(&MType::Bool));
        let t_branch = translate_c_expr(trimmed_in[q_pos + 1..c_pos].trim(), var_types, target_ty);
        let f_branch = translate_c_expr(trimmed_in[c_pos + 1..].trim(), var_types, target_ty);
        return format!("(if {cond} {{ {t_branch} }} else {{ {f_branch} }})");
    }
    let mut s = trimmed_in.to_string();
    // Rewrite parenthesized / subscripted / call-arg nested C ternaries (e.g. `10 + (a > b ? a : b)`).
    if contains_char_outside_strings(&s, b'?') {
        let mut scan = 0usize;
        let mut in_str = false;
        let mut in_chr = false;
        while scan < s.len() {
            let b = s.as_bytes()[scan];
            if in_str {
                if b == b'\\' {
                    scan += 2;
                    continue;
                }
                if b == b'"' {
                    in_str = false;
                }
                scan += 1;
                continue;
            }
            if in_chr {
                if b == b'\\' {
                    scan += 2;
                    continue;
                }
                if b == b'\'' {
                    in_chr = false;
                }
                scan += 1;
                continue;
            }
            if b == b'"' {
                in_str = true;
                scan += 1;
                continue;
            }
            if b == b'\'' {
                in_chr = true;
                scan += 1;
                continue;
            }
            if b == b'(' {
                if let Some(rp) = find_matching_delim(&s, scan, '(', ')') {
                    let inner = &s[scan + 1..rp];
                    if contains_char_outside_strings(inner, b'?') {
                        let prev_is_id = scan > 0
                            && (s.as_bytes()[scan - 1].is_ascii_alphanumeric()
                                || s.as_bytes()[scan - 1] == b'_');
                        let repl = if prev_is_id {
                            let parts: Vec<String> = split_top_level_commas(inner)
                                .into_iter()
                                .map(|arg| {
                                    if contains_char_outside_strings(arg, b'?') {
                                        translate_c_expr(arg, var_types, None)
                                    } else {
                                        arg.trim().to_string()
                                    }
                                })
                                .collect();
                            format!("({})", parts.join(", "))
                        } else {
                            format!("({})", translate_c_expr(inner, var_types, target_ty))
                        };
                        s.replace_range(scan..=rp, &repl);
                        scan += repl.len();
                        continue;
                    }
                }
            } else if b == b'[' {
                if let Some(rb) = find_matching_delim(&s, scan, '[', ']') {
                    let inner = &s[scan + 1..rb];
                    if contains_char_outside_strings(inner, b'?') {
                        let repl = format!("[{}]", translate_c_expr(inner, var_types, None));
                        s.replace_range(scan..=rb, &repl);
                        scan += repl.len();
                        continue;
                    }
                }
            }
            scan += 1;
        }
    }
    // Strip C++ `std::` prefix
    s = s.replace("std::", "");
    // Map common C math functions (`sqrtf` -> `sqrt`, `fabsf` -> `fabs`, `sinf` -> `sin`, etc.)
    for (c_fn, ph_fn) in [
        ("sqrtf", "sqrt"),
        ("sinf", "sin"),
        ("cosf", "cos"),
        ("expf", "exp"),
        ("logf", "log"),
        ("tanhf", "tanh"),
        ("fabsf", "fabs"),
    ] {
        s = replace_word(&s, c_fn, ph_fn);
    }
    // Replace C pointer-to-struct arrow access `p->field` -> `p.field` outside string/char literals
    s = replace_c_arrows_outside_quotes(&s);
    // Convert C/C++ casts right-to-left so nested/unary casts, char literals, and indexed exprs lower cleanly
    s = lower_c_casts(&s);
    s = widen_c_char_arithmetic(&s);
    // Convert C float literals `1.0f` / `0.5F` -> `1.0f32` / `0.5f32` and `123u` / `123ULL` -> `123u32` / `123u64`
    s = rewrite_c_numeric_literals(&s);
    // Replace `.size()` with `.len`
    s = s.replace(".size()", ".len");

    // Wrap bare `sqrt(...)` / `sin(...)` / etc. cast back to f32 when target is f32
    if target_ty == Some(&MType::F32)
        && (s.contains("sqrt(") || s.contains("sin(") || s.contains("cos(") || s.contains("fabs("))
        && !s.ends_with("as f32)")
    {
        // Only cast single math call expressions
        if (s.starts_with("sqrt(") || s.starts_with("sin(") || s.starts_with("cos(") || s.starts_with("fabs("))
            && s.ends_with(')')
        {
            s = format!("({s} as f32)");
        }
    }

    // Check if expression is a bare integer literal targeting u32/u64/i64/f32/f64,
    // or lower C integer truthiness when targeting Bool.
    if let Some(ty) = target_ty {
        if *ty == MType::Bool {
            return lower_c_bool_cond(&s, var_types);
        }
        let trimmed = s.trim();
        if trimmed.chars().all(|c| c.is_ascii_digit()) && !trimmed.is_empty() {
            match ty {
                MType::U32 => return format!("{trimmed}u32"),
                MType::U64 => return format!("{trimmed}u64"),
                MType::I64 => return format!("{trimmed}i64"),
                MType::Usize => return format!("{trimmed}usize"),
                MType::F32 => return format!("{trimmed}.0f32"),
                MType::F64 => return format!("{trimmed}.0"),
                _ => {}
            }
        }
    }
    s
}

/// Replaces C `->` member access with `.` outside quoted string and char literals.
fn replace_c_arrows_outside_quotes(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            let q = bytes[i];
            out.push(q as char);
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    out.push(bytes[i] as char);
                    out.push(bytes[i + 1] as char);
                    i += 2;
                    continue;
                }
                out.push(bytes[i] as char);
                let done = bytes[i] == q;
                i += 1;
                if done {
                    break;
                }
            }
            continue;
        }
        if bytes[i] == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'>' {
            out.push('.');
            i += 2;
            continue;
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

/// Scans one C unary/postfix cast operand starting at `after` (already trimmed left).
fn scan_c_cast_operand(after: &str) -> Option<usize> {
    let bytes = after.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    match bytes[0] {
        b'(' => find_matching_delim(after, 0, '(', ')').map(|e| e + 1),
        b'\'' => {
            let mut j = 1usize;
            while j < bytes.len() {
                if bytes[j] == b'\\' {
                    j = (j + 2).min(bytes.len());
                    continue;
                }
                if bytes[j] == b'\'' {
                    return Some(j + 1);
                }
                j += 1;
            }
            None
        }
        b'-' | b'~' | b'!' | b'+' => {
            let rest = &after[1..];
            let trimmed = rest.trim_start();
            let ws = rest.len() - trimmed.len();
            scan_c_cast_operand(trimmed).map(|n| 1 + ws + n)
        }
        _ => {
            let mut i = 0usize;
            while i < bytes.len() {
                let b = bytes[i];
                if b.is_ascii_alphanumeric() || b == b'_' || b == b'.' {
                    i += 1;
                } else if b == b'[' {
                    if let Some(rb) = find_matching_delim(after, i, '[', ']') {
                        i = rb + 1;
                    } else {
                        break;
                    }
                } else if b == b'(' && i > 0 {
                    if let Some(rp) = find_matching_delim(after, i, '(', ')') {
                        i = rp + 1;
                    } else {
                        break;
                    }
                } else {
                    break;
                }
            }
            if i == 0 { None } else { Some(i) }
        }
    }
}

/// Lowers C and C++ `static_cast` expressions right-to-left so nested casts like
/// `(uint32_t)-(int32_t)(x & 1u)`, char casts like `(uint8_t)'+'`, and indexed casts
/// like `(uint32_t)src[i + 1]` lower cleanly to Phase `(... as T)`.
fn lower_c_casts(src: &str) -> String {
    const CASTS: &[(&str, &str)] = &[
        ("(double)", "f64"),
        ("(float)", "f32"),
        ("(int64_t)", "i64"),
        ("(uint64_t)", "u64"),
        ("(int32_t)", "i32"),
        ("(uint32_t)", "u32"),
        ("(int16_t)", "i16"),
        ("(uint16_t)", "u16"),
        ("(int8_t)", "i8"),
        ("(uint8_t)", "u8"),
        ("(unsigned char)", "u8"),
        ("(signed char)", "i8"),
        ("(char)", "u8"),
        ("(int)", "i32"),
        ("(unsigned int)", "u32"),
        ("(unsigned)", "u32"),
        ("(size_t)", "usize"),
        ("static_cast<double>", "f64"),
        ("static_cast<float>", "f32"),
        ("static_cast<int64_t>", "i64"),
        ("static_cast<uint64_t>", "u64"),
        ("static_cast<int32_t>", "i32"),
        ("static_cast<uint32_t>", "u32"),
        ("static_cast<int16_t>", "i16"),
        ("static_cast<uint16_t>", "u16"),
        ("static_cast<int8_t>", "i8"),
        ("static_cast<uint8_t>", "u8"),
        ("static_cast<size_t>", "usize"),
    ];
    let mut s = src.to_string();
    for _ in 0..64 {
        let mut best: Option<(usize, usize, &str)> = None;
        for &(c_cast, ph_ty) in CASTS {
            if let Some(pos) = s.rfind(c_cast) {
                let after = s[pos + c_cast.len()..].trim_start();
                if scan_c_cast_operand(after).is_some() {
                    if best.map(|(bp, _, _)| pos > bp).unwrap_or(true) {
                        best = Some((pos, c_cast.len(), ph_ty));
                    }
                }
            }
        }
        let Some((pos, clen, ph_ty)) = best else {
            break;
        };
        let raw_after = &s[pos + clen..];
        let after = raw_after.trim_start();
        let ws_len = raw_after.len() - after.len();
        let Some(consumed) = scan_c_cast_operand(after) else {
            break;
        };
        let operand = &after[..consumed];
        let replacement = format!("({operand} as {ph_ty})");
        s.replace_range(pos..pos + clen + ws_len + consumed, &replacement);
    }
    s
}

fn expand_c_fn_macros(src: &str, fn_macros: &[(String, Vec<String>, String)]) -> String {
    let mut cur = src.to_string();
    for (name, params, body) in fn_macros {
        let needle = format!("{name}(");
        let mut search_from = 0usize;
        let mut guard = 0usize;
        while guard < 1024 {
            guard += 1;
            let Some(rel) = cur[search_from..].find(&needle) else {
                break;
            };
            let pos = search_from + rel;
            let prev_ok = pos == 0
                || !(cur.as_bytes()[pos - 1].is_ascii_alphanumeric()
                    || cur.as_bytes()[pos - 1] == b'_');
            if !prev_ok {
                search_from = pos + needle.len();
                continue;
            }
            let lp = pos + name.len();
            let Some(rp) = find_matching_delim(&cur, lp, '(', ')') else {
                break;
            };
            let args_raw = &cur[lp + 1..rp];
            let args: Vec<&str> = if args_raw.trim().is_empty() {
                Vec::new()
            } else {
                split_top_level_commas(args_raw)
            };
            if args.len() != params.len() {
                search_from = rp + 1;
                continue;
            }
            let mut expanded = body.clone();
            for (p, a) in params.iter().zip(args.iter()) {
                let at = a.trim();
                let paste_llu = format!("{p}##LLU");
                let paste_ull = format!("{p}##ULL");
                if expanded.contains(&paste_llu) {
                    expanded = expanded.replace(&paste_llu, &format!("{at}u64"));
                }
                if expanded.contains(&paste_ull) {
                    expanded = expanded.replace(&paste_ull, &format!("{at}u64"));
                }
                expanded = replace_word(&expanded, p, at);
            }
            cur.replace_range(pos..=rp, &expanded);
            search_from = pos + expanded.len();
        }
    }
    cur
}

fn eval_portable_c_if(cond: &str) -> bool {
    let t = cond.trim();
    // Prefer portable fallback branches over MSVC-specific or UB unaligned-endian fast paths.
    if t.contains("_MSC_VER") || t.contains("__BYTE_ORDER__") || t.contains("GNUC") {
        return false;
    }
    if t == "0" {
        return false;
    }
    true
}

/// Expands simple object-like C `#define NAME VALUE` numeric/char macros and extracts
/// `typedef enum` / `enum` type aliases (mapped to `int32_t`) and enumerator constants.
/// Also handles portable `#if/#ifdef/#ifndef/#else/#endif` selection and simple function-like macros.
fn preprocess_c_defines_and_enums(clean: &str) -> String {
    let mut macro_map: Vec<(String, String)> = Vec::new();
    let mut fn_macros: Vec<(String, Vec<String>, String)> = Vec::new();
    let mut enum_types: Vec<String> = Vec::new();
    let mut pp_stack: Vec<(bool, bool, bool)> = Vec::new(); // (parent_active, branch_taken, cur_active)
    let mut out = String::with_capacity(clean.len());
    for line in clean.lines() {
        let t = line.trim();
        let active = pp_stack.last().map(|x| x.2).unwrap_or(true);
        if let Some(cond) = t.strip_prefix("#if ") {
            let take = active && eval_portable_c_if(cond);
            pp_stack.push((active, take, take));
            continue;
        }
        if let Some(sym) = t.strip_prefix("#ifdef ") {
            let take = active && eval_portable_c_if(&format!("defined({})", sym.trim()));
            pp_stack.push((active, take, take));
            continue;
        }
        if let Some(sym) = t.strip_prefix("#ifndef ") {
            let take = active && !eval_portable_c_if(&format!("defined({})", sym.trim()));
            pp_stack.push((active, take, take));
            continue;
        }
        if t.starts_with("#elif ") {
            if let Some((parent, taken, cur)) = pp_stack.last_mut() {
                if *parent && !*taken {
                    let take = eval_portable_c_if(t.strip_prefix("#elif ").unwrap_or(""));
                    *taken = take;
                    *cur = take;
                } else {
                    *cur = false;
                }
            }
            continue;
        }
        if t == "#else" || t.starts_with("#else ") || t.starts_with("#else/") {
            if let Some((parent, taken, cur)) = pp_stack.last_mut() {
                *cur = *parent && !*taken;
                *taken = true;
            }
            continue;
        }
        if t == "#endif" || t.starts_with("#endif ") || t.starts_with("#endif/") {
            pp_stack.pop();
            continue;
        }
        if !active {
            continue;
        }
        if let Some(rest) = t.strip_prefix("#define").filter(|r| r.starts_with([' ', '\t'])) {
            let rest = rest.trim();
            // Function-like macro: `#define NAME(a, b) body` (no space between NAME and '(').
            if let Some(lp) = rest.find('(') {
                let prefix = &rest[..lp];
                if !prefix.is_empty()
                    && prefix
                        .chars()
                        .enumerate()
                        .all(|(i, c)| c == '_' || c.is_ascii_alphabetic() || (i > 0 && c.is_ascii_digit()))
                {
                    if let Some(rp) = find_matching_delim(rest, lp, '(', ')') {
                        let params: Vec<String> = rest[lp + 1..rp]
                            .split(',')
                            .map(|p| p.trim().to_string())
                            .filter(|p| !p.is_empty())
                            .collect();
                        let body = rest[rp + 1..].trim().to_string();
                        if !body.is_empty() {
                            fn_macros.push((prefix.to_string(), params, body));
                        }
                        continue;
                    }
                }
            }
            let mut parts = rest.splitn(2, |c: char| c.is_ascii_whitespace());
            if let Some(name) = parts.next() {
                let is_ident = !name.is_empty()
                    && name.chars().enumerate().all(|(i, c)| {
                        c == '_' || c.is_ascii_alphabetic() || (i > 0 && c.is_ascii_digit())
                    });
                if let Some(val) = parts.next() {
                    let val = val.trim();
                    let is_simple_lit = !val.is_empty()
                        && !val.contains('(')
                        && !val.contains(' ')
                        && val
                            .chars()
                            .next()
                            .map(|c| c.is_ascii_digit() || c == '\'' || c == '-')
                            .unwrap_or(false);
                    if is_ident && is_simple_lit {
                        macro_map.push((name.to_string(), val.to_string()));
                    }
                } else if is_ident {
                    // Empty attribute macro (e.g. `#define FORCE_INLINE`).
                    macro_map.push((name.to_string(), String::new()));
                }
            }
            continue;
        }
        if t.starts_with('#') || t.starts_with("using namespace") || t == "extern \"C\" {" {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }

    // Strip `typedef enum [Name] { ... } Alias;` and `enum Name { ... };`, collecting constants.
    let mut stripped = String::with_capacity(out.len());
    let mut pos = 0usize;
    while pos < out.len() {
        let rem = &out[pos..];
        let trim_off = rem.len() - rem.trim_start().len();
        let rem_t = &rem[trim_off..];
        let is_enum = rem_t.starts_with("typedef enum ")
            || rem_t.starts_with("typedef enum{")
            || rem_t.starts_with("enum ");
        if is_enum && rem_t.find('{').is_some() && rem_t.find('{') < rem_t.find(';') {
            stripped.push_str(&rem[..trim_off]);
            let brace_rel = rem_t.find('{').unwrap();
            if let Some(end_brace_rel) = find_matching_delim(rem_t, brace_rel, '{', '}') {
                if let Some(semi_rel) = rem_t[end_brace_rel + 1..].find(';') {
                    let body = &rem_t[brace_rel + 1..end_brace_rel];
                    let after_brace = rem_t[end_brace_rel + 1..end_brace_rel + 1 + semi_rel].trim();
                    let header = rem_t[..brace_rel]
                        .trim()
                        .trim_start_matches("typedef")
                        .trim()
                        .trim_start_matches("enum")
                        .trim();
                    if !header.is_empty() && header.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                        enum_types.push(header.to_string());
                    }
                    if !after_brace.is_empty()
                        && after_brace.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                    {
                        enum_types.push(after_brace.to_string());
                    }
                    let mut next_val: i64 = 0;
                    for entry in body.split(',') {
                        let e = entry.trim();
                        if e.is_empty() {
                            continue;
                        }
                        if let Some((ename, eval)) = e.split_once('=') {
                            let ename = ename.trim();
                            let eval = eval.trim();
                            let parsed = if let Some(h) = eval
                                .strip_prefix("0x")
                                .or_else(|| eval.strip_prefix("0X"))
                            {
                                i64::from_str_radix(h, 16).ok()
                            } else {
                                eval.parse::<i64>().ok()
                            };
                            if let Some(v) = parsed {
                                next_val = v;
                            }
                            if !ename.is_empty() {
                                macro_map.push((ename.to_string(), next_val.to_string()));
                            }
                        } else {
                            macro_map.push((e.to_string(), next_val.to_string()));
                        }
                        next_val += 1;
                    }
                    pos += trim_off + end_brace_rel + 1 + semi_rel + 1;
                    continue;
                }
            }
        }
        // Copy up to next newline
        if let Some(nl) = rem.find('\n') {
            stripped.push_str(&rem[..=nl]);
            pos += nl + 1;
        } else {
            stripped.push_str(rem);
            break;
        }
    }

    let mut res = stripped;
    if !fn_macros.is_empty() {
        res = expand_c_fn_macros(&res, &fn_macros);
    }
    for et in enum_types {
        res = replace_word(&res, &et, "int32_t");
    }
    for (k, v) in macro_map {
        if v.is_empty() {
            res = remove_word(&res, &k);
        } else {
            res = replace_word(&res, &k, &v);
        }
    }
    res
}

/// Widens C character literals used in `+`/`-` arithmetic (e.g. `'A' + idx` -> `('A' as u32) + idx`).
fn widen_c_char_arithmetic(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len() + 16);
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\'' {
            let start = i;
            let mut j = i + 1;
            while j < bytes.len() {
                if bytes[j] == b'\\' {
                    j = (j + 2).min(bytes.len());
                    continue;
                }
                if bytes[j] == b'\'' {
                    j += 1;
                    break;
                }
                j += 1;
            }
            let lit = &src[start..j];
            let mut k = j;
            while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                k += 1;
            }
            let followed_by_arith = k < bytes.len() && matches!(bytes[k], b'+' | b'-');
            if followed_by_arith {
                out.push_str(&format!("({lit} as u32)"));
            } else {
                out.push_str(lit);
            }
            i = j;
            continue;
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

fn strip_outer_parens(s: &str) -> &str {
    let mut cur = s.trim();
    while cur.starts_with('(') && cur.ends_with(')') {
        if find_matching_delim(cur, 0, '(', ')') == Some(cur.len() - 1) {
            cur = cur[1..cur.len() - 1].trim();
        } else {
            break;
        }
    }
    cur
}

fn split_top_level_logical(s: &str) -> Option<(usize, &'static str)> {
    let bytes = s.as_bytes();
    let mut depth = 0i32;
    let mut first_and: Option<usize> = None;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = (depth - 1).max(0),
            b'"' | b'\'' => {
                let q = bytes[i];
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' {
                        i += 2;
                        continue;
                    }
                    if bytes[i] == q {
                        break;
                    }
                    i += 1;
                }
            }
            _ if depth == 0 => {
                if bytes[i..].starts_with(b"||") {
                    return Some((i, "||"));
                }
                if bytes[i..].starts_with(b"&&") && first_and.is_none() {
                    first_and = Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    first_and.map(|idx| (idx, "&&"))
}

fn has_top_level_cmp_op(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut depth = 0i32;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = (depth - 1).max(0),
            b'"' | b'\'' => {
                let q = bytes[i];
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' {
                        i += 2;
                        continue;
                    }
                    if bytes[i] == q {
                        break;
                    }
                    i += 1;
                }
            }
            _ if depth == 0 => {
                if bytes[i..].starts_with(b"==")
                    || bytes[i..].starts_with(b"!=")
                    || bytes[i..].starts_with(b"<=")
                    || bytes[i..].starts_with(b">=")
                    || bytes[i..].starts_with(b"&&")
                    || bytes[i..].starts_with(b"||")
                {
                    return true;
                }
                if (bytes[i] == b'<' || bytes[i] == b'>')
                    && bytes.get(i + 1) != Some(&bytes[i])
                    && (i == 0 || bytes[i - 1] != bytes[i])
                {
                    return true;
                }
            }
            _ => {}
        }
        i += 1;
    }
    false
}

fn c_expr_is_bool(s: &str, var_types: &BTreeMap<String, MType>) -> bool {
    let inner = strip_outer_parens(s);
    if inner.is_empty() || inner == "true" || inner == "false" || inner.starts_with("if ") {
        return true;
    }
    if has_top_level_cmp_op(inner) {
        return true;
    }
    if let Some(ty) = var_types.get(inner) {
        if *ty == MType::Bool {
            return true;
        }
    }
    false
}

fn lower_c_bool_cond(s: &str, var_types: &BTreeMap<String, MType>) -> String {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let stripped = strip_outer_parens(trimmed);
    if let Some((op_idx, op)) = split_top_level_logical(stripped) {
        let lhs_raw = lower_c_bool_cond(&stripped[..op_idx], var_types);
        let rhs_raw = lower_c_bool_cond(&stripped[op_idx + op.len()..], var_types);
        let wrap = |side: String| -> String {
            if op == "&&"
                && split_top_level_logical(&side).is_some_and(|(_, child)| child == "||")
            {
                format!("({side})")
            } else {
                side
            }
        };
        return format!("{} {op} {}", wrap(lhs_raw), wrap(rhs_raw));
    }
    // Fold C null-pointer checks on non-null Phase references/slices (`ptr == 0` -> `false`, `ptr != 0` -> `true`)
    for (op, folded) in [("==", "false"), ("!=", "true")] {
        if let Some((lhs, rhs)) = stripped.split_once(op) {
            let l = lhs.trim();
            let r = rhs.trim();
            let is_null_lit = |x: &str| matches!(x, "0" | "0u" | "0u32" | "0usize" | "NULL" | "nullptr");
            let is_ref_or_slice = |x: &str| {
                matches!(
                    var_types.get(x),
                    Some(MType::Ref { .. }) | Some(MType::Slice { .. })
                )
            };
            if (is_ref_or_slice(l) && is_null_lit(r)) || (is_ref_or_slice(r) && is_null_lit(l)) {
                return folded.to_string();
            }
        }
    }
    if stripped.starts_with('!') && !stripped.starts_with("!=") {
        let operand = strip_outer_parens(&stripped[1..]);
        if !c_expr_is_bool(operand, var_types) {
            return format!("({operand} == 0)");
        }
        return format!("!({})", lower_c_bool_cond(operand, var_types));
    }
    if !c_expr_is_bool(stripped, var_types) {
        return format!("({stripped} != 0)");
    }
    trimmed.to_string()
}

fn rewrite_c_numeric_literals(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len() + 16);
    let mut i = 0;
    while i < bytes.len() {
        let prev_is_id = i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
        if !prev_is_id && bytes[i].is_ascii_digit() {
            let start = i;
            if bytes[i] == b'0' && i + 1 < bytes.len() && matches!(bytes[i + 1], b'x' | b'X') {
                i += 2;
                while i < bytes.len() && bytes[i].is_ascii_hexdigit() {
                    i += 1;
                }
            } else {
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                if i + 1 < bytes.len() && bytes[i] == b'.' && bytes[i + 1].is_ascii_digit() {
                    i += 1;
                    while i < bytes.len() && bytes[i].is_ascii_digit() {
                        i += 1;
                    }
                }
                if i < bytes.len() && matches!(bytes[i], b'e' | b'E') {
                    i += 1;
                    if i < bytes.len() && matches!(bytes[i], b'+' | b'-') {
                        i += 1;
                    }
                    while i < bytes.len() && bytes[i].is_ascii_digit() {
                        i += 1;
                    }
                }
            }
            let num = &src[start..i];
            let suf_start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let suf = &src[suf_start..i];
            match suf {
                "f" | "F" => {
                    out.push_str(num);
                    out.push_str("f32");
                }
                "u" | "U" => {
                    out.push_str(num);
                    out.push_str("u32");
                }
                "ul" | "UL" | "ull" | "ULL" => {
                    out.push_str(num);
                    out.push_str("u64");
                }
                "ll" | "LL" | "l" | "L" => {
                    out.push_str(num);
                    out.push_str("i64");
                }
                _ => {
                    out.push_str(num);
                    out.push_str(suf);
                }
            }
        } else {
            let ch = src[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn c_switch_arm_ends_with_uncond_return(seg: &str) -> bool {
    let bytes = seg.as_bytes();
    let mut depth = 0i32;
    let mut last_top_start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' || b == b'\'' {
            let q = b;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if bytes[i] == q {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if b == b'{' {
            depth += 1;
        } else if b == b'}' {
            depth -= 1;
            if depth == 0 {
                last_top_start = i + 1;
            }
        } else if b == b';' && depth == 0 {
            let stmt = seg[last_top_start..i].trim();
            last_top_start = i + 1;
            if !stmt.is_empty() && seg[i + 1..].trim().is_empty() {
                let is_ret = stmt == "return"
                    || stmt
                        .strip_prefix("return")
                        .is_some_and(|r| r.starts_with(char::is_whitespace) || r.starts_with('('));
                if is_ret && !stmt.starts_with("if") {
                    return true;
                }
            }
        }
        i += 1;
    }
    let tail = seg[last_top_start..].trim().trim_end_matches(';').trim();
    if tail == "return" {
        return true;
    }
    tail.strip_prefix("return")
        .is_some_and(|r| r.starts_with(char::is_whitespace) || r.starts_with('('))
}

fn is_getblock_fn_name(name: &str) -> bool {
    matches!(name, "getblock" | "getblock32" | "getblock64")
}

fn is_memcpy_le_getblock_fn(f: &MigratedFn) -> bool {
    if !is_getblock_fn_name(&f.name) || !(f.params.len() == 1 || f.params.len() == 2) {
        return false;
    }
    let (ref p0, ref t0) = f.params[0];
    let elem_ty = match t0 {
        MType::Slice { elem, .. } if **elem == MType::U32 => "u32",
        MType::Slice { elem, .. } if **elem == MType::U64 => "u64",
        _ => return false,
    };
    let lines: Vec<&str> = f
        .body_lines
        .iter()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty())
        .collect();
    if lines.len() != 3 {
        return false;
    }
    let Some(ret_var) = lines[2].strip_prefix("return ").map(str::trim) else {
        return false;
    };
    let decl_ok = lines[0].starts_with(&format!("let mut {ret_var}: {elem_ty}"));
    let copy_line = lines[1];
    let has_memcpy = copy_line.contains("memcpy(")
        && copy_line.contains(&format!("&{ret_var}"))
        && copy_line.contains(&format!("sizeof({ret_var})"))
        && copy_line.contains(p0);
    if f.params.len() == 1 {
        decl_ok && has_memcpy
    } else {
        let (ref p1, ref t1) = f.params[1];
        let is_int_idx = matches!(t1, MType::I32 | MType::I64 | MType::Usize | MType::U32);
        decl_ok && has_memcpy && is_int_idx && copy_line.contains(p1)
    }
}

fn is_trivial_le_getblock_fn(f: &MigratedFn) -> bool {
    if f.name != "getblock" || !(f.params.len() == 1 || f.params.len() == 2) {
        return false;
    }
    let (ref p0, ref t0) = f.params[0];
    let is_u32_or_u64_slice = matches!(
        t0,
        MType::Slice { elem, .. } if matches!(**elem, MType::U32 | MType::U64)
    );
    if !is_u32_or_u64_slice {
        return false;
    }
    let non_empty: Vec<&str> = f
        .body_lines
        .iter()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty())
        .collect();
    if non_empty.len() != 1 {
        return false;
    }
    let Some(rv) = non_empty[0].strip_prefix("return ") else {
        return false;
    };
    let rv = rv.trim();
    if f.params.len() == 1 {
        return rv == format!("*{p0}") || rv == format!("{p0}[0]");
    }
    let (ref p1, ref t1) = f.params[1];
    let is_int_idx = matches!(t1, MType::I32 | MType::I64 | MType::Usize | MType::U32);
    is_int_idx && rv == format!("{p0}[{p1}]")
}

fn is_portable_le_getblock_fn(f: &MigratedFn) -> bool {
    if f.name != "getblock" || !(f.params.len() == 1 || f.params.len() == 2) {
        return false;
    }
    let (ref p0, ref t0) = f.params[0];
    let want_nbytes = match t0 {
        MType::Slice { elem, .. } if **elem == MType::U32 => 4usize,
        MType::Slice { elem, .. } if **elem == MType::U64 => 8usize,
        _ => return false,
    };
    let joined: String = f
        .body_lines
        .iter()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    let rest = if f.params.len() == 1 {
        let p_a = format!("let mut c: &[u8] = (const uint8_t *){p0} return ");
        let p_b = format!("let mut c: &[u8] = (const uint8_t *)&{p0}[0] return ");
        let p_c = format!("let mut c: &[u8] = (const unsigned char *){p0} return ");
        let p_d = format!("let mut c: &[u8] = (const unsigned char *)&{p0}[0] return ");
        if let Some(r) = joined
            .strip_prefix(&p_a)
            .or_else(|| joined.strip_prefix(&p_b))
            .or_else(|| joined.strip_prefix(&p_c))
            .or_else(|| joined.strip_prefix(&p_d))
        {
            r
        } else {
            return false;
        }
    } else {
        let (ref p1, ref t1) = f.params[1];
        if !matches!(t1, MType::I32 | MType::I64 | MType::Usize | MType::U32) {
            return false;
        }
        let expected_prefix = format!("let mut c: &[u8] = (const uint8_t *)&{p0}[{p1}] return ");
        let Some(r) = joined.strip_prefix(&expected_prefix) else {
            return false;
        };
        r
    };
    let cast = if want_nbytes == 4 { "u32" } else { "u64" };
    let mut parts = Vec::with_capacity(want_nbytes);
    for k in 0..want_nbytes {
        if k == 0 {
            parts.push(format!("(c[0] as {cast})"));
        } else {
            parts.push(format!("(c[{k}] as {cast}) << {}", k * 8));
        }
    }
    let norm_actual: String = rest.split_whitespace().collect();
    let norm_expect: String = parts.join(" | ").split_whitespace().collect();
    norm_actual == norm_expect
}

/// Parses a C `switch` block body into arms of `(case_labels, body_text, stops_fallthrough)`.
/// Consecutive `case A: case B:` labels share the same body. Empty `case_labels` denotes `default:`.
/// Trailing `break;` statements inside an arm are stripped; `stops_fallthrough` records whether
/// control exited via `break;` or `return ...;`.
fn parse_c_switch_arms(body: &str) -> Option<Vec<(Vec<String>, String, bool)>> {
    let bytes = body.as_bytes();
    let mut arms: Vec<(Vec<String>, String, bool)> = Vec::new();
    let mut cur_labels: Vec<String> = Vec::new();
    let mut cur_body_start: Option<usize> = None;
    let mut i = 0usize;
    let mut brace_depth = 0i32;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' || b == b'\'' {
            let q = b;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if bytes[i] == q {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if b == b'{' {
            brace_depth += 1;
            i += 1;
            continue;
        }
        if b == b'}' {
            brace_depth -= 1;
            i += 1;
            continue;
        }
        if brace_depth == 0 {
            let rem = &body[i..];
            let is_case = rem.starts_with("case")
                && rem.as_bytes().get(4).is_some_and(|c| c.is_ascii_whitespace() || *c == b'(' || *c == b'\'')
                && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_');
            let is_default = rem.starts_with("default")
                && rem.as_bytes().get(7).is_some_and(|c| c.is_ascii_whitespace() || *c == b':')
                && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_');
            if is_case || is_default {
                // Find the label-terminating ':' at paren/bracket depth 0 outside quotes
                let start_off = if is_case { 4 } else { 7 };
                let mut j = i + start_off;
                let mut pdepth = 0i32;
                let mut colon_pos = None;
                while j < bytes.len() {
                    let cb = bytes[j];
                    if cb == b'"' || cb == b'\'' {
                        let q = cb;
                        j += 1;
                        while j < bytes.len() {
                            if bytes[j] == b'\\' && j + 1 < bytes.len() {
                                j += 2;
                                continue;
                            }
                            if bytes[j] == q {
                                j += 1;
                                break;
                            }
                            j += 1;
                        }
                        continue;
                    }
                    if cb == b'(' || cb == b'[' {
                        pdepth += 1;
                    } else if cb == b')' || cb == b']' {
                        pdepth -= 1;
                    } else if cb == b':' && pdepth == 0 {
                        colon_pos = Some(j);
                        break;
                    } else if cb == b';' && pdepth == 0 {
                        break;
                    }
                    j += 1;
                }
                if let Some(cp) = colon_pos {
                    if let Some(bstart) = cur_body_start {
                        let seg = body[bstart..i].trim();
                        if !seg.is_empty() {
                            let (cleaned, had_break) = strip_trailing_c_break(seg);
                            let stops = had_break || c_switch_arm_ends_with_uncond_return(&cleaned);
                            arms.push((std::mem::take(&mut cur_labels), cleaned, stops));
                        }
                    }
                    if is_case {
                        let lbl = body[i + 4..cp].trim().to_string();
                        cur_labels.push(lbl);
                    } else {
                        // default:
                        if !cur_labels.is_empty() {
                            // If preceded by fallthrough case labels, default absorbs them (else arm).
                            cur_labels.clear();
                        }
                    }
                    i = cp + 1;
                    cur_body_start = Some(i);
                    continue;
                }
            }
        }
        i += 1;
    }

    if let Some(bstart) = cur_body_start {
        let seg = body[bstart..].trim();
        let (cleaned, _) = strip_trailing_c_break(seg);
        if !cur_labels.is_empty() || !cleaned.is_empty() {
            arms.push((cur_labels, cleaned, true));
        }
    }
    if arms.is_empty() {
        None
    } else {
        Some(arms)
    }
}

fn strip_trailing_c_break(seg: &str) -> (String, bool) {
    let mut s = seg.trim();
    let mut had_break = false;
    loop {
        if let Some(rest) = s.strip_suffix("break;") {
            had_break = true;
            s = rest.trim_end();
        } else {
            break;
        }
    }
    (s.to_string(), had_break)
}

fn is_c_char_literal(s: &str) -> bool {
    let t = s.trim();
    t.len() >= 3 && t.starts_with('\'') && t.ends_with('\'')
}

/// Lowers a C struct brace initializer `{ ... }` (positional, out-of-order `.field = expr`,
/// or partial with C99 zero-fill) into a Phase constructor call `StructName(a, b, ...)`.
fn lower_c_struct_brace_init(
    sname: &str,
    inner: &str,
    var_types: &BTreeMap<String, MType>,
    structs: &[MigratedStruct],
) -> String {
    let parts: Vec<&str> = split_top_level_commas(inner.trim())
        .into_iter()
        .map(|part| part.trim())
        .filter(|part| !part.is_empty())
        .collect();
    if let Some(def) = structs.iter().find(|s| s.name == sname) {
        let mut slots: Vec<Option<String>> = vec![None; def.fields.len()];
        let mut cursor = 0usize;
        for part in parts {
            let (slot_idx, expr_s) = if let Some(rest) = part.strip_prefix('.') {
                if let Some((fname, fval)) = rest.split_once('=') {
                    let fn_t = fname.trim();
                    if !fval.starts_with('=')
                        && !fn_t.is_empty()
                        && fn_t.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                    {
                        if let Some(idx) = def.fields.iter().position(|(f, _)| f == fn_t) {
                            cursor = idx + 1;
                            (Some(idx), fval.trim())
                        } else {
                            (None, part)
                        }
                    } else {
                        (Some(cursor), part)
                    }
                } else {
                    (Some(cursor), part)
                }
            } else {
                let idx = cursor;
                cursor += 1;
                (Some(idx), part)
            };
            if let Some(idx) = slot_idx {
                if idx < slots.len() {
                    let fty = &def.fields[idx].1;
                    slots[idx] = Some(translate_c_expr(expr_s, var_types, Some(fty)));
                }
            }
        }
        let args: Vec<String> = slots
            .into_iter()
            .enumerate()
            .map(|(idx, val_opt)| {
                val_opt.unwrap_or_else(|| {
                    c_zero_literal(&def.fields[idx].1)
                        .unwrap_or("0")
                        .to_string()
                })
            })
            .collect();
        format!("{sname}({})", args.join(", "))
    } else {
        let args: Vec<String> = parts
            .into_iter()
            .map(|part| {
                let expr_s = if let Some(rest) = part.strip_prefix('.') {
                    if let Some((fname, fval)) = rest.split_once('=') {
                        let fn_t = fname.trim();
                        if !fval.starts_with('=')
                            && !fn_t.is_empty()
                            && fn_t.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                        {
                            fval.trim()
                        } else {
                            part
                        }
                    } else {
                        part
                    }
                } else {
                    part
                };
                translate_c_expr(expr_s, var_types, None)
            })
            .collect();
        format!("{sname}({})", args.join(", "))
    }
}

/// Replaces C99 struct compound literals like `(Box3){ .z = z, .x = x, .y = y }`
/// with Phase constructor calls `Box3(x, y, z)`.
fn lower_c_compound_literals(
    expr: &str,
    var_types: &BTreeMap<String, MType>,
    known_structs: &BTreeSet<String>,
    structs: &[MigratedStruct],
) -> String {
    let mut s = expr.to_string();
    loop {
        let bytes = s.as_bytes();
        let mut found: Option<(usize, usize, String, String)> = None;
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'(' {
                if let Some(rp) = find_matching_delim(&s, i, '(', ')') {
                    let ty_raw = s[i + 1..rp].trim();
                    let ty_name = ty_raw.strip_prefix("struct ").unwrap_or(ty_raw).trim();
                    if known_structs.contains(ty_name) {
                        let after_rp = s[rp + 1..].trim_start();
                        let ws = s[rp + 1..].len() - after_rp.len();
                        if after_rp.starts_with('{') {
                            let lb = rp + 1 + ws;
                            if let Some(rb) = find_matching_delim(&s, lb, '{', '}') {
                                let inner = s[lb + 1..rb].to_string();
                                found = Some((i, rb + 1, ty_name.to_string(), inner));
                                break;
                            }
                        }
                    }
                }
            }
            i += 1;
        }
        let Some((start, end, sname, inner)) = found else {
            break;
        };
        let repl = lower_c_struct_brace_init(&sname, &inner, var_types, structs);
        s.replace_range(start..end, &repl);
    }
    s
}

fn translate_c_block_lines(
    body: &str,
    var_types: &mut BTreeMap<String, MType>,
    known_structs: &BTreeSet<String>,
    structs: &[MigratedStruct],
    ret_ty: &MType,
    indent: usize,
) -> Vec<String> {
    let pad = "  ".repeat(indent);
    let mut out = Vec::new();
    let bytes = body.as_bytes();
    let mut pos = 0usize;

    while pos < bytes.len() {
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }
        let rem = &body[pos..];

        // 1. `for (init; cond; step) { ... }`
        if rem.starts_with("for")
            && rem.as_bytes().get(3).is_some_and(|b| b.is_ascii_whitespace() || *b == b'(')
        {
            if let Some(lp) = rem.find('(') {
                if let Some(rp) = find_matching_delim(rem, lp, '(', ')') {
                    let hdr = rem[lp + 1..rp].trim();
                    let after_hdr = rem[rp + 1..].trim_start();
                    let ws_skip = rem[rp + 1..].len() - after_hdr.len();
                    let body_start_rel = rp + 1 + ws_skip;
                    if after_hdr.starts_with('{') {
                        if let Some(rb) = find_matching_delim(after_hdr, 0, '{', '}') {
                            let inner_body = &after_hdr[1..rb];
                            let parts: Vec<&str> = hdr.split(';').collect();
                            if parts.len() == 3 {
                                // Emit init (as `let mut` if decl) + `while cond { body; step }`
                                let init_s = parts[0].trim();
                                let cond_s = parts[1].trim();
                                let step_s = parts[2].trim();
                                if let Some(decls) =
                                    try_translate_c_multi_vardecl(init_s, var_types, known_structs, &pad)
                                {
                                    for (vname, vty, init_line) in decls {
                                        var_types.insert(vname, vty);
                                        out.push(init_line);
                                    }
                                } else if let Some((vname, vty, init_line)) =
                                    try_translate_c_vardecl_with_structs(init_s, var_types, known_structs, structs, &pad)
                                {
                                    var_types.insert(vname, vty);
                                    out.push(init_line);
                                } else if !init_s.is_empty() {
                                    out.push(format!("{pad}{}", translate_c_stmt_simple(init_s, var_types)));
                                }
                                let cond_ph = if cond_s.is_empty() {
                                    "true".to_string()
                                } else {
                                    translate_c_expr(cond_s, var_types, Some(&MType::Bool))
                                };
                                out.push(format!("{pad}while {cond_ph} {{"));
                                let inner_lines = translate_c_block_lines(
                                    inner_body,
                                    var_types,
                                    known_structs,
                                    structs,
                                    ret_ty,
                                    indent + 1,
                                );
                                out.extend(inner_lines);
                                if !step_s.is_empty() {
                                    let inner_pad = "  ".repeat(indent + 1);
                                    out.push(format!(
                                        "{inner_pad}{}",
                                        translate_c_stmt_simple(step_s, var_types)
                                    ));
                                }
                                out.push(format!("{pad}}}"));
                            }
                            pos += body_start_rel + rb + 1;
                            continue;
                        }
                    } else if let Some(semi) = find_top_level_char(after_hdr, ';') {
                        let inner_stmt = after_hdr[..semi + 1].trim();
                        let parts: Vec<&str> = hdr.split(';').collect();
                        if parts.len() == 3 {
                            let init_s = parts[0].trim();
                            let cond_s = parts[1].trim();
                            let step_s = parts[2].trim();
                            if let Some(decls) =
                                try_translate_c_multi_vardecl(init_s, var_types, known_structs, &pad)
                            {
                                for (vname, vty, init_line) in decls {
                                    var_types.insert(vname, vty);
                                    out.push(init_line);
                                }
                            } else if let Some((vname, vty, init_line)) =
                                try_translate_c_vardecl_with_structs(init_s, var_types, known_structs, structs, &pad)
                            {
                                var_types.insert(vname, vty);
                                out.push(init_line);
                            } else if !init_s.is_empty() {
                                out.push(format!("{pad}{}", translate_c_stmt_simple(init_s, var_types)));
                            }
                            let cond_ph = if cond_s.is_empty() {
                                "true".to_string()
                            } else {
                                translate_c_expr(cond_s, var_types, Some(&MType::Bool))
                            };
                            out.push(format!("{pad}while {cond_ph} {{"));
                            let inner_lines = translate_c_block_lines(
                                inner_stmt,
                                var_types,
                                known_structs,
                                structs,
                                ret_ty,
                                indent + 1,
                            );
                            out.extend(inner_lines);
                            if !step_s.is_empty() {
                                let inner_pad = "  ".repeat(indent + 1);
                                out.push(format!(
                                    "{inner_pad}{}",
                                    translate_c_stmt_simple(step_s, var_types)
                                ));
                            }
                            out.push(format!("{pad}}}"));
                            pos += body_start_rel + semi + 1;
                            continue;
                        }
                    }
                }
            }
        }

        // 2. `while (cond) { ... }`
        if rem.starts_with("while")
            && rem.as_bytes().get(5).is_some_and(|b| b.is_ascii_whitespace() || *b == b'(')
        {
            if let Some(lp) = rem.find('(') {
                if let Some(rp) = find_matching_delim(rem, lp, '(', ')') {
                    let cond = translate_c_expr(rem[lp + 1..rp].trim(), var_types, Some(&MType::Bool));
                    let after_hdr = rem[rp + 1..].trim_start();
                    let ws_skip = rem[rp + 1..].len() - after_hdr.len();
                    if after_hdr.starts_with('{') {
                        if let Some(rb) = find_matching_delim(after_hdr, 0, '{', '}') {
                            let inner_body = &after_hdr[1..rb];
                            out.push(format!("{pad}while {cond} {{"));
                            out.extend(translate_c_block_lines(
                                inner_body,
                                var_types,
                                known_structs,
                                structs,
                                ret_ty,
                                indent + 1,
                            ));
                            out.push(format!("{pad}}}"));
                            pos += rp + 1 + ws_skip + rb + 1;
                            continue;
                        }
                    }
                }
            }
        }

        // 2b. `do { ... } while (cond);`
        if rem.starts_with("do")
            && rem.as_bytes().get(2).is_some_and(|b| b.is_ascii_whitespace() || *b == b'{')
        {
            let after_do = rem[2..].trim_start();
            let ws_do = rem[2..].len() - after_do.len();
            if after_do.starts_with('{') {
                if let Some(rb) = find_matching_delim(after_do, 0, '{', '}') {
                    let inner_body = &after_do[1..rb];
                    let after_blk = after_do[rb + 1..].trim_start();
                    let ws_blk = after_do[rb + 1..].len() - after_blk.len();
                    if after_blk.starts_with("while")
                        && after_blk
                            .as_bytes()
                            .get(5)
                            .is_some_and(|b| b.is_ascii_whitespace() || *b == b'(')
                    {
                        if let Some(lp) = after_blk.find('(') {
                            if let Some(rp) = find_matching_delim(after_blk, lp, '(', ')') {
                                let cond = translate_c_expr(
                                    after_blk[lp + 1..rp].trim(),
                                    var_types,
                                    Some(&MType::Bool),
                                );
                                let after_rp = after_blk[rp + 1..].trim_start();
                                let ws_rp = after_blk[rp + 1..].len() - after_rp.len();
                                let semi_skip = if after_rp.starts_with(';') { 1 } else { 0 };
                                let flag = format!("__mig_do_{pos}");
                                let inner_pad = "  ".repeat(indent + 1);
                                out.push(format!("{pad}let mut {flag}: bool = true"));
                                out.push(format!("{pad}while {flag} || ({cond}) {{"));
                                out.push(format!("{inner_pad}{flag} = false"));
                                out.extend(translate_c_block_lines(
                                    inner_body,
                                    var_types,
                                    known_structs,
                                    structs,
                                    ret_ty,
                                    indent + 1,
                                ));
                                out.push(format!("{pad}}}"));
                                pos += 2 + ws_do + rb + 1 + ws_blk + rp + 1 + ws_rp + semi_skip;
                                continue;
                            }
                        }
                    }
                }
            }
        }

        // 2c. `switch (expr) { case ...: ... default: ... }`
        if rem.starts_with("switch")
            && rem.as_bytes().get(6).is_some_and(|b| b.is_ascii_whitespace() || *b == b'(')
        {
            if let Some(lp) = rem.find('(') {
                if let Some(rp) = find_matching_delim(rem, lp, '(', ')') {
                    let sw_raw = rem[lp + 1..rp].trim();
                    let after_hdr = rem[rp + 1..].trim_start();
                    let ws_skip = rem[rp + 1..].len() - after_hdr.len();
                    if after_hdr.starts_with('{') {
                        if let Some(rb) = find_matching_delim(after_hdr, 0, '{', '}') {
                            let sw_body = &after_hdr[1..rb];
                            if let Some(arms) = parse_c_switch_arms(sw_body) {
                                let sw_ty = var_types.get(sw_raw).cloned();
                                let sw_expr = translate_c_expr(sw_raw, var_types, sw_ty.as_ref());
                                let sw_tmp = format!("__mig_sw_{pos}");
                                out.push(format!("{pad}let {sw_tmp} = {sw_expr}"));
                                let mut default_body: Option<String> = None;
                                let mut case_arms: Vec<(Vec<String>, String, bool)> = Vec::new();
                                for (labels, abody, stops) in arms {
                                    if labels.is_empty() {
                                        default_body = Some(abody);
                                    } else {
                                        case_arms.push((labels, abody, stops));
                                    }
                                }
                                let int_cast = sw_ty.as_ref().and_then(|t| match t {
                                    MType::U8 | MType::I8 | MType::U16 | MType::I16
                                    | MType::U32 | MType::I32 | MType::U64 | MType::I64
                                    | MType::Usize => Some(t.to_phase()),
                                    _ => None,
                                });
                                let has_fallthrough = case_arms
                                    .iter()
                                    .enumerate()
                                    .any(|(idx, (_, _, stops))| {
                                        !*stops && (idx + 1 < case_arms.len() || default_body.is_some())
                                    });
                                if has_fallthrough {
                                    let fall_var = format!("__mig_sw_fall_{pos}");
                                    out.push(format!("{pad}let mut {fall_var}: bool = false"));
                                    for (idx, (labels, abody, stops)) in case_arms.iter().enumerate() {
                                        let cond_parts: Vec<String> = labels
                                            .iter()
                                            .map(|lbl| {
                                                let lbl_ph = translate_c_expr(lbl, var_types, sw_ty.as_ref());
                                                let rhs = if is_c_char_literal(&lbl_ph) {
                                                    if let Some(ref cty) = int_cast {
                                                        format!("({lbl_ph} as {cty})")
                                                    } else {
                                                        lbl_ph
                                                    }
                                                } else {
                                                    lbl_ph
                                                };
                                                format!("({sw_tmp} == {rhs})")
                                            })
                                            .collect();
                                        let cond_str = cond_parts.join(" || ");
                                        if idx == 0 {
                                            out.push(format!("{pad}if {cond_str} {{"));
                                        } else {
                                            out.push(format!("{pad}if {fall_var} || {cond_str} {{"));
                                        }
                                        out.extend(translate_c_block_lines(
                                            abody,
                                            var_types,
                                            known_structs,
                                            structs,
                                            ret_ty,
                                            indent + 1,
                                        ));
                                        if !*stops {
                                            out.push(format!("{pad}  {fall_var} = true"));
                                        } else if idx + 1 < case_arms.len() {
                                            out.push(format!("{pad}  {fall_var} = false"));
                                        }
                                        out.push(format!("{pad}}}"));
                                    }
                                    if let Some(dbody) = default_body {
                                        out.push(format!("{pad}if {fall_var} {{"));
                                        out.extend(translate_c_block_lines(
                                            &dbody,
                                            var_types,
                                            known_structs,
                                            structs,
                                            ret_ty,
                                            indent + 1,
                                        ));
                                        out.push(format!("{pad}}}"));
                                    }
                                } else {
                                    for (idx, (labels, abody, _)) in case_arms.iter().enumerate() {
                                        let cond_parts: Vec<String> = labels
                                            .iter()
                                            .map(|lbl| {
                                                let lbl_ph = translate_c_expr(lbl, var_types, sw_ty.as_ref());
                                                let rhs = if is_c_char_literal(&lbl_ph) {
                                                    if let Some(ref cty) = int_cast {
                                                        format!("({lbl_ph} as {cty})")
                                                    } else {
                                                        lbl_ph
                                                    }
                                                } else {
                                                    lbl_ph
                                                };
                                                format!("({sw_tmp} == {rhs})")
                                            })
                                            .collect();
                                        let cond_str = cond_parts.join(" || ");
                                        let kw = if idx == 0 { "if" } else { "} else if" };
                                        out.push(format!("{pad}{kw} {cond_str} {{"));
                                        out.extend(translate_c_block_lines(
                                            abody,
                                            var_types,
                                            known_structs,
                                            structs,
                                            ret_ty,
                                            indent + 1,
                                        ));
                                    }
                                    if let Some(dbody) = default_body {
                                        if case_arms.is_empty() {
                                            out.push(format!("{pad}if true {{"));
                                        } else {
                                            out.push(format!("{pad}}} else {{"));
                                        }
                                        out.extend(translate_c_block_lines(
                                            &dbody,
                                            var_types,
                                            known_structs,
                                            structs,
                                            ret_ty,
                                            indent + 1,
                                        ));
                                        out.push(format!("{pad}}}"));
                                    } else if !case_arms.is_empty() {
                                        out.push(format!("{pad}}}"));
                                    }
                                }
                                pos += rp + 1 + ws_skip + rb + 1;
                                continue;
                            }
                        }
                    }
                }
            }
        }

        // 3. `if (cond) { ... } [else { ... }]`
        if rem.starts_with("if")
            && rem.as_bytes().get(2).is_some_and(|b| b.is_ascii_whitespace() || *b == b'(')
        {
            if let Some(lp) = rem.find('(') {
                if let Some(rp) = find_matching_delim(rem, lp, '(', ')') {
                    let cond = translate_c_expr(rem[lp + 1..rp].trim(), var_types, Some(&MType::Bool));
                    let after_hdr = rem[rp + 1..].trim_start();
                    let ws_skip = rem[rp + 1..].len() - after_hdr.len();
                    if after_hdr.starts_with('{') {
                        if let Some(rb) = find_matching_delim(after_hdr, 0, '{', '}') {
                            let then_body = &after_hdr[1..rb];
                            let mut consumed = rp + 1 + ws_skip + rb + 1;
                            out.push(format!("{pad}if {cond} {{"));
                            out.extend(translate_c_block_lines(
                                then_body,
                                var_types,
                                known_structs,
                                structs,
                                ret_ty,
                                indent + 1,
                            ));
                            // Optional `else if (...) { ... }` chain and/or final `else { ... }`
                            loop {
                                let after_then = rem[consumed..].trim_start();
                                let else_ws = rem[consumed..].len() - after_then.len();
                                if after_then.starts_with("else")
                                    && after_then
                                        .as_bytes()
                                        .get(4)
                                        .is_some_and(|b| b.is_ascii_whitespace() || *b == b'{')
                                {
                                    let after_else = after_then[4..].trim_start();
                                    let e_ws2 = after_then[4..].len() - after_else.len();
                                    if after_else.starts_with("if")
                                        && after_else
                                            .as_bytes()
                                            .get(2)
                                            .is_some_and(|b| b.is_ascii_whitespace() || *b == b'(')
                                    {
                                        if let Some(elp) = after_else.find('(') {
                                            if let Some(erp) = find_matching_delim(after_else, elp, '(', ')') {
                                                let econd = translate_c_expr(
                                                    after_else[elp + 1..erp].trim(),
                                                    var_types,
                                                    Some(&MType::Bool),
                                                );
                                                let after_ehdr = after_else[erp + 1..].trim_start();
                                                let ews3 = after_else[erp + 1..].len() - after_ehdr.len();
                                                if after_ehdr.starts_with('{') {
                                                    if let Some(erb) = find_matching_delim(after_ehdr, 0, '{', '}') {
                                                        let elif_body = &after_ehdr[1..erb];
                                                        out.push(format!("{pad}}} else if {econd} {{"));
                                                        out.extend(translate_c_block_lines(
                                                            elif_body,
                                                            var_types,
                                                            known_structs,
                                                            structs,
                                                            ret_ty,
                                                            indent + 1,
                                                        ));
                                                        consumed += else_ws + 4 + e_ws2 + erp + 1 + ews3 + erb + 1;
                                                        continue;
                                                    }
                                                }
                                            }
                                        }
                                        break;
                                    } else if after_else.starts_with('{') {
                                        if let Some(erb) = find_matching_delim(after_else, 0, '{', '}') {
                                            let else_body = &after_else[1..erb];
                                            out.push(format!("{pad}}} else {{"));
                                            out.extend(translate_c_block_lines(
                                                else_body,
                                                var_types,
                                                known_structs,
                                                structs,
                                                ret_ty,
                                                indent + 1,
                                            ));
                                            consumed += else_ws + 4 + e_ws2 + erb + 1;
                                        }
                                        break;
                                    } else {
                                        break;
                                    }
                                } else {
                                    break;
                                }
                            }
                            out.push(format!("{pad}}}"));
                            pos += consumed;
                            continue;
                        }
                    } else if let Some(semi) = after_hdr.find(';') {
                        let single = after_hdr[..semi].trim();
                        out.push(format!("{pad}if {cond} {{"));
                        let inner_pad = "  ".repeat(indent + 1);
                        if let Some(ret_val) = single.strip_prefix("return") {
                            let rv = ret_val.trim();
                            if rv.is_empty() {
                                out.push(format!("{inner_pad}return"));
                            } else {
                                out.push(format!(
                                    "{inner_pad}return {}",
                                    translate_c_expr(rv, var_types, Some(ret_ty))
                                ));
                            }
                        } else {
                            out.push(format!(
                                "{inner_pad}{}",
                                translate_c_stmt_simple(single, var_types)
                            ));
                        }
                        out.push(format!("{pad}}}"));
                        pos += rp + 1 + ws_skip + semi + 1;
                        continue;
                    }
                }
            }
        }

        // 3b. Bare nested lexical block `{ ... }` -> `if true { ... }` (lexical scope stmt in Phase)
        if rem.starts_with('{') {
            if let Some(rb) = find_matching_delim(rem, 0, '{', '}') {
                let inner_body = &rem[1..rb];
                out.push(format!("{pad}if true {{"));
                let mut inner_vars = var_types.clone();
                out.extend(translate_c_block_lines(
                    inner_body,
                    &mut inner_vars,
                    known_structs,
                    structs,
                    ret_ty,
                    indent + 1,
                ));
                out.push(format!("{pad}}}"));
                pos += rb + 1;
                continue;
            }
        }

        // 4. Simple semicolon-terminated statement
        if let Some(semi) = rem.find(';') {
            let stmt = rem[..semi].trim();
            pos += semi + 1;
            if stmt.is_empty() {
                continue;
            }
            if let Some(ret_rest) = stmt.strip_prefix("return") {
                if ret_rest.is_empty() || ret_rest.starts_with(char::is_whitespace) || ret_rest.starts_with('(') {
                    let rv = ret_rest.trim();
                    if rv.is_empty() {
                        out.push(format!("{pad}return"));
                    } else {
                        let rv_lit = lower_c_compound_literals(rv, var_types, known_structs, structs);
                        out.push(format!(
                            "{pad}return {}",
                            translate_c_expr(&rv_lit, var_types, Some(ret_ty))
                        ));
                    }
                    continue;
                }
            }
            if let Some(decls) =
                try_translate_c_multi_vardecl(stmt, var_types, known_structs, &pad)
            {
                for (vname, vty, decl_line) in decls {
                    var_types.insert(vname, vty);
                    out.push(decl_line);
                }
                continue;
            }
            if let Some((vname, vty, decl_line)) =
                try_translate_c_vardecl_with_structs(stmt, var_types, known_structs, structs, &pad)
            {
                var_types.insert(vname, vty);
                out.push(decl_line);
                continue;
            }
            let stmt_lit = lower_c_compound_literals(stmt, var_types, known_structs, structs);
            out.push(format!("{pad}{}", translate_c_stmt_simple(&stmt_lit, var_types)));
        } else {
            break;
        }
    }
    out
}

fn c_zero_literal(ty: &MType) -> Option<&'static str> {
    Some(match ty {
        MType::Bool => "false",
        MType::I8 => "0i8",
        MType::U8 => "0u8",
        MType::I16 => "0i16",
        MType::U16 => "0u16",
        MType::I32 => "0",
        MType::U32 => "0u32",
        MType::I64 => "0i64",
        MType::U64 => "0u64",
        MType::Usize => "0usize",
        MType::F32 => "0.0f32",
        MType::F64 => "0.0",
        _ => return None,
    })
}

fn try_translate_c_array_decl(
    stmt: &str,
    var_types: &BTreeMap<String, MType>,
    known_structs: &BTreeSet<String>,
    pad: &str,
) -> Option<(String, MType, String)> {
    let (lhs, rhs_opt) = match stmt.split_once('=') {
        Some((l, r)) => {
            if r.starts_with('=')
                || l.ends_with(['!', '<', '>', '+', '-', '*', '/', '%', '&', '|', '^'])
            {
                return None;
            }
            (l.trim(), Some(r.trim()))
        }
        None => (stmt.trim(), None),
    };
    let lb = lhs.find('[')?;
    if !lhs.ends_with(']') {
        return None;
    }
    let len_str = lhs[lb + 1..lhs.len() - 1].trim();
    let len: usize = len_str.parse().ok()?;
    if len == 0 || len > 4096 {
        return None;
    }
    let decl_head = lhs[..lb].trim();
    let mut split_at = decl_head.len();
    for (i, c) in decl_head.char_indices().rev() {
        if c.is_ascii_alphanumeric() || c == '_' {
            split_at = i;
        } else {
            break;
        }
    }
    if split_at == 0 || split_at >= decl_head.len() {
        return None;
    }
    let ty_str = decl_head[..split_at].trim();
    let vname = decl_head[split_at..].trim();
    if vname.is_empty() || !vname.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return None;
    }
    let elem_ty = parse_c_type(ty_str, known_structs)?;
    let zero_lit = c_zero_literal(&elem_ty)?;
    let elems: Vec<String> = if let Some(rhs) = rhs_opt {
        let inner = rhs.strip_prefix('{')?.strip_suffix('}')?.trim();
        if inner.is_empty() {
            vec![zero_lit.to_string(); len]
        } else {
            let mut vals: Vec<String> = split_top_level_commas(inner)
                .into_iter()
                .map(|part| part.trim())
                .filter(|part| !part.is_empty())
                .map(|part| translate_c_expr(part, var_types, Some(&elem_ty)))
                .collect();
            if vals.len() > len {
                return None;
            }
            vals.resize(len, zero_lit.to_string());
            vals
        }
    } else {
        vec![zero_lit.to_string(); len]
    };
    let line = format!(
        "{pad}let mut {vname}: [{}; {len}] = [{}]",
        elem_ty.to_phase(),
        elems.join(", ")
    );
    let arr_ty = MType::Slice {
        is_mut: true,
        elem: Box::new(elem_ty),
    };
    Some((vname.to_string(), arr_ty, line))
}

/// Splits comma-separated C variable declarations like `int64_t a = 0, b = 1, c`
/// into individual `(name, MType, phase_let_line)` entries.
fn try_translate_c_multi_vardecl(
    stmt: &str,
    var_types: &BTreeMap<String, MType>,
    known_structs: &BTreeSet<String>,
    pad: &str,
) -> Option<Vec<(String, MType, String)>> {
    let parts = split_top_level_commas(stmt);
    if parts.len() < 2 {
        return None;
    }
    // First item must carry the shared type specifier, e.g. `int64_t a = 0` or `uint32_t x`.
    let first = parts[0].trim();
    let (first_lhs, first_rhs_opt) = if let Some((l, r)) = first.split_once('=') {
        if r.starts_with('=')
            || l.ends_with(['!', '<', '>', '+', '-', '*', '/', '%', '&', '|', '^'])
        {
            return None;
        }
        (l.trim(), Some(r.trim()))
    } else {
        (first, None)
    };
    let mut split_at = first_lhs.len();
    for (i, c) in first_lhs.char_indices().rev() {
        if c.is_ascii_alphanumeric() || c == '_' {
            split_at = i;
        } else {
            break;
        }
    }
    if split_at == 0 || split_at >= first_lhs.len() {
        return None;
    }
    let ty_str = first_lhs[..split_at].trim();
    let first_name = first_lhs[split_at..].trim();
    if first_name.is_empty() || !first_name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return None;
    }
    let vty = parse_c_type(ty_str, known_structs)?;
    if vty == MType::Void {
        return None;
    }
    let mut local_vt = var_types.clone();
    let mut results = Vec::with_capacity(parts.len());

    let first_rhs = match first_rhs_opt {
        Some(r) => translate_c_expr(r, &local_vt, Some(&vty)),
        None => c_zero_literal(&vty)?.to_string(),
    };
    results.push((
        first_name.to_string(),
        vty.clone(),
        format!("{pad}let mut {first_name}: {} = {first_rhs}", vty.to_phase()),
    ));
    local_vt.insert(first_name.to_string(), vty.clone());

    for raw in &parts[1..] {
        let item = raw.trim();
        let (name, rhs_opt) = if let Some((l, r)) = item.split_once('=') {
            if r.starts_with('=')
                || l.ends_with(['!', '<', '>', '+', '-', '*', '/', '%', '&', '|', '^'])
            {
                return None;
            }
            (l.trim(), Some(r.trim()))
        } else {
            (item, None)
        };
        if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return None;
        }
        let rhs_ph = match rhs_opt {
            Some(r) => translate_c_expr(r, &local_vt, Some(&vty)),
            None => c_zero_literal(&vty)?.to_string(),
        };
        results.push((
            name.to_string(),
            vty.clone(),
            format!("{pad}let mut {name}: {} = {rhs_ph}", vty.to_phase()),
        ));
        local_vt.insert(name.to_string(), vty.clone());
    }
    Some(results)
}

#[cfg(test)]
fn try_translate_c_vardecl(
    stmt: &str,
    var_types: &BTreeMap<String, MType>,
    known_structs: &BTreeSet<String>,
    pad: &str,
) -> Option<(String, MType, String)> {
    try_translate_c_vardecl_with_structs(stmt, var_types, known_structs, &[], pad)
}

fn try_translate_c_vardecl_with_structs(
    stmt: &str,
    var_types: &BTreeMap<String, MType>,
    known_structs: &BTreeSet<String>,
    structs: &[MigratedStruct],
    pad: &str,
) -> Option<(String, MType, String)> {
    if let Some(arr_decl) = try_translate_c_array_decl(stmt, var_types, known_structs, pad) {
        return Some(arr_decl);
    }
    // Uninitialized scalar variable declaration: `uint32_t k;` -> `let mut k: u32 = 0u32`
    if !stmt.contains('=') && !stmt.contains('[') && !stmt.contains('(') && !stmt.contains(')') {
        let trimmed = stmt.trim();
        let mut split_at = trimmed.len();
        for (i, c) in trimmed.char_indices().rev() {
            if c.is_ascii_alphanumeric() || c == '_' {
                split_at = i;
            } else {
                break;
            }
        }
        if split_at > 0 && split_at < trimmed.len() {
            let ty_str = trimmed[..split_at].trim();
            let vname = trimmed[split_at..].trim();
            if !vname.is_empty()
                && vname.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                && vname
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            {
                if let Some(vty) = parse_c_type(ty_str, known_structs) {
                    if vty != MType::Void {
                        if let Some(zero) = c_zero_literal(&vty) {
                            let line = format!("{pad}let mut {vname}: {} = {zero}", vty.to_phase());
                            return Some((vname.to_string(), vty, line));
                        }
                    }
                }
            }
        }
    }
    let (lhs, rhs) = stmt.split_once('=')?;
    // Reject `==`, `!=`, `<=`, `>=`, `+=`, `-=`, `*=`, `/=`, `%=`, `&=`, `|=`, `^=`, `<<=`, `>>=`
    if rhs.starts_with('=')
        || lhs.ends_with(['!', '<', '>', '+', '-', '*', '/', '%', '&', '|', '^'])
    {
        return None;
    }
    let lhs = lhs.trim();
    let mut split_at = lhs.len();
    for (i, c) in lhs.char_indices().rev() {
        if c.is_ascii_alphanumeric() || c == '_' {
            split_at = i;
        } else {
            break;
        }
    }
    if split_at == 0 || split_at >= lhs.len() {
        return None;
    }
    let ty_str = lhs[..split_at].trim();
    let vname = lhs[split_at..].trim();
    let vty = parse_c_type(ty_str, known_structs)?;
    if vty == MType::Void {
        return None;
    }
    let rhs_trim = rhs.trim();
    let rhs_ph = if let MType::Struct(ref sname) = vty {
        if let Some(inner) = rhs_trim.strip_prefix('{').and_then(|x| x.strip_suffix('}')) {
            lower_c_struct_brace_init(sname, inner, var_types, structs)
        } else {
            let lowered = lower_c_compound_literals(rhs_trim, var_types, known_structs, structs);
            translate_c_expr(&lowered, var_types, Some(&vty))
        }
    } else {
        let lowered = lower_c_compound_literals(rhs_trim, var_types, known_structs, structs);
        translate_c_expr(&lowered, var_types, Some(&vty))
    };
    let line = format!("{pad}let mut {vname}: {} = {rhs_ph}", vty.to_phase());
    Some((vname.to_string(), vty, line))
}

fn translate_c_stmt_simple(stmt: &str, var_types: &BTreeMap<String, MType>) -> String {
    let s_owned = replace_c_arrows_outside_quotes(stmt.trim());
    let s = s_owned.as_str();
    if let Some(v) = s.strip_prefix("++").or_else(|| s.strip_suffix("++")) {
        let v = v.trim();
        let one = match var_types.get(v) {
            Some(MType::U32) => "1u32",
            Some(MType::U64) => "1u64",
            Some(MType::I64) => "1i64",
            Some(MType::Usize) => "1usize",
            _ => "1",
        };
        return format!("{v} += {one}");
    }
    if let Some(v) = s.strip_prefix("--").or_else(|| s.strip_suffix("--")) {
        let v = v.trim();
        let one = match var_types.get(v) {
            Some(MType::U32) => "1u32",
            Some(MType::U64) => "1u64",
            Some(MType::I64) => "1i64",
            Some(MType::Usize) => "1usize",
            _ => "1",
        };
        return format!("{v} -= {one}");
    }
    for op in ["+=", "-=", "*=", "/="] {
        if let Some((l, r)) = s.split_once(op) {
            let l_trim = l.trim();
            let lhs_ty = var_types.get(l_trim);
            let r_ph = translate_c_expr(r.trim(), var_types, lhs_ty);
            return format!("{l_trim} {op} {r_ph}");
        }
    }
    for (op, bin) in [
        ("<<=", "<<"),
        (">>=", ">>"),
        ("&=", "&"),
        ("|=", "|"),
        ("^=", "^"),
        ("%=", "%"),
    ] {
        if let Some((l, r)) = s.split_once(op) {
            let l_trim = l.trim();
            let lhs_ty = var_types.get(l_trim);
            let r_ph = translate_c_expr(r.trim(), var_types, lhs_ty);
            return format!("{l_trim} = {l_trim} {bin} ({r_ph})");
        }
    }
    if let Some((l, r)) = s.split_once('=') {
        if !r.starts_with('=') && !l.ends_with(['!', '<', '>', '+', '-', '*', '/', '%', '&', '|', '^']) {
            let l_trim = l.trim();
            // Handle inline post-inc/dec array indexing: `dst[o++] = val` -> `dst[o] = val; o += 1`
            if let (Some(lb), Some(rb)) = (l_trim.find('['), l_trim.rfind(']')) {
                if rb > lb + 1 && rb + 1 == l_trim.len() {
                    let arr = l_trim[..lb].trim();
                    let inner = l_trim[lb + 1..rb].trim();
                    if let Some((idx_raw, op_str)) = inner
                        .strip_suffix("++")
                        .map(|v| (v.trim(), "+="))
                        .or_else(|| inner.strip_suffix("--").map(|v| (v.trim(), "-=")))
                    {
                        if !idx_raw.is_empty()
                            && idx_raw.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                        {
                            let r_ph = translate_c_expr(r.trim(), var_types, None);
                            let one = match var_types.get(idx_raw) {
                                Some(MType::U32) => "1u32",
                                Some(MType::U64) => "1u64",
                                Some(MType::I64) => "1i64",
                                Some(MType::Usize) => "1usize",
                                _ => "1",
                            };
                            return format!("{arr}[{idx_raw}] = {r_ph}; {idx_raw} {op_str} {one}");
                        }
                    }
                }
            }
            let lhs_ty = var_types.get(l_trim);
            let r_ph = translate_c_expr(r.trim(), var_types, lhs_ty);
            return format!("{l_trim} = {r_ph}");
        }
    }
    translate_c_expr(s, var_types, None)
}

fn inline_local_c_includes_rec(
    src: &str,
    base_dir: &Path,
    visited: &mut BTreeSet<std::path::PathBuf>,
    depth: usize,
) -> String {
    if depth >= 4 {
        return src.to_string();
    }
    let mut out = String::with_capacity(src.len());
    for line in src.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("#include") {
            let rest = rest.trim();
            if let Some(inner) = rest.strip_prefix('"').and_then(|r| r.split('"').next()) {
                let inc_path = base_dir.join(inner);
                let canon = inc_path.canonicalize().unwrap_or(inc_path.clone());
                if visited.insert(canon) {
                    if let Ok(inc_src) = fs::read_to_string(&inc_path) {
                        let next_dir = inc_path.parent().unwrap_or(base_dir);
                        let expanded = inline_local_c_includes_rec(&inc_src, next_dir, visited, depth + 1);
                        out.push_str(&expanded);
                        out.push('\n');
                        continue;
                    }
                }
            }
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn inline_local_c_includes(src: &str, base_dir: Option<&Path>) -> String {
    let Some(dir) = base_dir else {
        return src.to_string();
    };
    let mut visited = BTreeSet::new();
    inline_local_c_includes_rec(src, dir, &mut visited, 0)
}

/// Returns true if any lowered Phase statement mutates the scalar binding `name`
/// (e.g. `x = ...`, `x += ...`, `x >>= ...`).
fn body_mutates_param(body_lines: &[String], name: &str) -> bool {
    const ASSIGN_OPS: &[&str] = &["=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=", ">>="];
    for line in body_lines {
        let t = line.trim();
        if t.starts_with("let ") || t.starts_with("return ") || t.starts_with("if ") || t.starts_with("while ") {
            continue;
        }
        if let Some(rest) = t.strip_prefix(name) {
            let after_ws = rest.trim_start();
            for op in ASSIGN_OPS {
                if let Some(after_op) = after_ws.strip_prefix(op) {
                    if *op == "=" && after_op.starts_with('=') {
                        continue;
                    }
                    return true;
                }
            }
        }
    }
    false
}

/// Shadows any C/C++ scalar value parameter that is mutated inside the function body
/// with `let mut p: T = p`, matching C's pass-by-value mutability semantics in Phase.
fn shadow_mutated_c_params(params: &[(String, MType)], mut body_lines: Vec<String>) -> Vec<String> {
    let mut prolog = Vec::new();
    for (pname, pty) in params {
        if (pty.is_scalar_numeric() || *pty == MType::Bool) && body_mutates_param(&body_lines, pname) {
            prolog.push(format!("  let mut {pname}: {} = {pname}", pty.to_phase()));
        }
    }
    if prolog.is_empty() {
        return body_lines;
    }
    prolog.append(&mut body_lines);
    prolog
}

fn lower_uninit_struct_decls(body_lines: Vec<String>, structs: &[MigratedStruct]) -> Vec<String> {
    if structs.is_empty() {
        return body_lines;
    }
    body_lines
        .into_iter()
        .map(|line| {
            let trimmed = line.trim();
            let pad_len = line.len() - line.trim_start().len();
            let pad = &line[..pad_len];
            let mut parts = trimmed.split_whitespace();
            if let (Some(ty_name), Some(var_name), None) = (parts.next(), parts.next(), parts.next()) {
                let is_ident = |s: &str| {
                    !s.is_empty()
                        && s.chars().enumerate().all(|(i, c)| {
                            c == '_' || c.is_ascii_alphabetic() || (i > 0 && c.is_ascii_digit())
                        })
                };
                if is_ident(ty_name) && is_ident(var_name) {
                    if let Some(st) = structs.iter().find(|s| s.name == ty_name) {
                        let inits: Vec<&str> = st
                            .fields
                            .iter()
                            .filter_map(|(_fname, fty)| c_zero_literal(fty))
                            .collect();
                        if inits.len() == st.fields.len() {
                            return format!(
                                "{pad}let mut {var_name}: {ty_name} = {ty_name}({})",
                                inits.join(", ")
                            );
                        }
                    }
                }
            }
            line
        })
        .collect()
}

fn strip_c_ptr_cast_rhs<'a>(rhs: &'a str) -> Option<(MType, &'a str)> {
    let t = rhs.trim();
    if !t.starts_with('(') {
        return None;
    }
    let rp = find_matching_delim(t, 0, '(', ')')?;
    let cast_inner = t[1..rp].trim();
    if !cast_inner.contains('*') {
        return None;
    }
    let elem_ty = parse_c_type(cast_inner, &BTreeSet::new())?;
    let elem = match elem_ty {
        MType::Slice { elem, .. } => *elem,
        _ => return None,
    };
    let rest = t[rp + 1..].trim();
    let unwrapped = if rest.starts_with('(')
        && find_matching_delim(rest, 0, '(', ')') == Some(rest.len() - 1)
    {
        rest[1..rest.len() - 1].trim()
    } else {
        rest
    };
    Some((elem, unwrapped))
}

fn c_var_type_from_decl_line(line: &str) -> Option<(String, String)> {
    let t = line.trim();
    let rest = t.strip_prefix("let mut ").or_else(|| t.strip_prefix("let "))?;
    let (lhs, _) = rest.split_once('=')?;
    let (name, ty) = lhs.split_once(':')?;
    let name = name.trim();
    let ty = ty.trim();
    if name.is_empty() || ty.is_empty() {
        return None;
    }
    Some((name.to_string(), ty.to_string()))
}

fn rewrite_c_le_store_stmt(stmt: &str) -> Option<String> {
    let t = stmt.trim();
    let (lhs, rhs) = t.split_once('=')?;
    if rhs.starts_with('=') {
        return None;
    }
    let l = lhs.trim();
    let r = rhs.trim();
    if let Some(after_star) = l.strip_prefix('*') {
        if let Some((elem, base)) = strip_c_ptr_cast_rhs(after_star) {
            return match elem {
                MType::U32 => Some(format!("__mig_wr_u32_le({base}, 0usize, ({r}) as u32)")),
                MType::U64 => Some(format!("__mig_wr_u64_le({base}, 0usize, ({r}) as u64)")),
                _ => None,
            };
        }
    }
    if l.starts_with('(') && l.ends_with(']') {
        let lb = l.rfind('[')?;
        let idx = l[lb + 1..l.len() - 1].trim();
        let target = l[..lb].trim();
        let inner = if target.starts_with('(')
            && find_matching_delim(target, 0, '(', ')') == Some(target.len() - 1)
        {
            target[1..target.len() - 1].trim()
        } else {
            target
        };
        if let Some((elem, base)) = strip_c_ptr_cast_rhs(inner) {
            return match elem {
                MType::U32 => Some(format!(
                    "__mig_wr_u32_le({base}, (({idx}) as usize) * 4usize, ({r}) as u32)"
                )),
                MType::U64 => Some(format!(
                    "__mig_wr_u64_le({base}, (({idx}) as usize) * 8usize, ({r}) as u64)"
                )),
                _ => None,
            };
        }
    }
    None
}

fn rewrite_c_call_arg(line: &str, fn_name: &str, mut f: impl FnMut(&[&str]) -> Option<String>) -> String {
    let needle = format!("{fn_name}(");
    let mut s = line.to_string();
    let mut from = 0usize;
    let mut guard = 0usize;
    while guard < 128 {
        guard += 1;
        let Some(rel) = s[from..].find(&needle) else {
            break;
        };
        let pos = from + rel;
        let prev_ok = pos == 0
            || !(s.as_bytes()[pos - 1].is_ascii_alphanumeric() || s.as_bytes()[pos - 1] == b'_');
        if !prev_ok {
            from = pos + needle.len();
            continue;
        }
        let lp = pos + fn_name.len();
        let Some(rp) = find_matching_delim(&s, lp, '(', ')') else {
            break;
        };
        let args = split_top_level_commas(&s[lp + 1..rp]);
        if let Some(repl) = f(&args) {
            s.replace_range(pos..=rp, &repl);
            from = pos + repl.len();
        } else {
            from = lp + 1;
        }
    }
    s
}

fn rewrite_c_indexed_byte_shift(
    line: &str,
    elem_ty: &str,
    alias_map: &BTreeMap<String, SliceAlias>,
) -> String {
    let mut s = line.to_string();
    let mut names: Vec<String> = alias_map.keys().cloned().collect();
    names.sort_by_key(|k| std::cmp::Reverse(k.len()));
    for name in names {
        let Some(alias) = alias_map.get(&name) else {
            continue;
        };
        if alias.elem != MType::U8 {
            continue;
        }
        let needle = format!("{name}[");
        let mut from = 0usize;
        let mut guard = 0usize;
        while guard < 128 {
            guard += 1;
            let Some(rel) = s[from..].find(&needle) else {
                break;
            };
            let pos = from + rel;
            let prev_ok = pos == 0
                || !(s.as_bytes()[pos - 1].is_ascii_alphanumeric() || s.as_bytes()[pos - 1] == b'_');
            if !prev_ok {
                from = pos + needle.len();
                continue;
            }
            let lb = pos + name.len();
            let Some(rb) = find_matching_delim(&s, lb, '[', ']') else {
                break;
            };
            let idx = s[lb + 1..rb].trim().to_string();
            let repl = if alias.is_cursor {
                let off_var = format!("__mig_off_{name}");
                format!("({}[{off_var} + (({idx}) as usize)] as {elem_ty})", alias.root)
            } else if alias.init_off == "0" {
                format!("({}[({idx}) as usize] as {elem_ty})", alias.root)
            } else {
                format!("({}[(({}) + ({idx})) as usize] as {elem_ty})", alias.root, alias.init_off)
            };
            s.replace_range(pos..=rb, &repl);
            from = pos + repl.len();
        }
    }
    s
}

#[derive(Debug, Clone)]
struct SliceAlias {
    root: String,
    init_off: String,
    elem: MType,
    is_cursor: bool,
    stride: usize,
    from_param: bool,
}

fn c_elem_stride(elem: &MType) -> usize {
    match elem {
        MType::U16 | MType::I16 => 2,
        MType::U32 | MType::I32 | MType::F32 => 4,
        MType::U64 | MType::I64 | MType::F64 | MType::Usize => 8,
        _ => 1,
    }
}

/// Rewrites inline pointer-cast indexing like `((unsigned char*)data)[2]`
/// or `((const uint8_t *)data)[0]` using the tracked slice alias/cursor map.
fn rewrite_c_ptr_cast_index(
    line: &str,
    elem_ty: &str,
    aliases: &BTreeMap<String, SliceAlias>,
) -> String {
    let mut s = line.to_string();
    let mut from = 0usize;
    let mut guard = 0usize;
    while guard < 64 {
        guard += 1;
        let Some(rel) = s[from..].find("((") else {
            break;
        };
        let pos = from + rel;
        let Some(outer_rp) = find_matching_delim(&s, pos, '(', ')') else {
            break;
        };
        let after = &s[outer_rp + 1..];
        if !after.starts_with('[') {
            from = pos + 1;
            continue;
        }
        let Some(rb) = find_matching_delim(after, 0, '[', ']') else {
            from = pos + 1;
            continue;
        };
        let inner = s[pos + 1..outer_rp].trim();
        let Some((cast_elem, target_raw)) = strip_c_ptr_cast_rhs(inner) else {
            from = pos + 1;
            continue;
        };
        if cast_elem != MType::U8 {
            from = pos + 1;
            continue;
        }
        let target = target_raw.trim();
        let idx = after[1..rb].trim();
        let (root, off_expr) = if let Some(al) = aliases.get(target) {
            let off = if al.is_cursor {
                format!("__mig_off_{target}")
            } else {
                al.init_off.clone()
            };
            (al.root.clone(), off)
        } else {
            (target.to_string(), "0".to_string())
        };
        let repl = if off_expr == "0" {
            format!("({root}[({idx}) as usize] as {elem_ty})")
        } else {
            format!("({root}[{off_expr} + (({idx}) as usize)] as {elem_ty})")
        };
        let end = outer_rp + 1 + rb + 1;
        s.replace_range(pos..end, &repl);
        from = pos + repl.len();
    }
    s
}

/// Rewrites raw-address alignment checks `((data as u64) & 3)` on safe slice
/// aliases/params to `0i32`, preserving exact alignment-neutral behavior.
fn rewrite_c_align_check(line: &str, slice_names: &BTreeSet<String>) -> String {
    let mut s = line.to_string();
    for name in slice_names {
        for pat in [
            format!("(({name} as u64) & 3)"),
            format!("({name} as u64) & 3"),
            format!("(({name} as usize) & 3)"),
            format!("({name} as usize) & 3"),
        ] {
            if s.contains(&pat) {
                s = s.replace(&pat, "0i32");
            }
        }
    }
    s
}

/// Rewrites `*p++` on a tracked byte-slice cursor alias `p`, returning the rewritten
/// line and any trailing cursor-advance statements.
fn rewrite_c_star_postinc(
    line: &str,
    aliases: &BTreeMap<String, SliceAlias>,
    cast_ty: &str,
) -> (String, Vec<String>) {
    let mut s = line.to_string();
    let mut advances = Vec::new();
    let mut names: Vec<String> = aliases.keys().cloned().collect();
    names.sort_by_key(|k| std::cmp::Reverse(k.len()));
    for name in names {
        let Some(al) = aliases.get(&name) else {
            continue;
        };
        if !al.is_cursor {
            continue;
        }
        let needle = format!("*{name}++");
        while let Some(pos) = s.find(&needle) {
            let off_var = format!("__mig_off_{name}");
            let repl = format!("({}[{off_var}] as {cast_ty})", al.root);
            s.replace_range(pos..pos + needle.len(), &repl);
            advances.push(format!("{off_var} += {}usize", al.stride));
        }
    }
    (s, advances)
}

/// Rewrites `ptr != end` / `ptr == end` comparisons between two cursor aliases
/// sharing the same root slice into byte-offset comparisons.
fn replace_ident_bounded(s: &mut String, pat: &str, repl: &str) {
    let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut out = String::with_capacity(s.len());
    let mut idx = 0usize;
    let bytes = s.as_bytes();
    while let Some(rel) = s[idx..].find(pat) {
        let start = idx + rel;
        let end = start + pat.len();
        let left_ok = start == 0 || !is_ident(bytes[start - 1]);
        let right_ok = end == bytes.len() || !is_ident(bytes[end]);
        if left_ok && right_ok {
            out.push_str(&s[idx..start]);
            out.push_str(repl);
            idx = end;
        } else {
            out.push_str(&s[idx..start + 1]);
            idx = start + 1;
        }
    }
    if idx == 0 {
        return;
    }
    out.push_str(&s[idx..]);
    *s = out;
}

fn rewrite_c_cursor_cmp(line: &str, aliases: &BTreeMap<String, SliceAlias>) -> String {
    let mut s = line.to_string();
    let mut names: Vec<String> = aliases.keys().cloned().collect();
    names.sort_by_key(|k| std::cmp::Reverse(k.len()));
    for a in &names {
        let Some(ala) = aliases.get(a) else {
            continue;
        };
        if !ala.is_cursor {
            continue;
        }
        for b in &names {
            if a == b {
                continue;
            }
            let Some(alb) = aliases.get(b) else {
                continue;
            };
            if !alb.is_cursor || ala.root != alb.root {
                continue;
            }
            for op in ["!=", "==", "<=", ">=", "<", ">"] {
                let repl = format!("__mig_off_{a} {op} __mig_off_{b}");
                let pat = format!("{a} {op} {b}");
                replace_ident_bounded(&mut s, &pat, &repl);
                let pat_tight = format!("{a}{op}{b}");
                replace_ident_bounded(&mut s, &pat_tight, &repl);
            }
            // Also rewrite `a + k <op> b` / `a - k <op> b` when both are cursors on the same slice.
            for op in ["!=", "==", "<=", ">=", "<", ">"] {
                let op_pad = format!(" {op} {b}");
                if let Some(pos) = s.find(&op_pad) {
                    let after_ok = pos + op_pad.len() == s.len()
                        || !s.as_bytes()[pos + op_pad.len()].is_ascii_alphanumeric()
                            && s.as_bytes()[pos + op_pad.len()] != b'_';
                    if after_ok {
                        let lhs_slice = &s[..pos];
                        let lhs_start = lhs_slice
                            .rfind(|c: char| c == '(' || c == '{' || c == ';' || c == ',')
                            .map(|i| i + 1)
                            .unwrap_or(0);
                        let lhs_expr = lhs_slice[lhs_start..].trim();
                        let lhs_expr_clean = lhs_expr
                            .strip_prefix("while ")
                            .or_else(|| lhs_expr.strip_prefix("if "))
                            .unwrap_or(lhs_expr)
                            .trim();
                        if let Some((base, ptr_op, off)) = split_c_ptr_add_sub(lhs_expr_clean) {
                            if base == a && !off.is_empty() {
                                let off_expr = if ala.stride == 1 {
                                    format!("({off}) as usize")
                                } else {
                                    format!("(({off}) as usize) * {}usize", ala.stride)
                                };
                                let old_full = format!("{lhs_expr_clean}{op_pad}");
                                let new_full = format!("__mig_off_{a} {ptr_op} ({off_expr}) {op} __mig_off_{b}");
                                replace_ident_bounded(&mut s, &old_full, &new_full);
                            }
                        }
                    }
                }
            }
        }
    }
    s
}

/// Strips a `base + offset` or `base - offset` expression at top-level `+`/`-` (respecting parentheses).
fn split_c_ptr_add_sub(expr: &str) -> Option<(&str, char, &str)> {
    let bytes = expr.as_bytes();
    let mut depth = 0i32;
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth = (depth - 1).max(0),
            b'+' | b'-' if depth == 0 && i > 0 => {
                let l = expr[..i].trim();
                let r = expr[i + 1..].trim();
                if !l.is_empty() && !r.is_empty() {
                    return Some((l, b as char, r));
                }
            }
            _ => {}
        }
    }
    None
}

/// Strips a `base + offset` expression at top-level `+` (respecting parentheses).
fn split_c_ptr_add(expr: &str) -> Option<(&str, &str)> {
    let bytes = expr.as_bytes();
    let mut depth = 0i32;
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth = (depth - 1).max(0),
            b'+' if depth == 0 => {
                let l = expr[..i].trim();
                let r = expr[i + 1..].trim();
                if !l.is_empty() && !r.is_empty() {
                    return Some((l, r));
                }
            }
            _ => {}
        }
    }
    None
}

fn c_var_type_lookup<'a>(var_types: &'a BTreeMap<String, String>, expr: &str) -> Option<&'a str> {
    var_types.get(expr.trim()).map(|s| s.as_str())
}

fn rewrite_c_shift_rhs_cast(expr: &str, ty: &str, var_types: &BTreeMap<String, String>) -> String {
    let mut s = expr.to_string();
    for op in [">>", "<<"] {
        let mut from = 0usize;
        let mut guard = 0usize;
        while guard < 16 {
            guard += 1;
            let Some(rel) = s[from..].find(op) else {
                break;
            };
            let pos = from + rel;
            let rhs_start = pos + op.len();
            let rhs_slice = &s[rhs_start..];
            let rhs_trim = rhs_slice.trim_start();
            let ws = rhs_slice.len() - rhs_trim.len();
            let Some(operand_len) = scan_c_cast_operand(rhs_trim) else {
                from = rhs_start;
                continue;
            };
            let operand = rhs_trim[..operand_len].trim();
            let needs_cast = if operand.contains(" as ")
                || operand.ends_with(ty)
                || operand.chars().all(|c| c.is_ascii_digit())
            {
                false
            } else if let Some(vt) = c_var_type_lookup(var_types, operand) {
                vt != ty
            } else {
                operand.starts_with('(') && !operand.contains(" as ")
            };
            if needs_cast {
                let repl = format!("(({operand}) as {ty})");
                let start = rhs_start + ws;
                s.replace_range(start..start + operand_len, &repl);
                from = start + repl.len();
            } else {
                from = rhs_start + ws + operand_len;
            }
        }
    }
    s
}

/// Splits `expr` on single-char top-level binary operators (respecting `()`, `[]`, `""`).
/// When `single_only` is true, ignores doubled operators (`||`, `&&`, `<<`, `>>`, `==`, `!=`, `<=`, `>=`).
fn split_top_level_ops<'a>(expr: &'a str, ops: &[u8]) -> Vec<(Option<u8>, &'a str)> {
    let bytes = expr.as_bytes();
    let mut depth_p = 0i32;
    let mut depth_b = 0i32;
    let mut in_str = false;
    let mut esc = false;
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut pending_op: Option<u8> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'(' => depth_p += 1,
            b')' => depth_p = (depth_p - 1).max(0),
            b'[' => depth_b += 1,
            b']' => depth_b = (depth_b - 1).max(0),
            _ if depth_p == 0 && depth_b == 0 && ops.contains(&b) => {
                let prev = if i > 0 { bytes[i - 1] } else { 0 };
                let next = if i + 1 < bytes.len() { bytes[i + 1] } else { 0 };
                // Skip doubled operators (`||`, `&&`), compound assign (`+=`, `|=`, etc.).
                let is_doubled = (b == b'|' && (prev == b'|' || next == b'|'))
                    || (b == b'&' && (prev == b'&' || next == b'&'))
                    || next == b'=';
                // Skip unary `+`/`-` at start of expression or immediately after another operator/paren.
                let is_unary = if b == b'-' || b == b'+' {
                    let before = expr[start..i].trim();
                    before.is_empty()
                        || before.ends_with(['(', '[', ',', '+', '-', '*', '/', '%', '^', '|', '&', '~', '!', '<', '>', '='])
                } else {
                    false
                };
                if !is_doubled && !is_unary {
                    let seg = expr[start..i].trim();
                    if !seg.is_empty() {
                        out.push((pending_op, seg));
                    }
                    pending_op = Some(b);
                    start = i + 1;
                }
            }
            _ => {}
        }
        i += 1;
    }
    let tail = expr[start..].trim();
    if !tail.is_empty() {
        out.push((pending_op, tail));
    }
    out
}

/// Splits `expr` on top-level `<<` / `>>` shifts (not `<<=`, `>>=`).
fn split_top_level_shift(expr: &str) -> Option<(&str, &str, &str)> {
    let bytes = expr.as_bytes();
    let mut depth_p = 0i32;
    let mut depth_b = 0i32;
    let mut in_str = false;
    let mut esc = false;
    let mut last: Option<(usize, &str)> = None;
    let mut i = 0usize;
    while i + 1 < bytes.len() {
        let b = bytes[i];
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'(' => depth_p += 1,
            b')' => depth_p = (depth_p - 1).max(0),
            b'[' => depth_b += 1,
            b']' => depth_b = (depth_b - 1).max(0),
            b'<' if depth_p == 0 && depth_b == 0 && bytes[i + 1] == b'<' => {
                if i + 2 >= bytes.len() || bytes[i + 2] != b'=' {
                    last = Some((i, "<<"));
                    i += 2;
                    continue;
                }
            }
            b'>' if depth_p == 0 && depth_b == 0 && bytes[i + 1] == b'>' => {
                if i + 2 >= bytes.len() || bytes[i + 2] != b'=' {
                    last = Some((i, ">>"));
                    i += 2;
                    continue;
                }
            }
            _ => {}
        }
        i += 1;
    }
    let (pos, op) = last?;
    let l = expr[..pos].trim();
    let r = expr[pos + 2..].trim();
    if l.is_empty() || r.is_empty() {
        None
    } else {
        Some((l, op, r))
    }
}

/// Recursively wraps C/C++ unsigned (`u32`/`u64`) modular `+`, `-`, `*`, and unary `-`
/// operators in `wrapping_add` / `wrapping_sub` / `wrapping_mul` while respecting
/// precedence, parentheses, shifts, casts, and slice-index brackets.
fn wrap_c_unsigned_expr(expr: &str, ty: &str) -> String {
    let t = expr.trim();
    if t.is_empty() {
        return String::new();
    }
    // Leave boolean/comparison expressions alone.
    if t.contains("==") || t.contains("!=") || t.contains("&&") || t.contains("||") {
        return t.to_string();
    }
    // 1. Bitwise OR `|`
    let ors = split_top_level_ops(t, &[b'|']);
    if ors.len() > 1 {
        return ors
            .into_iter()
            .map(|(_, seg)| wrap_c_unsigned_expr(seg, ty))
            .collect::<Vec<_>>()
            .join(" | ");
    }
    // 2. Bitwise XOR `^`
    let xors = split_top_level_ops(t, &[b'^']);
    if xors.len() > 1 {
        return xors
            .into_iter()
            .map(|(_, seg)| wrap_c_unsigned_expr(seg, ty))
            .collect::<Vec<_>>()
            .join(" ^ ");
    }
    // 3. Bitwise AND `&`
    let ands = split_top_level_ops(t, &[b'&']);
    if ands.len() > 1 {
        return ands
            .into_iter()
            .map(|(_, seg)| wrap_c_unsigned_expr(seg, ty))
            .collect::<Vec<_>>()
            .join(" & ");
    }
    // 4. Shifts `<<`, `>>`
    if let Some((sl, op, sr)) = split_top_level_shift(t) {
        return format!(
            "{} {op} {}",
            wrap_c_unsigned_expr(sl, ty),
            wrap_c_unsigned_expr(sr, ty)
        );
    }
    // 5. Additive `+`, `-`
    let adds = split_top_level_ops(t, &[b'+', b'-']);
    if adds.len() > 1 {
        let mut iter = adds.into_iter();
        let (_, first) = iter.next().unwrap();
        let mut acc = wrap_c_unsigned_expr(first, ty);
        for (op, seg) in iter {
            let rhs = wrap_c_unsigned_expr(seg, ty);
            let f = if op == Some(b'-') { "wrapping_sub" } else { "wrapping_add" };
            acc = format!("{f}({acc}, {rhs})");
        }
        return acc;
    }
    // 6. Multiplicative `*`
    let muls = split_top_level_ops(t, &[b'*']);
    if muls.len() > 1 {
        let mut iter = muls.into_iter();
        let (_, first) = iter.next().unwrap();
        let mut acc = wrap_c_unsigned_expr(first, ty);
        for (_, seg) in iter {
            let rhs = wrap_c_unsigned_expr(seg, ty);
            acc = format!("wrapping_mul({acc}, {rhs})");
        }
        return acc;
    }
    // 7. Unary negation `-x` on unsigned integer -> `wrapping_sub(0u32, x)`.
    if let Some(rest) = t.strip_prefix('-') {
        let inner = rest.trim();
        if !inner.is_empty() {
            return format!("wrapping_sub(0{ty}, {})", wrap_c_unsigned_expr(inner, ty));
        }
    }
    // 8. Fully parenthesized expression `(inner)`.
    if t.starts_with('(') && t.ends_with(')') {
        let mut depth = 0i32;
        let mut wraps_all = true;
        let bytes = t.as_bytes();
        for (idx, &b) in bytes.iter().enumerate() {
            if b == b'(' {
                depth += 1;
            } else if b == b')' {
                depth -= 1;
                if depth == 0 && idx + 1 < bytes.len() {
                    wraps_all = false;
                    break;
                }
            }
        }
        if wraps_all {
            let inner = &t[1..t.len() - 1];
            let wrapped = wrap_c_unsigned_expr(inner, ty);
            return format!("({wrapped})");
        }
    }
    t.to_string()
}

fn rewrite_c_wrap_compound(line: &str, var_types: &BTreeMap<String, String>) -> String {
    let indent_len = line.len() - line.trim_start().len();
    let pad = &line[..indent_len];
    let t = line.trim();
    for (op, method) in [("*=", "wrapping_mul"), ("+=", "wrapping_add"), ("-=", "wrapping_sub")] {
        if let Some((l, r)) = t.split_once(op) {
            let lv = l.trim();
            let rv = r.trim();
            if let Some(ty) = var_types.get(lv) {
                if matches!(ty.as_str(), "u32" | "u64") {
                    return format!("{pad}{lv} = {method}({lv}, ({rv}) as {ty})");
                }
            }
        }
    }
    for op in ["<<=", ">>="] {
        if let Some((l, r)) = t.split_once(op) {
            let lv = l.trim();
            let rv = r.trim();
            let bin = if op == "<<=" { "<<" } else { ">>" };
            if let Some(ty) = var_types.get(lv) {
                if matches!(ty.as_str(), "u32" | "u64") {
                    return format!("{pad}{lv} = {lv} {bin} (({rv}) as {ty})");
                }
            }
        }
    }
    if let Some(rest) = t.strip_prefix("let mut ").or_else(|| t.strip_prefix("let ")) {
        let kw = if t.starts_with("let mut ") { "let mut" } else { "let" };
        if let Some((lhs, rhs)) = rest.split_once('=') {
            if let Some((vname, vty)) = lhs.split_once(':') {
                let vname = vname.trim();
                let vty = vty.trim();
                let rv = rhs.trim();
                if matches!(vty, "u32" | "u64") {
                    let base_rv = if rv.contains(">>") || rv.contains("<<") {
                        rewrite_c_shift_rhs_cast(rv, vty, var_types)
                    } else {
                        rv.to_string()
                    };
                    let wrapped = wrap_c_unsigned_expr(&base_rv, vty);
                    if wrapped != rv {
                        return format!("{pad}{kw} {vname}: {vty} = {wrapped}");
                    }
                }
            }
        }
    }
    if let Some((l, r)) = t.split_once('=') {
        let lv = l.trim();
        let rv = r.trim();
        if !rv.starts_with('=')
            && !lv.ends_with(['!', '<', '>', '+', '-', '*', '/', '%', '&', '|', '^'])
        {
            if let Some(ty) = var_types.get(lv) {
                if matches!(ty.as_str(), "u32" | "u64") {
                    if let Some((lhs_m, add_c)) = rv.split_once('+') {
                        let lhs_m = lhs_m.trim();
                        let add_c = add_c.trim();
                        if let Some((mv, mc)) = lhs_m.split_once('*') {
                            let mv = mv.trim();
                            let mc = mc.trim();
                            if mv == lv && !mc.contains(' ') && !add_c.contains(' ') {
                                return format!(
                                    "{pad}{lv} = wrapping_add(wrapping_mul({lv}, ({mc}) as {ty}), ({add_c}) as {ty})"
                                );
                            }
                        }
                    }
                    if let Some(after_hat) = rv.strip_prefix(&format!("{lv} ^ (")) {
                        if let Some(inner) = after_hat.strip_suffix(')') {
                            let inner = inner.trim();
                            if var_types.get(inner).map(|x| x.as_str()) == Some("i32") {
                                return format!("{pad}{lv} = {lv} ^ (({inner}) as {ty})");
                            }
                        }
                    }
                    // Handle `h = (h << 32) | h2` where `h` is u64 and `h2` is u32.
                    if ty == "u64" {
                        if let Some((bl, br)) = rv.rsplit_once('|') {
                            let br_t = br.trim();
                            if var_types.get(br_t).map(|x| x.as_str()) == Some("u32") {
                                let bl_cast = rewrite_c_shift_rhs_cast(bl.trim(), ty, var_types);
                                return format!("{pad}{lv} = {bl_cast} | ({br_t} as u64)");
                            }
                        }
                    }
                    let base_rv = if rv.contains(">>") || rv.contains("<<") {
                        rewrite_c_shift_rhs_cast(rv, ty, var_types)
                    } else {
                        rv.to_string()
                    };
                    let wrapped = wrap_c_unsigned_expr(&base_rv, ty);
                    if wrapped != rv {
                        return format!("{pad}{lv} = {wrapped}");
                    }
                }
            }
        }
    }
    line.to_string()
}

/// Handles mixed-width scalar initializers like `let mut h: u32 = seed ^ len`
/// and `let mut h: u64 = seed ^ (len * m)`.
fn rewrite_c_mixed_init(line: &str, var_types: &BTreeMap<String, String>) -> String {
    let indent_len = line.len() - line.trim_start().len();
    let pad = &line[..indent_len];
    let t = line.trim();
    let Some(rest) = t.strip_prefix("let mut ").or_else(|| t.strip_prefix("let ")) else {
        return line.to_string();
    };
    let kw = if t.starts_with("let mut ") { "let mut" } else { "let" };
    let Some((lhs, rhs)) = rest.split_once('=') else {
        return line.to_string();
    };
    let Some((vname, vty)) = lhs.split_once(':') else {
        return line.to_string();
    };
    let vname = vname.trim();
    let vty = vty.trim();
    let rhs_t = rhs.trim();
    if !matches!(vty, "u32" | "u64") {
        return line.to_string();
    }
    // `let mut h: u64 = seed ^ (len * m)` -> `seed ^ ((len as u64).wrapping_mul(m))`
    if let Some((xl, xr)) = rhs_t.split_once('^') {
        let xl_t = xl.trim();
        let xr_t = strip_outer_parens(xr.trim());
        let xl_fixed = if var_types.get(xl_t).map(|s| s.as_str()) == Some("i32") {
            format!("({xl_t} as {vty})")
        } else {
            xl_t.to_string()
        };
        let xr_fixed = if var_types.get(xr_t).map(|s| s.as_str()) == Some("i32") {
            format!("({xr_t} as {vty})")
        } else if let Some((ml, mr)) = xr_t.split_once('*') {
            let ml_t = ml.trim();
            let mr_t = mr.trim();
            let ml_is_i32 = var_types.get(ml_t).map(|s| s.as_str()) == Some("i32");
            let mr_is_target = var_types.get(mr_t).map(|s| s.as_str()) == Some(vty);
            let mr_is_i32 = var_types.get(mr_t).map(|s| s.as_str()) == Some("i32");
            let ml_is_target = var_types.get(ml_t).map(|s| s.as_str()) == Some(vty);
            if ml_is_i32 && mr_is_target {
                format!("wrapping_mul({ml_t} as {vty}, {mr_t})")
            } else if mr_is_i32 && ml_is_target {
                format!("wrapping_mul({ml_t}, {mr_t} as {vty})")
            } else {
                xr.trim().to_string()
            }
        } else {
            xr.trim().to_string()
        };
        let new_rhs = format!("{xl_fixed} ^ {xr_fixed}");
        if new_rhs != rhs_t {
            return format!("{pad}{kw} {vname}: {vty} = {new_rhs}");
        }
    }
    line.to_string()
}

fn postprocess_cpp_safe_slices_and_overloads(
    fns: &mut Vec<MigratedFn>,
    structs: &[MigratedStruct],
) -> bool {
    let mut name_counts: BTreeMap<String, usize> = BTreeMap::new();
    for f in fns.iter() {
        *name_counts.entry(f.name.clone()).or_insert(0) += 1;
    }
    let getblock_fns: Vec<&MigratedFn> = fns.iter().filter(|f| f.name == "getblock").collect();
    let has_overloaded_getblock = getblock_fns.len() > 1
        && getblock_fns.iter().all(|f| {
            is_trivial_le_getblock_fn(f)
                || is_portable_le_getblock_fn(f)
                || is_memcpy_le_getblock_fn(f)
        });
    let mut dropped_getblocks: BTreeSet<String> = BTreeSet::new();
    if has_overloaded_getblock {
        dropped_getblocks.insert("getblock".to_string());
    }
    for f in fns.iter() {
        if (f.name == "getblock32" || f.name == "getblock64")
            && (is_trivial_le_getblock_fn(f)
                || is_portable_le_getblock_fn(f)
                || is_memcpy_le_getblock_fn(f))
        {
            dropped_getblocks.insert(f.name.clone());
        }
    }
    let mut overload_map: BTreeMap<(String, String), String> = BTreeMap::new();
    let mut used_le = false;

    let mut out_fns = Vec::with_capacity(fns.len());
    for mut f in fns.drain(..) {
        if dropped_getblocks.contains(&f.name) {
            continue;
        }
        if name_counts.get(&f.name).copied().unwrap_or(0) > 1 {
            if let Some((_, p0)) = f.params.first() {
                let tag = match p0 {
                    MType::U32 => "u32",
                    MType::U64 => "u64",
                    MType::Slice { elem, .. } => match **elem {
                        MType::U32 => "u32",
                        MType::U64 => "u64",
                        _ => "other",
                    },
                    _ => "other",
                };
                let mangled = format!("{}_{tag}", f.name);
                overload_map.insert((f.name.clone(), tag.to_string()), mangled.clone());
                f.name = mangled;
            }
        }
        out_fns.push(f);
    }

    for f in &mut out_fns {
        let mut var_types: BTreeMap<String, String> = BTreeMap::new();
        let mut slice_param_names: BTreeSet<String> = BTreeSet::new();
        let mut slice_param_elems: BTreeMap<String, MType> = BTreeMap::new();
        for (pn, pt) in &f.params {
            var_types.insert(pn.clone(), pt.to_phase());
            if let MType::Slice { elem, .. } = pt {
                slice_param_names.insert(pn.clone());
                slice_param_elems.insert(pn.clone(), (**elem).clone());
            } else if pn == "self" {
                if let MType::Ref { elem, .. } = pt {
                    if let MType::Struct(ref sname) = **elem {
                        if let Some(st) = structs.iter().find(|s| &s.name == sname) {
                            for (fname, fty) in &st.fields {
                                var_types.insert(format!("self.{fname}"), fty.to_phase());
                            }
                        }
                    }
                }
            }
        }
        // Check if any `self.<field>` types were pre-seeded by class lowering comments or let lines.
        for l in &f.body_lines {
            if let Some((vn, vt)) = c_var_type_from_decl_line(l) {
                var_types.insert(vn, vt);
            }
        }

        // Pre-scan which slice params or ptr-cast aliases are mutated as cursors.
        let mut mutated_ptrs: BTreeSet<String> = BTreeSet::new();
        let mut compared_ptrs: BTreeSet<String> = BTreeSet::new();
        for l in &f.body_lines {
            let t = l.trim();
            if let Some(rest) = t.strip_prefix("let mut ") {
                if let Some((lhs, rhs)) = rest.split_once('=') {
                    if let Some((vname, _)) = lhs.split_once(':') {
                        let vname = vname.trim();
                        if strip_c_ptr_cast_rhs(rhs).is_none() {
                            if let Some((base, _)) = split_c_ptr_add(rhs.trim()) {
                                if !base.contains('(') {
                                    compared_ptrs.insert(base.to_string());
                                    compared_ptrs.insert(vname.to_string());
                                    mutated_ptrs.insert(vname.to_string());
                                }
                            }
                        }
                    }
                }
            }
            for sp in ["+=", "-="] {
                if let Some((lhs, _)) = t.split_once(sp) {
                    let lv = lhs.trim();
                    if lv.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                        mutated_ptrs.insert(lv.to_string());
                    }
                }
            }
            if t.contains("++") {
                for tok in t.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
                    if !tok.is_empty() && t.contains(&format!("{tok}++")) {
                        mutated_ptrs.insert(tok.to_string());
                    }
                }
            }
            if t.contains("__mig_off_") {
                for tok in t.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
                    if let Some(name) = tok.strip_prefix("__mig_off_") {
                        mutated_ptrs.insert(name.to_string());
                    }
                }
            }
        }
        // Any slice param mutated via `+=` / `++` / `getblock(p++)` / `*p++` gets a cursor var.
        let mut cursor_param_inits: Vec<String> = Vec::new();
        let mut aliases: BTreeMap<String, SliceAlias> = BTreeMap::new();
        for pn in &slice_param_names {
            let elem = slice_param_elems.get(pn).cloned().unwrap_or(MType::U8);
            let is_cursor = mutated_ptrs.contains(pn) || compared_ptrs.contains(pn);
            let has_in_off = f.params.iter().any(|(n, _)| n == &format!("__mig_in_off_{pn}"));
            let init_off = if has_in_off {
                format!("__mig_in_off_{pn}")
            } else {
                "0usize".to_string()
            };
            if is_cursor || has_in_off {
                let off_var = format!("__mig_off_{pn}");
                cursor_param_inits.push(format!("  let mut {off_var}: usize = {init_off}"));
            }
            aliases.insert(
                pn.clone(),
                SliceAlias {
                    root: pn.clone(),
                    init_off: if is_cursor || has_in_off {
                        format!("__mig_off_{pn}")
                    } else {
                        "0".to_string()
                    },
                    elem: elem.clone(),
                    is_cursor: is_cursor || has_in_off,
                    stride: c_elem_stride(&elem),
                    from_param: true,
                },
            );
        }

        let mut slice_names: BTreeSet<String> = slice_param_names.clone();
        let mut new_lines = Vec::with_capacity(f.body_lines.len() + cursor_param_inits.len());
        new_lines.extend(cursor_param_inits);
        let is_hash_fn = f.body_lines.iter().any(|l| {
            l.contains("getblock(")
                || l.contains("getblock32(")
                || l.contains("getblock64(")
                || l.contains("out)")
                || l.contains("(const uint8_t")
                || l.contains("(const unsigned char")
                || l.contains("(const uint32_t")
                || l.contains("(const uint64_t")
                || l.contains("((unsigned char*)")
                || l.contains("((uint8_t*)")
        }) || !mutated_ptrs.is_empty();
        let tail_elem_ty = if f.body_lines.iter().any(|l| l.contains(": u64"))
            && !f.body_lines.iter().any(|l| l.contains("c1: u32"))
            && !f.body_lines.iter().any(|l| l.contains("h1: u32"))
        {
            "u64"
        } else {
            "u32"
        };

        for raw_line in &f.body_lines {
            if let Some((vn, vt)) = c_var_type_from_decl_line(raw_line) {
                var_types.insert(vn, vt);
            }
            let indent_len = raw_line.len() - raw_line.trim_start().len();
            let pad = &raw_line[..indent_len];
            let trimmed = raw_line.trim();

            if (f.name == "rotl32" || f.name == "rotl64")
                && trimmed.starts_with("return (x << r)")
            {
                if f.name == "rotl32" {
                    new_lines.push(format!(
                        "{pad}return (x << (r as u32)) | (x >> (32u32 - (r as u32)))"
                    ));
                } else {
                    new_lines.push(format!(
                        "{pad}return (x << (r as u64)) | (x >> (64u64 - (r as u64)))"
                    ));
                }
                continue;
            }

            // Skip/lower pointer-cast alias declarations:
            //   `let mut data: &[u8] = (const unsigned char *)key`
            //   `let mut data: &[u64] = (const uint64_t *)key`
            //   `let mut data2: &[u8] = (const unsigned char*)data`
            if let Some(rest) = trimmed.strip_prefix("let mut ") {
                if let Some((lhs, rhs)) = rest.split_once('=') {
                    if let Some((vname, _)) = lhs.split_once(':') {
                        let vname = vname.trim();
                        if let Some((elem, inner)) = strip_c_ptr_cast_rhs(rhs) {
                            let (base, off) = if let Some((b_part, o_part)) = split_c_ptr_add(inner) {
                                (b_part, o_part)
                            } else {
                                (inner, "0")
                            };
                            let (root, base_off_expr, base_stride) = if let Some(al) = aliases.get(base) {
                                let bo = if al.is_cursor {
                                    format!("__mig_off_{base}")
                                } else {
                                    al.init_off.clone()
                                };
                                (al.root.clone(), bo, al.stride)
                            } else {
                                (base.to_string(), "0".to_string(), 1usize)
                            };
                            let stride = c_elem_stride(&elem);
                            // Pointer arithmetic inside `(T *)(base + off)` scales by `base`'s element size,
                            // NOT by the cast target `T`. Keep non-cursor offsets untyped (`0` / `(off)`)
                            // so negative signed loop indices (e.g. `i = -nblocks`) add in signed int first.
                            let scaled_off = if off == "0" {
                                "0".to_string()
                            } else if base_stride == 1 {
                                format!("({off})")
                            } else {
                                format!("(({off}) * {base_stride})")
                            };
                            let combined_off = if base_off_expr == "0" {
                                scaled_off
                            } else if off == "0" {
                                base_off_expr
                            } else if base_off_expr.starts_with("__mig_off_") {
                                if base_stride == 1 {
                                    format!("{base_off_expr} + (({off}) as usize)")
                                } else {
                                    format!("{base_off_expr} + ((({off}) as usize) * {base_stride}usize)")
                                }
                            } else {
                                format!("({base_off_expr}) + {scaled_off}")
                            };
                            let is_cursor = mutated_ptrs.contains(vname)
                                || compared_ptrs.contains(vname)
                                || combined_off.starts_with("__mig_off_");
                            if is_cursor {
                                let init_rhs = if combined_off == "0" {
                                    "0usize".to_string()
                                } else if combined_off.starts_with("__mig_off_") {
                                    combined_off.clone()
                                } else {
                                    format!("({combined_off}) as usize")
                                };
                                new_lines.push(format!("{pad}let mut __mig_off_{vname}: usize = {init_rhs}"));
                            }
                            slice_names.insert(vname.to_string());
                            aliases.insert(
                                vname.to_string(),
                                SliceAlias {
                                    root,
                                    init_off: if is_cursor {
                                        format!("__mig_off_{vname}")
                                    } else {
                                        combined_off
                                    },
                                    elem,
                                    is_cursor,
                                    stride,
                                    from_param: false,
                                },
                            );
                            continue;
                        }
                        // Pointer-arithmetic end/limit pointer declaration: `let mut end: &[u64] = data + (len / 8)` or `limit = end - 16`.
                        if let Some((base, op, off)) = split_c_ptr_add_sub(rhs.trim()) {
                            if let Some(al) = aliases.get(base).cloned() {
                                let base_off = if al.is_cursor {
                                    format!("__mig_off_{base}")
                                } else if al.init_off == "0" {
                                    "0usize".to_string()
                                } else {
                                    al.init_off.clone()
                                };
                                let stride = al.stride;
                                let init_expr = if stride == 1 {
                                    format!("{base_off} {op} (({off}) as usize)")
                                } else {
                                    format!("{base_off} {op} ((({off}) as usize) * {stride}usize)")
                                };
                                new_lines.push(format!("{pad}let mut __mig_off_{vname}: usize = {init_expr}"));
                                slice_names.insert(vname.to_string());
                                aliases.insert(
                                    vname.to_string(),
                                    SliceAlias {
                                        root: al.root,
                                        init_off: format!("__mig_off_{vname}"),
                                        elem: al.elem,
                                        is_cursor: true,
                                        stride,
                                        from_param: false,
                                    },
                                );
                                continue;
                            }
                        }
                    }
                }
            }

            // Cursor advance statements: `data += 4`, `data -= 4`, `data++`
            if let Some((lv, rv)) = trimmed.split_once("+=") {
                let lv_t = lv.trim();
                if let Some(al) = aliases.get(lv_t) {
                    if al.is_cursor {
                        let rv_t = rv.trim();
                        let delta = if al.stride == 1 {
                            format!("({rv_t}) as usize")
                        } else {
                            format!("(({rv_t}) as usize) * {}usize", al.stride)
                        };
                        new_lines.push(format!("{pad}__mig_off_{lv_t} += {delta}"));
                        continue;
                    }
                }
            }
            if let Some((lv, rv)) = trimmed.split_once("-=") {
                let lv_t = lv.trim();
                if let Some(al) = aliases.get(lv_t) {
                    if al.is_cursor {
                        let rv_t = rv.trim();
                        let delta = if al.stride == 1 {
                            format!("({rv_t}) as usize")
                        } else {
                            format!("(({rv_t}) as usize) * {}usize", al.stride)
                        };
                        new_lines.push(format!("{pad}__mig_off_{lv_t} -= {delta}"));
                        continue;
                    }
                }
            }

            if let Some(store_stmt) = rewrite_c_le_store_stmt(trimmed) {
                used_le = true;
                new_lines.push(format!("{pad}{store_stmt}"));
                continue;
            }

            let mut line = raw_line.clone();
            let mut trailing_stmts: Vec<String> = Vec::new();
            // Rewrite C++ functional casts: `uint64_t(x)` -> `((x) as u64)`, etc.
            for (cxx_ty, ph_ty) in [
                ("uint64_t", "u64"),
                ("uint32_t", "u32"),
                ("uint16_t", "u16"),
                ("uint8_t", "u8"),
                ("int64_t", "i64"),
                ("int32_t", "i32"),
            ] {
                line = rewrite_c_call_arg(&line, cxx_ty, |args| {
                    if args.len() == 1 {
                        Some(format!("(({}) as {ph_ty})", args[0].trim()))
                    } else {
                        None
                    }
                });
            }
            if trimmed.starts_with("let mut ")
                && (trimmed.contains(": u64 = ") || trimmed.contains(": u32 = "))
            {
                if let Some((lhs, rhs)) = trimmed.split_once('=') {
                    let rhs_t = rhs.trim();
                    let lhs_t = lhs.trim();
                    if lhs_t.ends_with(": u64")
                        && matches!(var_types.get(rhs_t).map(|s| s.as_str()), Some("u32" | "i32"))
                    {
                        line = format!("{pad}{lhs_t} = ({rhs_t}) as u64");
                    } else if lhs_t.ends_with(": u32")
                        && var_types.get(rhs_t).map(|s| s.as_str()) == Some("i32")
                    {
                        line = format!("{pad}{lhs_t} = ({rhs_t}) as u32");
                    }
                }
            }
            if is_hash_fn {
                line = rewrite_c_align_check(&line, &slice_names);
                line = rewrite_c_cursor_cmp(&line, &aliases);
                line = rewrite_c_ptr_cast_index(&line, tail_elem_ty, &aliases);
                for gb_name in &dropped_getblocks {
                    line = rewrite_c_call_arg(&line, gb_name, |args| {
                        if args.len() == 2 {
                            let ptr = args[0].trim();
                            let idx = args[1].trim();
                            let al = aliases.get(ptr)?;
                            let stride = match al.elem {
                                MType::U32 => 4,
                                MType::U64 => 8,
                                _ => return None,
                            };
                            let helper = if stride == 4 {
                                "__mig_rd_u32_le"
                            } else {
                                "__mig_rd_u64_le"
                            };
                            used_le = true;
                            if al.is_cursor {
                                Some(format!(
                                    "{helper}({}, __mig_off_{ptr} + (({idx}) as usize) * {stride}usize)",
                                    al.root
                                ))
                            } else if al.init_off == "0" {
                                Some(format!(
                                    "{helper}({}, (({idx}) as usize) * {stride}usize)",
                                    al.root
                                ))
                            } else {
                                Some(format!(
                                    "{helper}({}, (({}) + ({idx}) * {stride}) as usize)",
                                    al.root, al.init_off
                                ))
                            }
                        } else if args.len() == 1 {
                            let arg = args[0].trim();
                            // Case A: `getblock((const uint32_t *)data)` or `getblock((const uint64_t *)data)`
                            if let Some((cast_elem, inner)) = strip_c_ptr_cast_rhs(arg) {
                                let helper = match cast_elem {
                                    MType::U32 => "__mig_rd_u32_le",
                                    MType::U64 => "__mig_rd_u64_le",
                                    _ => return None,
                                };
                                let al = aliases.get(inner.trim())?;
                                used_le = true;
                                let off_expr = if al.is_cursor {
                                    format!("__mig_off_{}", inner.trim())
                                } else if al.init_off == "0" {
                                    "0usize".to_string()
                                } else {
                                    al.init_off.clone()
                                };
                                return Some(format!("{helper}({}, {off_expr})", al.root));
                            }
                            // Case B: `getblock(data++)`
                            if let Some(p_raw) = arg.strip_suffix("++").map(|x| x.trim()) {
                                let al = aliases.get(p_raw)?;
                                let (helper, stride) = match al.elem {
                                    MType::U32 => ("__mig_rd_u32_le", 4usize),
                                    MType::U64 => ("__mig_rd_u64_le", 8usize),
                                    _ => return None,
                                };
                                if !al.is_cursor {
                                    return None;
                                }
                                used_le = true;
                                trailing_stmts.push(format!("__mig_off_{p_raw} += {stride}usize"));
                                return Some(format!("{helper}({}, __mig_off_{p_raw})", al.root));
                            }
                            // Case C: `getblock(data)`
                            let al = aliases.get(arg)?;
                            let helper = match al.elem {
                                MType::U32 => "__mig_rd_u32_le",
                                MType::U64 => "__mig_rd_u64_le",
                                _ => return None,
                            };
                            used_le = true;
                            let off_expr = if al.is_cursor {
                                format!("__mig_off_{arg}")
                            } else if al.init_off == "0" {
                                "0usize".to_string()
                            } else {
                                al.init_off.clone()
                            };
                            Some(format!("{helper}({}, {off_expr})", al.root))
                        } else {
                            None
                        }
                    });
                }
                line = rewrite_c_indexed_byte_shift(&line, tail_elem_ty, &aliases);
                let (star_line, star_adv) = rewrite_c_star_postinc(&line, &aliases, tail_elem_ty);
                line = star_line;
                trailing_stmts.extend(star_adv);
            }
            for ((orig, tag), mangled) in &overload_map {
                let var_types_ref = &var_types;
                let tag_str = tag.as_str();
                line = rewrite_c_call_arg(&line, orig, |args| {
                    if args.len() != 1 {
                        return None;
                    }
                    let a0 = args[0].trim();
                    let aty = var_types_ref.get(a0)?;
                    if aty == tag_str {
                        Some(format!("{mangled}({a0})"))
                    } else {
                        None
                    }
                });
            }
            line = rewrite_c_mixed_init(&line, &var_types);
            line = rewrite_c_wrap_compound(&line, &var_types);
            if line.contains("rotl32(") || line.contains("rotl64(") {
                for rfn in ["rotl32", "rotl64"] {
                    line = rewrite_c_call_arg(&line, rfn, |args| {
                        if args.len() != 2 {
                            return None;
                        }
                        let a0 = args[0].trim();
                        let a1 = args[1].trim();
                        if a1.chars().all(|c| c.is_ascii_digit()) {
                            Some(format!("{rfn}({a0}, {a1}i8)"))
                        } else {
                            None
                        }
                    });
                }
            }
            new_lines.push(line);
            for adv in trailing_stmts {
                new_lines.push(format!("{pad}{adv}"));
            }
        }
        // Drop unused `from_param` field warnings by keeping struct untouched.
        let _ = aliases.values().any(|a| a.from_param);
        f.body_lines = new_lines;
    }

    *fns = out_fns;
    used_le
}

#[derive(Debug, Clone)]
enum CppRefKind {
    SliceCursor,
    Scalar,
}

#[derive(Debug, Clone)]
struct CppMethodRaw {
    name: String,
    params: Vec<(String, MType, Option<CppRefKind>)>,
    ret_ty: MType,
    is_const: bool,
    body_src: String,
}

/// Replaces standalone identifier `word` with `repl`, skipping occurrences preceded by `.`
/// or inside quotes so `self.m_hash` and string literals are never double-prefixed.
fn replace_field_word_with_self(line: &str, field: &str) -> String {
    let bytes = line.as_bytes();
    let fbytes = field.as_bytes();
    let mut out = String::with_capacity(line.len() + 8);
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' || b == b'\'' {
            let q = b;
            out.push(q as char);
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    out.push(bytes[i] as char);
                    out.push(bytes[i + 1] as char);
                    i += 2;
                    continue;
                }
                out.push(bytes[i] as char);
                let done = bytes[i] == q;
                i += 1;
                if done {
                    break;
                }
            }
            continue;
        }
        if bytes[i..].starts_with(fbytes) {
            let prev_ok = i == 0
                || !(bytes[i - 1].is_ascii_alphanumeric()
                    || bytes[i - 1] == b'_'
                    || bytes[i - 1] == b'.');
            let after_i = i + fbytes.len();
            let next_ok = after_i == bytes.len()
                || !(bytes[after_i].is_ascii_alphanumeric() || bytes[after_i] == b'_');
            if prev_ok && next_ok {
                out.push_str("self.");
                out.push_str(field);
                i = after_i;
                continue;
            }
        }
        let ch = line[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Parses a simple C++ `class Name { public:/private: fields + static consts + methods };`
/// into a Phase `struct Name` plus free methods `Name_Method(self: &mut Name, ...)`.
/// By-reference pointer/scalar params on `void` methods become safe cursor/tuple returns.
fn parse_cpp_class_block(
    class_name: &str,
    class_body: &str,
    known_structs: &mut BTreeSet<String>,
    structs: &mut Vec<MigratedStruct>,
    fns: &mut Vec<MigratedFn>,
) {
    let mut fields: Vec<(String, MType)> = Vec::new();
    let mut static_consts: Vec<(String, MType, String)> = Vec::new();
    let mut methods: Vec<CppMethodRaw> = Vec::new();

    let mut pos = 0usize;
    let bytes = class_body.as_bytes();
    while pos < bytes.len() {
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }
        let rem = &class_body[pos..];
        // Skip access specifiers `public:`, `private:`, `protected:`
        let mut skipped_access = false;
        for acc in ["public:", "private:", "protected:"] {
            if rem.starts_with(acc) {
                pos += acc.len();
                skipped_access = true;
                break;
            }
        }
        if skipped_access {
            continue;
        }

        // Method definition: `ret name(params) [const] { body }`
        if let Some(lp) = rem.find('(') {
            let semi_before = rem[..lp].find(';');
            if semi_before.is_none() {
                if let Some(rp) = find_matching_delim(rem, lp, '(', ')') {
                    let after_rp = rem[rp + 1..].trim_start();
                    let ws_skip = rem[rp + 1..].len() - after_rp.len();
                    let (is_const, after_cv, cv_skip) = if let Some(rest_c) = after_rp.strip_prefix("const") {
                        if rest_c.starts_with(|c: char| c.is_ascii_whitespace() || c == '{') {
                            let rc = rest_c.trim_start();
                            (true, rc, after_rp.len() - rc.len())
                        } else {
                            (false, after_rp, 0)
                        }
                    } else {
                        (false, after_rp, 0)
                    };
                    if after_cv.starts_with('{') {
                        if let Some(rb) = find_matching_delim(after_cv, 0, '{', '}') {
                            let prefix = rem[..lp].trim();
                            let mut sp = prefix.len();
                            for (ci, c) in prefix.char_indices().rev() {
                                if c.is_ascii_alphanumeric() || c == '_' {
                                    sp = ci;
                                } else {
                                    break;
                                }
                            }
                            if sp > 0 && sp < prefix.len() {
                                let mname = prefix[sp..].trim().to_string();
                                let ret_str = prefix[..sp].trim();
                                if let Some(ret_ty) = parse_c_type(ret_str, known_structs) {
                                    let params_raw = rem[lp + 1..rp].trim();
                                    let mut params = Vec::new();
                                    if !params_raw.is_empty() && params_raw != "void" {
                                        for p in params_raw.split(',') {
                                            // Strip default parameter value `= expr`.
                                            let p_no_def = p.split('=').next().unwrap_or(p).trim();
                                            let mut psp = p_no_def.len();
                                            for (ci, c) in p_no_def.char_indices().rev() {
                                                if c.is_ascii_alphanumeric() || c == '_' {
                                                    psp = ci;
                                                } else {
                                                    break;
                                                }
                                            }
                                            if psp > 0 && psp < p_no_def.len() {
                                                let pname = p_no_def[psp..].trim().to_string();
                                                let pty_s = p_no_def[..psp].trim();
                                                let has_ref = pty_s.contains('&');
                                                let clean_ty_s = pty_s.replace('&', " ");
                                                if let Some(pty) = parse_c_type(&clean_ty_s, known_structs) {
                                                    let ref_kind = if has_ref {
                                                        if matches!(pty, MType::Slice { .. }) {
                                                            Some(CppRefKind::SliceCursor)
                                                        } else if pty.is_scalar_numeric() || pty == MType::Bool {
                                                            Some(CppRefKind::Scalar)
                                                        } else {
                                                            None
                                                        }
                                                    } else {
                                                        None
                                                    };
                                                    params.push((pname, pty, ref_kind));
                                                }
                                            }
                                        }
                                    }
                                    methods.push(CppMethodRaw {
                                        name: mname,
                                        params,
                                        ret_ty,
                                        is_const,
                                        body_src: after_cv[1..rb].to_string(),
                                    });
                                    pos += rp + 1 + ws_skip + cv_skip + rb + 1;
                                    continue;
                                }
                            }
                        }
                    }
                }
            }
        }

        // Field or `static const` member ending in `;`
        if let Some(semi) = rem.find(';') {
            let stmt = rem[..semi].trim();
            pos += semi + 1;
            if stmt.is_empty() {
                continue;
            }
            if let Some((lhs, rhs)) = stmt.split_once('=') {
                let lhs_t = lhs.trim();
                let rhs_t = rhs.trim();
                let mut sp = lhs_t.len();
                for (ci, c) in lhs_t.char_indices().rev() {
                    if c.is_ascii_alphanumeric() || c == '_' {
                        sp = ci;
                    } else {
                        break;
                    }
                }
                if sp > 0 && sp < lhs_t.len() {
                    let cname = lhs_t[sp..].trim().to_string();
                    let cty_s = lhs_t[..sp].trim();
                    if let Some(cty) = parse_c_type(cty_s, known_structs) {
                        static_consts.push((cname, cty, rhs_t.to_string()));
                    }
                }
                continue;
            }
            if let Some((before_br, n_raw)) = stmt.strip_suffix(']').and_then(|x| x.rsplit_once('[')) {
                if let Ok(arr_len) = n_raw.trim().parse::<usize>() {
                    let bt = before_br.trim();
                    let mut sp = bt.len();
                    for (ci, c) in bt.char_indices().rev() {
                        if c.is_ascii_alphanumeric() || c == '_' {
                            sp = ci;
                        } else {
                            break;
                        }
                    }
                    if sp > 0 && sp < bt.len() {
                        let fname = bt[sp..].trim().to_string();
                        let fty_s = bt[..sp].trim();
                        if let Some(elem_ty) = parse_c_type(fty_s, known_structs) {
                            fields.push((
                                fname,
                                MType::Array {
                                    elem: Box::new(elem_ty),
                                    len: arr_len,
                                },
                            ));
                            continue;
                        }
                    }
                }
            }
            if stmt.contains(',') {
                if let Some((first, rest)) = stmt.split_once(',') {
                    let first_t = first.trim();
                    let mut sp = first_t.len();
                    for (ci, c) in first_t.char_indices().rev() {
                        if c.is_ascii_alphanumeric() || c == '_' {
                            sp = ci;
                        } else {
                            break;
                        }
                    }
                    if sp > 0 && sp < first_t.len() {
                        let fty_s = first_t[..sp].trim();
                        if let Some(fty) = parse_c_type(fty_s, known_structs) {
                            let fname0 = first_t[sp..].trim().to_string();
                            fields.push((fname0, fty.clone()));
                            for extra in rest.split(',') {
                                let en = extra.trim();
                                if !en.is_empty()
                                    && en
                                        .chars()
                                        .all(|c| c.is_ascii_alphanumeric() || c == '_')
                                {
                                    fields.push((en.to_string(), fty.clone()));
                                }
                            }
                            continue;
                        }
                    }
                }
            }
            let mut sp = stmt.len();
            for (ci, c) in stmt.char_indices().rev() {
                if c.is_ascii_alphanumeric() || c == '_' {
                    sp = ci;
                } else {
                    break;
                }
            }
            if sp > 0 && sp < stmt.len() {
                let fname = stmt[sp..].trim().to_string();
                let fty_s = stmt[..sp].trim();
                if let Some(fty) = parse_c_type(fty_s, known_structs) {
                    fields.push((fname, fty));
                }
            }
        } else {
            break;
        }
    }

    if fields.is_empty() && methods.is_empty() {
        return;
    }

    let field_names: BTreeSet<String> = fields.iter().map(|(n, _)| n.clone()).collect();
    let field_map: BTreeMap<String, MType> = fields.iter().cloned().collect();
    known_structs.insert(class_name.to_string());
    structs.push(MigratedStruct {
        name: class_name.to_string(),
        fields,
    });

    // Map method name -> (mangled_name, Vec<Option<CppRefKind>>)
    let mut method_sigs: BTreeMap<String, (String, Vec<Option<CppRefKind>>)> = BTreeMap::new();
    for m in &methods {
        method_sigs.insert(
            m.name.clone(),
            (
                format!("{class_name}_{}", m.name),
                m.params.iter().map(|(_, _, rk)| rk.clone()).collect(),
            ),
        );
    }

    for m in methods {
        let mut var_types: BTreeMap<String, MType> = BTreeMap::new();
        let mut fn_params: Vec<(String, MType)> = Vec::new();
        let mut ret_tuple_types: Vec<MType> = Vec::new();
        let mut ret_tuple_exprs: Vec<String> = Vec::new();
        let mut shadowed_names: BTreeSet<String> = BTreeSet::new();

        fn_params.push((
            "self".to_string(),
            MType::Ref {
                is_mut: !m.is_const,
                elem: Box::new(MType::Struct(class_name.to_string())),
            },
        ));
        for (fname, fty) in &field_map {
            var_types.insert(fname.clone(), fty.clone());
            var_types.insert(format!("self.{fname}"), fty.clone());
        }
        for (cname, cty, _) in &static_consts {
            var_types.insert(cname.clone(), cty.clone());
            shadowed_names.insert(cname.clone());
        }
        for (pname, pty, rk) in &m.params {
            shadowed_names.insert(pname.clone());
            var_types.insert(pname.clone(), pty.clone());
            fn_params.push((pname.clone(), pty.clone()));
            match rk {
                Some(CppRefKind::SliceCursor) => {
                    let in_off = format!("__mig_in_off_{pname}");
                    fn_params.push((in_off, MType::Usize));
                    ret_tuple_types.push(MType::Usize);
                    ret_tuple_exprs.push(format!("__mig_off_{pname}"));
                }
                Some(CppRefKind::Scalar) => {
                    ret_tuple_types.push(pty.clone());
                    ret_tuple_exprs.push(pname.clone());
                }
                None => {}
            }
        }

        let effective_ret = if m.ret_ty == MType::Void && !ret_tuple_types.is_empty() {
            if ret_tuple_types.len() == 1 {
                ret_tuple_types[0].clone()
            } else {
                MType::Tuple(ret_tuple_types)
            }
        } else {
            m.ret_ty.clone()
        };

        let mut body_lines: Vec<String> = Vec::new();
        // Emit static class constants as typed locals so type inference and wrapping ops see them.
        for (cname, cty, cval) in &static_consts {
            let val_ph = translate_c_expr(cval, &var_types, Some(cty));
            body_lines.push(format!("  let {cname}: {} = {val_ph}", cty.to_phase()));
        }
        let translated = translate_c_block_lines(
            &m.body_src,
            &mut var_types,
            known_structs,
            structs,
            &m.ret_ty,
            1,
        );
        for line in translated {
            let indent_len = line.len() - line.trim_start().len();
            let pad = &line[..indent_len];
            let trimmed = line.trim();

            // Rewrite early void `return` in methods that return updated ref-params.
            if trimmed == "return" && m.ret_ty == MType::Void && !ret_tuple_exprs.is_empty() {
                if ret_tuple_exprs.len() == 1 {
                    body_lines.push(format!("{pad}return {}", ret_tuple_exprs[0]));
                } else {
                    body_lines.push(format!("{pad}return ({})", ret_tuple_exprs.join(", ")));
                }
                continue;
            }

            // Rewrite intra-class method calls `Method(args...)` -> `Class_Method(self, args...)`
            // (unpacking tuple return values for by-ref params!).
            let mut handled_call = false;
            for (target_m, (mangled, ref_kinds)) in &method_sigs {
                if let Some(after_lp) = trimmed.strip_prefix(&format!("{target_m}(")) {
                    if after_lp.ends_with(')') && find_matching_delim(trimmed, target_m.len(), '(', ')') == Some(trimmed.len() - 1) {
                        let args_raw = &after_lp[..after_lp.len() - 1];
                        let args: Vec<&str> = if args_raw.trim().is_empty() {
                            Vec::new()
                        } else {
                            split_top_level_commas(args_raw)
                        };
                        if args.len() == ref_kinds.len() {
                            let mut call_args = vec!["self".to_string()];
                            let mut assign_backs = Vec::new();
                            for (a, rk) in args.iter().zip(ref_kinds.iter()) {
                                let at = a.trim();
                                call_args.push(at.to_string());
                                match rk {
                                    Some(CppRefKind::SliceCursor) => {
                                        call_args.push(format!("__mig_off_{at}"));
                                        assign_backs.push(format!("__mig_off_{at}"));
                                    }
                                    Some(CppRefKind::Scalar) => {
                                        assign_backs.push(at.to_string());
                                    }
                                    None => {}
                                }
                            }
                            if assign_backs.is_empty() {
                                body_lines.push(format!("{pad}{mangled}({})", call_args.join(", ")));
                            } else if assign_backs.len() == 1 {
                                body_lines.push(format!("{pad}{} = {mangled}({})", assign_backs[0], call_args.join(", ")));
                            } else {
                                let tmps: Vec<String> = (0..assign_backs.len())
                                    .map(|k| format!("__mig_ref_{k}"))
                                    .collect();
                                body_lines.push(format!("{pad}let ({}) = {mangled}({})", tmps.join(", "), call_args.join(", ")));
                                for (dst, tmp) in assign_backs.iter().zip(tmps.iter()) {
                                    body_lines.push(format!("{pad}{dst} = {tmp}"));
                                }
                            }
                            handled_call = true;
                            break;
                        }
                    }
                }
            }
            if handled_call {
                continue;
            }

            let mut cur_line = line;
            for fn_name in &field_names {
                if !shadowed_names.contains(fn_name) {
                    cur_line = replace_field_word_with_self(&cur_line, fn_name);
                }
            }
            // Rewrite any remaining `self.<field> += ...` type hints are already in `var_types`.
            body_lines.push(cur_line);
        }

        if m.ret_ty == MType::Void && !ret_tuple_exprs.is_empty() {
            if ret_tuple_exprs.len() == 1 {
                body_lines.push(format!("  return {}", ret_tuple_exprs[0]));
            } else {
                body_lines.push(format!("  return ({})", ret_tuple_exprs.join(", ")));
            }
        }

        let body_lines = shadow_mutated_c_params(&fn_params, body_lines);
        fns.push(MigratedFn {
            name: format!("{class_name}_{}", m.name),
            params: fn_params,
            cpp_vec_params: BTreeSet::new(),
            ret: effective_ret,
            body_lines,
        });
    }
}


/// What a whole C++ `priority_queue` program does, when every token of it is accounted for.
enum CppPqShape {
    /// Read integers to the end of the input, then print them all in heap order, one a line.
    Drain { is_min: bool, narrow: bool },
    /// Read command words. An unknown word is skipped, as the C++ `if` chain without `else` does.
    Commands { is_min: bool, narrow: bool, empty_msg: String, push: String, pop: String, top: String, size: String },
}

/// Reads C++ tokens one by one. Punctuation is always one character, so `>>` is `>` `>`.
struct CppPqTokens {
    toks: Vec<String>,
    at: usize,
}

impl CppPqTokens {
    fn new(src: &str) -> Option<Self> {
        // A line that ends in a backslash goes on in the next one, also inside a comment.
        if src.lines().any(|l| l.trim_end().ends_with('\\')) {
            return None;
        }
        let mut toks = Vec::new();
        for line in strip_c_like_comments(src).lines() {
            if line.trim_start().starts_with('#') {
                if !line.trim_start()[1..].trim_start().starts_with("include") {
                    return None;
                }
                continue;
            }
            let cs: Vec<char> = line.chars().collect();
            let mut i = 0usize;
            while i < cs.len() {
                let start = i;
                if cs[i].is_whitespace() {
                    i += 1;
                    continue;
                }
                if cs[i] == '"' || cs[i] == '\'' {
                    i += 1;
                    while i < cs.len() && cs[i] != cs[start] {
                        i += if cs[i] == '\\' { 2 } else { 1 };
                    }
                    if i >= cs.len() {
                        return None;
                    }
                    i += 1;
                } else if cs[i].is_ascii_alphanumeric() || cs[i] == '_' {
                    while i < cs.len() && (cs[i].is_ascii_alphanumeric() || cs[i] == '_') {
                        i += 1;
                    }
                } else {
                    i += 1;
                }
                toks.push(cs[start..i].iter().collect());
            }
        }
        // `std::x` and `x` mean the same here.
        let mut out: Vec<String> = Vec::new();
        for t in toks {
            out.push(t);
            if out.ends_with(&["std".to_string(), ":".to_string(), ":".to_string()]) {
                out.truncate(out.len() - 3);
            }
        }
        Some(Self { toks: out, at: 0 })
    }

    /// Takes these tokens (split on spaces) if they come next.
    fn eat(&mut self, want: &str) -> bool {
        let w: Vec<&str> = want.split(' ').collect();
        let next = self.toks.get(self.at..self.at + w.len());
        let ok = next.is_some_and(|n| n.iter().zip(&w).all(|(a, b)| a == b));
        if ok {
            self.at += w.len();
        }
        ok
    }

    fn need(&mut self, want: &str) -> Option<()> {
        self.eat(want).then_some(())
    }

    fn ident(&mut self) -> Option<String> {
        let t = self.toks.get(self.at)?;
        if !t.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') {
            return None;
        }
        self.at += 1;
        Some(t.clone())
    }

    /// Says if the type is a narrow one, 32 bits.
    fn int_type(&mut self) -> Option<bool> {
        [("long long", false), ("long", false), ("int64_t", false), ("int32_t", true), ("int", true)]
            .into_iter()
            .find_map(|(name, narrow)| self.eat(name).then_some(narrow))
    }

    /// A plain ASCII text without escapes, apart from one newline at the end. Says if it had one.
    fn text(&mut self) -> Option<(String, bool)> {
        let t = self.toks.get(self.at)?;
        let inner = t.strip_prefix('"')?.strip_suffix('"')?;
        let (body, newline) = match inner.strip_suffix("\\n") {
            Some(b) => (b, true),
            None => (inner, false),
        };
        if !body.is_ascii() || body.contains('\\') {
            return None;
        }
        let r = (body.to_string(), newline);
        self.at += 1;
        Some(r)
    }

    fn newline(&mut self) -> Option<()> {
        (self.eat("< < endl") || self.eat("< < \"\\n\"") || self.eat("< < '\\n'")).then_some(())
    }

    /// `cout << q.top() << "\n";`
    fn print_call(&mut self, q: &str, what: &str) -> Option<()> {
        self.need(&format!("cout < < {q} . {what} ( )"))?;
        self.newline()?;
        self.need(";")
    }

    /// `cout << "NONE\n";`, with or without braces. Says if `continue;` follows it.
    fn print_text(&mut self) -> Option<(String, bool)> {
        let braces = self.eat("{");
        self.need("cout < <")?;
        let (msg, ended) = self.text()?;
        if !ended {
            self.newline()?;
        }
        self.need(";")?;
        let skips = braces && self.eat("continue ;");
        if braces {
            self.need("}")?;
        }
        Some((msg, skips))
    }
}

/// Matches the whole program or nothing: one token that isn't understood means `None`, so the
/// file is refused. Spotting `.push(` and `.pop(` somewhere used to be enough, and then a changed
/// value, an extra condition or a last line was dropped without a word.
fn cpp_priority_queue_shape(src: &str) -> Option<CppPqShape> {
    let mut t = CppPqTokens::new(src)?;
    t.eat("using namespace std ;");
    t.need("int main ( ) {")?;

    let mut queue: Option<(String, bool, bool)> = None;
    let mut word: Option<String> = None;
    let mut ints: Vec<(String, bool)> = Vec::new();
    loop {
        if t.eat("ios : : sync_with_stdio ( false ) ;")
            || t.eat("ios_base : : sync_with_stdio ( false ) ;")
            || t.eat("cin . tie ( nullptr ) ;")
            || t.eat("cin . tie ( NULL ) ;")
            || t.eat("cin . tie ( 0 ) ;")
        {
            continue;
        }
        if t.eat("priority_queue <") {
            if queue.is_some() {
                return None;
            }
            let narrow = t.int_type()?;
            let mut is_min = false;
            if t.eat(", vector <") {
                if t.int_type()? != narrow {
                    return None;
                }
                t.need("> ,")?;
                is_min = t.eat("greater <");
                if !is_min {
                    t.need("less <")?;
                }
                if !t.eat(">") {
                    if t.int_type()? != narrow {
                        return None;
                    }
                    t.need(">")?;
                }
            }
            t.need(">")?;
            queue = Some((t.ident()?, is_min, narrow));
        } else if t.eat("string") {
            if word.is_some() {
                return None;
            }
            word = Some(t.ident()?);
        } else if let Some(narrow) = t.int_type() {
            ints.push((t.ident()?, narrow));
        } else {
            break;
        }
        t.need(";")?;
    }
    let (q, is_min, narrow) = queue?;

    t.need("while ( cin > >")?;
    let read = t.ident()?;
    t.need(")")?;
    let shape = if word.as_ref() == Some(&read) {
        cpp_priority_queue_commands(&mut t, &q, is_min, narrow, &read, &ints)?
    } else if ints.contains(&(read.clone(), narrow)) {
        let braces = t.eat("{");
        if !t.eat(&format!("{q} . push ( {read} ) ;")) {
            t.need(&format!("{q} . emplace ( {read} ) ;"))?;
        }
        if braces {
            t.need("}")?;
        }
        t.need(&format!("while ( ! {q} . empty ( ) ) {{"))?;
        t.print_call(&q, "top")?;
        t.need(&format!("{q} . pop ( ) ; }}"))?;
        CppPqShape::Drain { is_min, narrow }
    } else {
        return None;
    };
    t.eat("return 0 ;");
    t.need("}")?;
    (t.at == t.toks.len()).then_some(shape)
}

fn cpp_priority_queue_commands(
    t: &mut CppPqTokens,
    q: &str,
    is_min: bool,
    narrow: bool,
    word: &str,
    ints: &[(String, bool)],
) -> Option<CppPqShape> {
    let (mut push, mut pop, mut top, mut size) = (None, None, None, None);
    let mut empty_msg: Option<String> = None;
    let mut seen: Vec<String> = Vec::new();
    let loop_braces = t.eat("{");
    loop {
        t.need(&format!("if ( {word} = ="))?;
        let (cmd, newline) = t.text()?;
        if newline || cmd.is_empty() || cmd.contains(char::is_whitespace) || seen.contains(&cmd) {
            return None;
        }
        t.need(")")?;
        seen.push(cmd.clone());
        let braces = t.eat("{");
        let slot = if t.eat(&format!("if ( {q} . empty ( ) )")) {
            let (msg, skips) = t.print_text()?;
            if *empty_msg.get_or_insert_with(|| msg.clone()) != msg {
                return None;
            }
            if skips && !braces {
                return None;
            }
            if !skips {
                t.need("else")?;
            }
            let inner = !skips && t.eat("{");
            t.print_call(q, "top")?;
            let pops = t.eat(&format!("{q} . pop ( ) ;"));
            if inner {
                t.need("}")?;
            } else if pops && !skips {
                // Without braces the pop runs on an empty queue too.
                return None;
            }
            if pops { &mut pop } else { &mut top }
        } else if t.eat(&format!("if ( ! {q} . empty ( ) )")) {
            let inner = t.eat("{");
            t.print_call(q, "top")?;
            let pops = t.eat(&format!("{q} . pop ( ) ;"));
            if inner {
                t.need("}")?;
            } else if pops {
                return None;
            }
            if t.eat("else") {
                return None;
            }
            if *empty_msg.get_or_insert_with(String::new) != "" {
                return None;
            }
            if pops { &mut pop } else { &mut top }
        } else if t.eat(&format!("cout < < {q} . size ( )")) {
            t.newline()?;
            t.need(";")?;
            &mut size
        } else {
            let own = if let Some(own_narrow) = t.int_type() {
                let v = t.ident()?;
                t.need(";")?;
                Some((v, own_narrow))
            } else {
                None
            };
            t.need("cin > >")?;
            let v = t.ident()?;
            let known = (v.clone(), narrow);
            let is_own = own.as_ref().is_some_and(|(name, _)| *name == v);
            if if is_own { own != Some(known) } else { !ints.contains(&known) } {
                return None;
            }
            if !t.eat(&format!("; {q} . push ( {v} ) ;")) {
                t.need(&format!("; {q} . emplace ( {v} ) ;"))?;
            }
            if !braces {
                return None;
            }
            &mut push
        };
        if slot.replace(cmd).is_some() {
            return None;
        }
        if braces {
            t.need("}")?;
        }
        if !t.eat("else") {
            break;
        }
    }
    if loop_braces {
        t.need("}")?;
    }
    Some(CppPqShape::Commands {
        is_min,
        narrow,
        empty_msg: empty_msg?,
        push: push?,
        pop: pop?,
        top: top.unwrap_or_default(),
        size: size.unwrap_or_default(),
    })
}

/// `__cpp_pq_num_ok`: is this whole word a number that fits the C++ type?
fn cpp_priority_queue_number_check() -> MigratedFn {
    MigratedFn {
        name: "__cpp_pq_num_ok".into(),
        params: vec![
            ("buf".into(), MType::Slice { is_mut: false, elem: Box::new(MType::U8) }),
            ("s".into(), MType::Usize),
            ("l".into(), MType::Usize),
            ("narrow".into(), MType::Bool),
        ],
        cpp_vec_params: BTreeSet::new(),
        ret: MType::Bool,
        body_lines: vec![
            "  if l == 0usize { return false }".into(),
            "  let mut i: usize = 0usize".into(),
            "  if buf[s] == 45u8 || buf[s] == 43u8 { i = 1usize }".into(),
            "  if i >= l { return false }".into(),
            "  while i < l {".into(),
            "    let b: u8 = buf[s + i]".into(),
            "    if b < 48u8 || b > 57u8 { return false }".into(),
            "    i = i + 1usize".into(),
            "  }".into(),
            "  let v: i64 = __cpp_pq_parse_i64(buf, s, l)".into(),
            "  !narrow || (v >= (0i64 - 2147483648i64) && v <= 2147483647i64)".into(),
        ],
    }
}

const CPP_PQ_BAD_NUMBER: &str =
    "eprintln(\"this program needs whole numbers that fit its number type\"); return 1i32";

fn try_parse_cpp_priority_queue_cli(src: &str) -> Option<MigratedModule> {
    let shape = cpp_priority_queue_shape(src)?;
    if let CppPqShape::Drain { is_min, narrow } = shape {
        let is_min_s = if is_min { "true" } else { "false" };
        let fns = vec![
            MigratedFn {
                name: "__cpp_pq_ws".into(),
                params: vec![("b".into(), MType::U8)],
                cpp_vec_params: BTreeSet::new(),
                ret: MType::Bool,
                body_lines: vec!["  b == 32u8 || b == 9u8 || b == 10u8 || b == 13u8 || b == 11u8 || b == 12u8".into()],
            },
            MigratedFn {
                name: "__cpp_pq_parse_i64".into(),
                params: vec![
                    ("buf".into(), MType::Slice { is_mut: false, elem: Box::new(MType::U8) }),
                    ("s".into(), MType::Usize),
                    ("l".into(), MType::Usize),
                ],
                cpp_vec_params: BTreeSet::new(),
                ret: MType::I64,
                body_lines: vec![
                    "  let mut i: usize = 0usize".into(),
                    "  let mut neg: bool = false".into(),
                    "  if l > 0usize && buf[s] == 45u8 { neg = true; i = 1usize }".into(),
                    "  else if l > 0usize && buf[s] == 43u8 { i = 1usize }".into(),
                    "  let mut v: i64 = 0i64".into(),
                    "  while i < l {".into(),
                    "    let b: u8 = buf[s + i]".into(),
                    "    if b >= 48u8 && b <= 57u8 { v = v * 10i64 + ((b - 48u8) as i64) }".into(),
                    "    i = i + 1usize".into(),
                    "  }".into(),
                    "  if neg { 0i64 - v } else { v }".into(),
                ],
            },
            MigratedFn {
                name: "__cpp_pq_write_i64".into(),
                params: vec![("v_in".into(), MType::I64)],
                cpp_vec_params: BTreeSet::new(),
                ret: MType::I64,
                body_lines: vec![
                    "  region rw {".into(),
                    "    let mut out = alloc<u8>(32usize) in rw".into(),
                    "    let mut p: usize = 0usize".into(),
                    "    let mut v: i64 = v_in".into(),
                    "    if v < 0i64 { out[p] = 45u8; p = p + 1usize; v = 0i64 - v }".into(),
                    "    let mut d = alloc<u8>(32usize) in rw".into(),
                    "    let mut dn: usize = 0usize".into(),
                    "    if v == 0i64 { d[0usize] = 48u8; dn = 1usize }".into(),
                    "    while v > 0i64 { d[dn] = (48i64 + (v % 10i64)) as u8; v = v / 10i64; dn = dn + 1usize }".into(),
                    "    let mut q: usize = dn".into(),
                    "    while q > 0usize { q = q - 1usize; out[p] = d[q]; p = p + 1usize }".into(),
                    "    out[p] = 10u8; p = p + 1usize".into(),
                    "    return write_stdout_bytes(&out[0usize..p])".into(),
                    "  }".into(),
                    "  0i64".into(),
                ],
            },
            MigratedFn {
                name: "__cpp_pq_better".into(),
                params: vec![
                    ("a".into(), MType::I64),
                    ("b".into(), MType::I64),
                    ("is_min".into(), MType::Bool),
                ],
                cpp_vec_params: BTreeSet::new(),
                ret: MType::Bool,
                body_lines: vec!["  if is_min { a < b } else { a > b }".into()],
            },
            cpp_priority_queue_number_check(),
            MigratedFn {
                name: "__cpp_pq_drain_run".into(),
                params: vec![("is_min".into(), MType::Bool)],
                cpp_vec_params: BTreeSet::new(),
                ret: MType::I32,
                body_lines: vec![
                    "  region rq {".into(),
                    "    let mut buf = alloc<u8>(1048576usize) in rq".into(),
                    "    let mut total: usize = 0usize".into(),
                    "    while total < 1048576usize {".into(),
                    "      let g: i64 = read_stdin_bytes(&mut buf[total..1048576usize])".into(),
                    "      if g <= 0i64 { break }".into(),
                    "      total = total + (g as usize)".into(),
                    "    }".into(),
                    "    if total >= 1048576usize { eprintln(\"this program reads at most 1048575 bytes of input\"); return 1i32 }".into(),
                    "    let cap: usize = 131072usize".into(),
                    "    let mut heap = alloc<i64>(cap) in rq".into(),
                    "    let mut hlen: usize = 0usize".into(),
                    "    let mut pos: usize = 0usize".into(),
                    "    while pos < total {".into(),
                    "      while pos < total && __cpp_pq_ws(buf[pos]) { pos = pos + 1usize }".into(),
                    "      if pos >= total { break }".into(),
                    "      let vs: usize = pos".into(),
                    "      while pos < total && !__cpp_pq_ws(buf[pos]) { pos = pos + 1usize }".into(),
                    "      let vl: usize = pos - vs".into(),
                    // C++ stops reading at a word that isn't a number, and that is a normal end.
                    "      let first: u8 = buf[vs]".into(),
                    "      if first != 45u8 && first != 43u8 && (first < 48u8 || first > 57u8) { break }".into(),
                    format!("      if !__cpp_pq_num_ok(buf, vs, vl, {narrow}) {{ {CPP_PQ_BAD_NUMBER} }}"),
                    "      let val: i64 = __cpp_pq_parse_i64(buf, vs, vl)".into(),
                    "      if hlen < cap {".into(),
                    "        heap[hlen] = val".into(),
                    "        let mut cur: usize = hlen".into(),
                    "        hlen = hlen + 1usize".into(),
                    "        while cur > 0usize {".into(),
                    "          let parent_idx: usize = (cur - 1usize) / 2usize".into(),
                    "          if __cpp_pq_better(heap[cur], heap[parent_idx], is_min) {".into(),
                    "            let t: i64 = heap[cur]; heap[cur] = heap[parent_idx]; heap[parent_idx] = t".into(),
                    "            cur = parent_idx".into(),
                    "          } else { break }".into(),
                    "        }".into(),
                    "      } else { eprintln(\"this program keeps at most 131072 numbers in its queue\"); return 1i32 }".into(),
                    "    }".into(),
                    "    while hlen > 0usize {".into(),
                    "      let _w = __cpp_pq_write_i64(heap[0usize])".into(),
                    "      hlen = hlen - 1usize".into(),
                    "      if hlen > 0usize {".into(),
                    "        heap[0usize] = heap[hlen]".into(),
                    "        let mut cur: usize = 0usize".into(),
                    "        while true {".into(),
                    "          let l: usize = cur * 2usize + 1usize".into(),
                    "          let r: usize = l + 1usize".into(),
                    "          let mut best: usize = cur".into(),
                    "          if l < hlen && __cpp_pq_better(heap[l], heap[best], is_min) { best = l }".into(),
                    "          if r < hlen && __cpp_pq_better(heap[r], heap[best], is_min) { best = r }".into(),
                    "          if best == cur { break }".into(),
                    "          let t: i64 = heap[cur]; heap[cur] = heap[best]; heap[best] = t".into(),
                    "          cur = best".into(),
                    "        }".into(),
                    "      }".into(),
                    "    }".into(),
                    "  }".into(),
                    "  0i32".into(),
                ],
            },
            MigratedFn {
                name: "main".into(),
                params: Vec::new(),
                cpp_vec_params: BTreeSet::new(),
                ret: MType::I32,
                body_lines: vec![format!("  __cpp_pq_drain_run({is_min_s})")],
            },
        ];
        return Some(MigratedModule {
            lang: SrcLang::Cpp,
            structs: Vec::new(),
            fns,
            py_consts: Vec::new(),
            needs_py_floordiv: false,
            needs_py_floormod: false,
            needs_py_ffloormod: false,
            needs_py_ipow: false,
            needs_py_fminmax: false,
            needs_py_id_i64: false,
        needs_py_str_helpers: false,
            needs_c_le_helpers: false,
            rust_option_types: BTreeSet::new(),
            needs_rust_utf8_iter: false,
        });
    }
    let CppPqShape::Commands {
        is_min,
        narrow,
        empty_msg,
        push: push_cmd,
        pop: pop_cmd,
        top: top_cmd,
        size: size_cmd,
    } = shape
    else {
        return None;
    };

    let esc = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
    let is_min_s = if is_min { "true" } else { "false" };

    let fns = vec![
        MigratedFn {
            name: "__cpp_pq_ws".into(),
            params: vec![("b".into(), MType::U8)],
            cpp_vec_params: BTreeSet::new(),
            ret: MType::Bool,
            body_lines: vec!["  b == 32u8 || b == 9u8 || b == 10u8 || b == 13u8 || b == 11u8 || b == 12u8".into()],
        },
        MigratedFn {
            name: "__cpp_pq_eq_lit".into(),
            params: vec![
                ("buf".into(), MType::Slice { is_mut: false, elem: Box::new(MType::U8) }),
                ("s".into(), MType::Usize),
                ("l".into(), MType::Usize),
                ("lit".into(), MType::Struct("str".into())),
            ],
            cpp_vec_params: BTreeSet::new(),
            ret: MType::Bool,
            body_lines: vec![
                "  let n: usize = lit.len()".into(),
                "  if l != n { return false }".into(),
                "  let mut i: usize = 0usize".into(),
                "  while i < n {".into(),
                "    if buf[s + i] != str_byte(lit, i) { return false }".into(),
                "    i = i + 1usize".into(),
                "  }".into(),
                "  true".into(),
            ],
        },
        MigratedFn {
            name: "__cpp_pq_parse_i64".into(),
            params: vec![
                ("buf".into(), MType::Slice { is_mut: false, elem: Box::new(MType::U8) }),
                ("s".into(), MType::Usize),
                ("l".into(), MType::Usize),
            ],
            cpp_vec_params: BTreeSet::new(),
            ret: MType::I64,
            body_lines: vec![
                "  let mut i: usize = 0usize".into(),
                "  let mut neg: bool = false".into(),
                "  if l > 0usize && buf[s] == 45u8 { neg = true; i = 1usize }".into(),
                "  else if l > 0usize && buf[s] == 43u8 { i = 1usize }".into(),
                "  let mut v: i64 = 0i64".into(),
                "  while i < l {".into(),
                "    let b: u8 = buf[s + i]".into(),
                "    if b >= 48u8 && b <= 57u8 { v = v * 10i64 + ((b - 48u8) as i64) }".into(),
                "    i = i + 1usize".into(),
                "  }".into(),
                "  if neg { 0i64 - v } else { v }".into(),
            ],
        },
        MigratedFn {
            name: "__cpp_pq_write_i64".into(),
            params: vec![("v_in".into(), MType::I64)],
            cpp_vec_params: BTreeSet::new(),
            ret: MType::I64,
            body_lines: vec![
                "  region rw {".into(),
                "    let mut out = alloc<u8>(32usize) in rw".into(),
                "    let mut p: usize = 0usize".into(),
                "    let mut v: i64 = v_in".into(),
                "    if v < 0i64 { out[p] = 45u8; p = p + 1usize; v = 0i64 - v }".into(),
                "    let mut d = alloc<u8>(32usize) in rw".into(),
                "    let mut dn: usize = 0usize".into(),
                "    if v == 0i64 { d[0usize] = 48u8; dn = 1usize }".into(),
                "    while v > 0i64 { d[dn] = (48i64 + (v % 10i64)) as u8; v = v / 10i64; dn = dn + 1usize }".into(),
                "    let mut q: usize = dn".into(),
                "    while q > 0usize { q = q - 1usize; out[p] = d[q]; p = p + 1usize }".into(),
                "    out[p] = 10u8; p = p + 1usize".into(),
                "    return write_stdout_bytes(&out[0usize..p])".into(),
                "  }".into(),
                "  0i64".into(),
            ],
        },
        MigratedFn {
            name: "__cpp_pq_write_str".into(),
            params: vec![("s".into(), MType::Struct("str".into()))],
            cpp_vec_params: BTreeSet::new(),
            ret: MType::I64,
            body_lines: vec![
                "  let n: usize = s.len()".into(),
                "  region rs {".into(),
                "    let mut out = alloc<u8>(n + 1usize) in rs".into(),
                "    let mut i: usize = 0usize".into(),
                "    while i < n { out[i] = str_byte(s, i); i = i + 1usize }".into(),
                "    out[n] = 10u8".into(),
                "    return write_stdout_bytes(&out[0usize..(n + 1usize)])".into(),
                "  }".into(),
                "  0i64".into(),
            ],
        },
        MigratedFn {
            name: "__cpp_pq_better".into(),
            params: vec![
                ("a".into(), MType::I64),
                ("b".into(), MType::I64),
                ("is_min".into(), MType::Bool),
            ],
            cpp_vec_params: BTreeSet::new(),
            ret: MType::Bool,
            body_lines: vec!["  if is_min { a < b } else { a > b }".into()],
        },
        cpp_priority_queue_number_check(),
        MigratedFn {
            name: "__cpp_pq_run".into(),
            params: vec![
                ("is_min".into(), MType::Bool),
                ("empty_msg".into(), MType::Struct("str".into())),
                ("push_cmd".into(), MType::Struct("str".into())),
                ("pop_cmd".into(), MType::Struct("str".into())),
                ("top_cmd".into(), MType::Struct("str".into())),
                ("size_cmd".into(), MType::Struct("str".into())),
            ],
            cpp_vec_params: BTreeSet::new(),
            ret: MType::I32,
            body_lines: vec![
                "  region rq {".into(),
                "    let mut buf = alloc<u8>(1048576usize) in rq".into(),
                "    let mut total: usize = 0usize".into(),
                "    while total < 1048576usize {".into(),
                "      let g: i64 = read_stdin_bytes(&mut buf[total..1048576usize])".into(),
                "      if g <= 0i64 { break }".into(),
                "      total = total + (g as usize)".into(),
                "    }".into(),
                "    if total >= 1048576usize { eprintln(\"this program reads at most 1048575 bytes of input\"); return 1i32 }".into(),
                "    let cap: usize = 131072usize".into(),
                "    let mut heap = alloc<i64>(cap) in rq".into(),
                "    let mut hlen: usize = 0usize".into(),
                "    let mut pos: usize = 0usize".into(),
                "    while pos < total {".into(),
                "      while pos < total && __cpp_pq_ws(buf[pos]) { pos = pos + 1usize }".into(),
                "      if pos >= total { break }".into(),
                "      let cs: usize = pos".into(),
                "      while pos < total && !__cpp_pq_ws(buf[pos]) { pos = pos + 1usize }".into(),
                "      let cl: usize = pos - cs".into(),
                "      if __cpp_pq_eq_lit(buf, cs, cl, push_cmd) {".into(),
                "        while pos < total && __cpp_pq_ws(buf[pos]) { pos = pos + 1usize }".into(),
                "        if pos >= total { break }".into(),
                "        let vs: usize = pos".into(),
                "        while pos < total && !__cpp_pq_ws(buf[pos]) { pos = pos + 1usize }".into(),
                format!("        if !__cpp_pq_num_ok(buf, vs, pos - vs, {narrow}) {{ {CPP_PQ_BAD_NUMBER} }}"),
                "        let val: i64 = __cpp_pq_parse_i64(buf, vs, pos - vs)".into(),
                "        if hlen < cap {".into(),
                "          heap[hlen] = val".into(),
                "          let mut cur: usize = hlen".into(),
                "          hlen = hlen + 1usize".into(),
                "          while cur > 0usize {".into(),
                "            let parent_idx: usize = (cur - 1usize) / 2usize".into(),
                "            if __cpp_pq_better(heap[cur], heap[parent_idx], is_min) {".into(),
                "              let t: i64 = heap[cur]; heap[cur] = heap[parent_idx]; heap[parent_idx] = t".into(),
                "              cur = parent_idx".into(),
                "            } else { break }".into(),
                "          }".into(),
                "        } else { eprintln(\"this program keeps at most 131072 numbers in its queue\"); return 1i32 }".into(),
                "      } else if __cpp_pq_eq_lit(buf, cs, cl, pop_cmd) {".into(),
                "        if hlen == 0usize { if empty_msg.len() > 0usize { let _w = __cpp_pq_write_str(empty_msg) } } else {".into(),
                "          let _w = __cpp_pq_write_i64(heap[0usize])".into(),
                "          hlen = hlen - 1usize".into(),
                "          if hlen > 0usize {".into(),
                "            heap[0usize] = heap[hlen]".into(),
                "            let mut cur: usize = 0usize".into(),
                "            while true {".into(),
                "              let l: usize = cur * 2usize + 1usize".into(),
                "              let r: usize = l + 1usize".into(),
                "              let mut best: usize = cur".into(),
                "              if l < hlen && __cpp_pq_better(heap[l], heap[best], is_min) { best = l }".into(),
                "              if r < hlen && __cpp_pq_better(heap[r], heap[best], is_min) { best = r }".into(),
                "              if best == cur { break }".into(),
                "              let t: i64 = heap[cur]; heap[cur] = heap[best]; heap[best] = t".into(),
                "              cur = best".into(),
                "            }".into(),
                "          }".into(),
                "        }".into(),
                "      } else if top_cmd.len() > 0usize && __cpp_pq_eq_lit(buf, cs, cl, top_cmd) {".into(),
                "        if hlen == 0usize { if empty_msg.len() > 0usize { let _w = __cpp_pq_write_str(empty_msg) } } else { let _w = __cpp_pq_write_i64(heap[0usize]) }".into(),
                "      } else if size_cmd.len() > 0usize && __cpp_pq_eq_lit(buf, cs, cl, size_cmd) {".into(),
                "        let _w = __cpp_pq_write_i64(hlen as i64)".into(),
                "      }".into(),
                "    }".into(),
                "  }".into(),
                "  0i32".into(),
            ],
        },
        MigratedFn {
            name: "main".into(),
            params: Vec::new(),
            cpp_vec_params: BTreeSet::new(),
            ret: MType::I32,
            body_lines: vec![format!(
                "  __cpp_pq_run({is_min_s}, \"{}\", \"{}\", \"{}\", \"{}\", \"{}\")",
                esc(&empty_msg),
                esc(&push_cmd),
                esc(&pop_cmd),
                esc(&top_cmd),
                esc(&size_cmd)
            )],
        },
    ];

    Some(MigratedModule {
        lang: SrcLang::Cpp,
        structs: Vec::new(),
        fns,
        py_consts: Vec::new(),
        needs_py_floordiv: false,
        needs_py_floormod: false,
        needs_py_ffloormod: false,
        needs_py_ipow: false,
        needs_py_fminmax: false,
        needs_py_id_i64: false,
        needs_py_str_helpers: false,
        needs_c_le_helpers: false,
        rust_option_types: BTreeSet::new(),
        needs_rust_utf8_iter: false,
    })
}

fn parse_c_or_cpp_module(src: &str, lang: SrcLang) -> Result<MigratedModule, String> {
    if lang == SrcLang::Cpp {
        if let Some(m) = try_parse_cpp_priority_queue_cli(src) {
            return Ok(m);
        }
        if strip_c_like_comments(src).contains("priority_queue") {
            return Err("this C++ program uses priority_queue in a way that can't be converted whole yet".into());
        }
    }
    let clean = strip_c_like_comments(src);
    let lines_no_pp = preprocess_c_defines_and_enums(&clean);

    let mut structs = Vec::new();
    let mut known_structs = BTreeSet::new();
    let mut fns = Vec::new();
    let bytes = lines_no_pp.as_bytes();
    let mut pos = 0usize;

    while pos < bytes.len() {
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }
        let rem = &lines_no_pp[pos..];

        // C++ class or struct with inline member methods
        let is_cpp_class = lang == SrcLang::Cpp && rem.starts_with("class ");
        let is_cpp_method_struct = lang == SrcLang::Cpp
            && rem.starts_with("struct ")
            && rem.find('{').is_some_and(|lb| {
                rem.find(';').is_some_and(|semi| lb < semi)
                    && find_matching_delim(rem, lb, '{', '}').is_some_and(|rb| {
                        let body = &rem[lb + 1..rb];
                        body.contains('(') && body.contains('{')
                    })
            });
        if (is_cpp_class || is_cpp_method_struct)
            && rem.find('{').is_some()
            && rem.find('{') < rem.find(';')
        {
            if let Some(lb) = rem.find('{') {
                if let Some(rb) = find_matching_delim(rem, lb, '{', '}') {
                    let kw_len = if is_cpp_class {
                        "class ".len()
                    } else {
                        "struct ".len()
                    };
                    let cname = rem[kw_len..lb].trim();
                    let after = &rem[rb + 1..];
                    let semi = after.find(';').unwrap_or(0);
                    if !cname.is_empty()
                        && cname.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                    {
                        parse_cpp_class_block(
                            cname,
                            &rem[lb + 1..rb],
                            &mut known_structs,
                            &mut structs,
                            &mut fns,
                        );
                    }
                    pos += rb + 1 + semi + 1;
                    continue;
                }
            }
        }

        // Struct definition
        if (rem.starts_with("struct ") || rem.starts_with("typedef struct"))
            && rem.find('{').is_some()
            && rem.find('{') < rem.find(';')
        {
            let lb = rem.find('{').unwrap();
            if let Some(rb) = find_matching_delim(rem, lb, '{', '}') {
                let after = &rem[rb + 1..];
                let semi = after.find(';').unwrap_or(0);
                let alias = after[..semi].trim();
                let before = rem[..lb].trim();
                let sname = if !alias.is_empty() {
                    alias.to_string()
                } else {
                    before.strip_prefix("struct").unwrap_or(before).trim().to_string()
                };
                if !sname.is_empty() {
                    let mut fields = Vec::new();
                    for fraw in rem[lb + 1..rb].split(';') {
                        let fraw = fraw.trim();
                        if fraw.is_empty() {
                            continue;
                        }
                        let mut sp = fraw.len();
                        for (ci, c) in fraw.char_indices().rev() {
                            if c.is_ascii_alphanumeric() || c == '_' {
                                sp = ci;
                            } else {
                                break;
                            }
                        }
                        if sp > 0 && sp < fraw.len() {
                            if let Some(ft) = parse_c_type(fraw[..sp].trim(), &known_structs) {
                                fields.push((fraw[sp..].trim().to_string(), ft));
                            }
                        }
                    }
                    known_structs.insert(sname.clone());
                    structs.push(MigratedStruct {
                        name: sname,
                        fields,
                    });
                }
                pos += rb + 1 + semi + 1;
                continue;
            }
        }

        // Function definition: `ret name(params) { ... }`
        if let Some(lp) = rem.find('(') {
            let semi_before = rem[..lp].find(';');
            if let Some(sb) = semi_before {
                pos += sb + 1;
                continue;
            }
            if let Some(rp) = find_matching_delim(rem, lp, '(', ')') {
                let after_rp = rem[rp + 1..].trim_start();
                let ws_skip = rem[rp + 1..].len() - after_rp.len();
                if after_rp.starts_with('{') {
                    if let Some(rb) = find_matching_delim(after_rp, 0, '{', '}') {
                        let prefix = rem[..lp].trim();
                        let mut sp = prefix.len();
                        for (ci, c) in prefix.char_indices().rev() {
                            if c.is_ascii_alphanumeric() || c == '_' {
                                sp = ci;
                            } else {
                                break;
                            }
                        }
                        if sp > 0 && sp < prefix.len() {
                            let fname = prefix[sp..].trim().to_string();
                            let ret_str = prefix[..sp].trim();
                            if fname != "main" {
                                if let Some(ret_ty) = parse_c_type(ret_str, &known_structs) {
                                    let params_raw = rem[lp + 1..rp].trim();
                                    let mut params = Vec::new();
                                    let mut cpp_vec_params = BTreeSet::new();
                                    let mut var_types = BTreeMap::new();
                                    if !params_raw.is_empty() && params_raw != "void" {
                                        for p in params_raw.split(',') {
                                            let p = p.trim();
                                            let mut psp = p.len();
                                            for (ci, c) in p.char_indices().rev() {
                                                if c.is_ascii_alphanumeric() || c == '_' {
                                                    psp = ci;
                                                } else {
                                                    break;
                                                }
                                            }
                                            if psp > 0 && psp < p.len() {
                                                let pname = p[psp..].trim().to_string();
                                                let pty_s = p[..psp].trim();
                                                let pty_opt = parse_c_type(pty_s, &known_structs)
                                                    .or_else(|| parse_c_header_type_fallback(pty_s));
                                                if let Some(pty) = pty_opt {
                                                    if pty_s.contains("vector<") {
                                                        cpp_vec_params.insert(params.len());
                                                    }
                                                    var_types.insert(pname.clone(), pty.clone());
                                                    params.push((pname, pty));
                                                }
                                            }
                                        }
                                    }
                                    let body_src = &after_rp[1..rb];
                                    for (pname, pty) in &mut params {
                                        if let MType::Slice { is_mut, elem } = pty.clone() {
                                            if matches!(*elem, MType::Struct(_))
                                                && body_src.contains(&format!("{pname}->"))
                                                && !body_src.contains(&format!("{pname}["))
                                            {
                                                *pty = MType::Ref { is_mut, elem };
                                            }
                                        }
                                    }
                                    let body_lines = shadow_mutated_c_params(
                                        &params,
                                        lower_uninit_struct_decls(
                                            translate_c_block_lines(
                                                body_src,
                                                &mut var_types,
                                                &known_structs,
                                                &structs,
                                                &ret_ty,
                                                1,
                                            ),
                                            &structs,
                                        ),
                                    );
                                    fns.push(MigratedFn {
                                        name: fname,
                                        params,
                                        cpp_vec_params,
                                        ret: ret_ty,
                                        body_lines,
                                    });
                                }
                            }
                        }
                        pos += rp + 1 + ws_skip + rb + 1;
                        continue;
                    }
                }
            }
        }
        // Skip to next semicolon or newline
        if let Some(nl) = rem.find('\n') {
            pos += nl + 1;
        } else {
            break;
        }
    }

    let needs_c_le_helpers = if lang == SrcLang::Cpp {
        postprocess_cpp_safe_slices_and_overloads(&mut fns, &structs)
    } else {
        false
    };
    if fns.is_empty() {
        return Err(format!(
            "no migratable {} functions found",
            lang.name()
        ));
    }
    Ok(MigratedModule {
        lang,
        structs,
        fns,
        py_consts: Vec::new(),
        needs_py_floordiv: false,
        needs_py_floormod: false,
        needs_py_ffloormod: false,
        needs_py_ipow: false,
        needs_py_fminmax: false,
        needs_py_id_i64: false,
        needs_py_str_helpers: false,
        needs_c_le_helpers,
        rust_option_types: BTreeSet::new(),
        needs_rust_utf8_iter: false,
    })
}

fn find_rust_receiver_start(before: &str) -> usize {
    let bytes = before.as_bytes();
    let mut i = before.len();
    // Skip trailing whitespace before `.`
    while i > 0 && bytes[i - 1].is_ascii_whitespace() {
        i -= 1;
    }
    if i == 0 {
        return 0;
    }
    // Walk backwards over chained balanced `(...)`, `[...]`, or identifier/field segments
    loop {
        if i == 0 {
            break;
        }
        let b = bytes[i - 1];
        if b == b')' || b == b']' {
            let (close_b, open_b) = if b == b')' { (b')', b'(') } else { (b']', b'[') };
            let mut depth = 0i32;
            while i > 0 {
                i -= 1;
                if bytes[i] == close_b {
                    depth += 1;
                } else if bytes[i] == open_b {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
            }
            // Also include any identifier immediately preceding `(` or `[` (e.g. `arr[i]` or `foo(x)`)
            while i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_') {
                i -= 1;
            }
            if i > 0 && bytes[i - 1] == b'.' {
                i -= 1;
                continue;
            }
            break;
        } else if b.is_ascii_alphanumeric() || b == b'_' {
            while i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_') {
                i -= 1;
            }
            if i > 0 && bytes[i - 1] == b'.' {
                i -= 1;
                continue;
            }
            break;
        } else {
            break;
        }
    }
    i
}

fn rust_expr_is_u64(expr: &str, var_types: &BTreeMap<String, MType>) -> bool {
    let t = expr.trim().trim_matches(|c| c == '(' || c == ')').trim();
    if let Some(ty) = var_types.get(t) {
        return *ty == MType::U64 || *ty == MType::I64;
    }
    if t.contains("u64") || t.contains("i64") || t.contains("as u64") {
        return true;
    }
    // Check any referenced variable in expression
    for tok in t.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
        if matches!(var_types.get(tok), Some(MType::U64 | MType::I64)) {
            return true;
        }
    }
    false
}

/// Lowers Rust tuple destructuring `let (mut a, b)[: (T1, T2)] = (e1, e2)` into
/// temp-staged individual `let [mut] a[: T1] = __mig_t_k` bindings so shadowing and
/// simultaneous updates like `let (a, b) = (b, a + b)` stay faithful to Rust.
fn lower_rust_tuple_let(stmt: &str) -> Option<Vec<String>> {
    let s = stmt.trim().trim_end_matches(';').trim();
    let rest = s.strip_prefix("let ")?.trim();
    let (lhs, rhs) = rest.split_once('=')?;
    if rhs.starts_with('=') {
        return None;
    }
    let lhs = lhs.trim();
    let rhs = rhs.trim();
    let (lhs_pat, lhs_ty_opt) = if lhs.starts_with('(') {
        let rp = find_matching_delim(lhs, 0, '(', ')')?;
        let pat_inner = &lhs[1..rp];
        let after = lhs[rp + 1..].trim();
        let ty_opt = if let Some(ty_str) = after.strip_prefix(':') {
            let ty_str = ty_str.trim();
            if ty_str.starts_with('(') && ty_str.ends_with(')') {
                Some(split_top_level_commas(&ty_str[1..ty_str.len() - 1]))
            } else {
                None
            }
        } else if after.is_empty() {
            None
        } else {
            return None;
        };
        (pat_inner, ty_opt)
    } else {
        return None;
    };
    if !rhs.starts_with('(') || find_matching_delim(rhs, 0, '(', ')') != Some(rhs.len() - 1) {
        return None;
    }
    let rhs_inner = &rhs[1..rhs.len() - 1];
    let lparts = split_top_level_commas(lhs_pat);
    let rparts = split_top_level_commas(rhs_inner);
    if lparts.len() < 2 || lparts.len() != rparts.len() {
        return None;
    }
    let mut lines = Vec::with_capacity(lparts.len() * 2);
    for (k, rv) in rparts.iter().enumerate() {
        lines.push(format!("let __mig_t_{k} = {}", rv.trim()));
    }
    for (k, lv) in lparts.iter().enumerate() {
        let lvt = lv.trim();
        let (is_mut, name) = if let Some(r) = lvt.strip_prefix("mut ") {
            (true, r.trim())
        } else {
            (false, lvt)
        };
        if name == "_" {
            continue;
        }
        if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return None;
        }
        let mut_kw = if is_mut { "mut " } else { "" };
        if let Some(ref tys) = lhs_ty_opt {
            if let Some(ty) = tys.get(k) {
                lines.push(format!("let {mut_kw}{name}: {} = __mig_t_{k}", ty.trim()));
                continue;
            }
        }
        lines.push(format!("let {mut_kw}{name} = __mig_t_{k}"));
    }
    Some(lines)
}

fn lower_rust_stmt(stmt: &str) -> String {
    let s = stmt.trim();
    // Lower Rust `for [&[mut]] pat in slice {` to Stage-2-compatible range loop:
    // `for __mig_i in 0..slice.len { let pat = slice[__mig_i]`
    if let Some(rest) = s.strip_prefix("for ") {
        let rest_trim = rest.trim_start();
        let (has_ref, pat_rest) = if let Some(r) = rest_trim.strip_prefix("&mut ") {
            (true, r)
        } else if let Some(r) = rest_trim.strip_prefix('&') {
            (true, r)
        } else {
            (false, rest_trim)
        };
        if let Some(in_pos) = pat_rest.find(" in ") {
            let pat = pat_rest[..in_pos].trim();
            let after_in = pat_rest[in_pos + 4..].trim();
            if let Some(iter_expr) = after_in.strip_suffix('{').map(|x| x.trim()) {
                // Lower Rust `for (i, [&[mut]] x) in slice[.iter()].enumerate() {`
                if let Some(tuple_inner) = pat
                    .strip_prefix('(')
                    .and_then(|x| x.strip_suffix(')'))
                {
                    if let Some(enum_base) = iter_expr.strip_suffix(".enumerate()") {
                        let base = enum_base
                            .strip_suffix(".iter_mut()")
                            .or_else(|| enum_base.strip_suffix(".iter()"))
                            .unwrap_or(enum_base)
                            .trim();
                        let tparts = split_top_level_commas(tuple_inner);
                        let is_base_path = !base.is_empty()
                            && !base.contains("..")
                            && base.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.');
                        if tparts.len() == 2 && is_base_path {
                            let idx_raw = tparts[0].trim();
                            let val_raw = tparts[1].trim();
                            let val_clean = val_raw
                                .strip_prefix("&mut ")
                                .or_else(|| val_raw.strip_prefix('&'))
                                .or_else(|| val_raw.strip_prefix("mut "))
                                .unwrap_or(val_raw)
                                .trim();
                            let idx_name = if idx_raw == "_" { "__mig_i" } else { idx_raw };
                            let idx_ok = !idx_name.is_empty()
                                && idx_name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
                            let val_ok = !val_clean.is_empty()
                                && val_clean.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
                            if idx_ok && val_ok {
                                if val_clean == "_" {
                                    return format!("for {idx_name} in 0usize..{base}.len {{");
                                }
                                return format!(
                                    "for {idx_name} in 0usize..{base}.len {{\n  let {val_clean} = {base}[{idx_name}]"
                                );
                            }
                        }
                    }
                }
                // Rename wildcard loop binding `for _ in ... {` -> `for __mig_unused_i in ... {`
                if pat == "_" {
                    return format!("for __mig_unused_i in {iter_expr} {{");
                }
                let is_ident_pat = !pat.is_empty()
                    && pat.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
                let is_slice_path = !iter_expr.is_empty()
                    && !iter_expr.contains("..")
                    && iter_expr
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.');
                if is_ident_pat && is_slice_path {
                    return format!(
                        "for __mig_i in 0..{iter_expr}.len {{\n  let {pat} = {iter_expr}[__mig_i]"
                    );
                } else if has_ref && is_ident_pat {
                    return format!("for {pat} in {iter_expr} {{");
                }
            }
        }
    }
    // Lower bitwise/shift/rem compound assignments unsupported by Phase parser:
    // `x ^= rhs` -> `x = x ^ (rhs)`
    for (op, bin) in [
        ("<<=", "<<"),
        (">>=", ">>"),
        ("^=", "^"),
        ("&=", "&"),
        ("|=", "|"),
        ("%=", "%"),
    ] {
        if let Some((lhs, rhs)) = s.split_once(op) {
            let l = lhs.trim();
            let r = rhs.trim();
            if !l.is_empty()
                && !r.is_empty()
                && !l.contains(' ')
                && !l.starts_with("let ")
                && !l.starts_with("if ")
                && !l.starts_with("while ")
            {
                return format!("{l} = {l} {bin} ({r})");
            }
        }
    }
    s.to_string()
}

fn translate_rust_expr(expr: &str, var_types: &BTreeMap<String, MType>) -> String {
    let mut s = expr.trim().to_string();
    // Convert method calls: `a.wrapping_add(b)` -> `wrapping_add(a, b)`, `x.rotate_left(k)` -> `rotl32/rotl64(x, k)`, etc.
    s = s.replace(".len()", ".len");
    while let Some(dot_pos) = s.find(".is_empty()") {
        let before = &s[..dot_pos];
        let rstart = find_rust_receiver_start(before);
        let recv = before[rstart..].trim().to_string();
        let repl = format!("({recv}.len == 0)");
        s.replace_range(rstart..dot_pos + ".is_empty()".len(), &repl);
    }
    // Rewrite chained wrapping_*/rotate_* calls strictly left-to-right so
    // `seed.wrapping_mul(A).wrapping_add(B)` lowers to `wrapping_add(wrapping_mul(seed, A), B)`.
    let bin_methods = [
        "wrapping_add",
        "wrapping_sub",
        "wrapping_mul",
        "rotate_left",
        "rotate_right",
    ];
    loop {
        let mut best: Option<(usize, &str)> = None;
        for method in bin_methods {
            let needle = format!(".{method}(");
            if let Some(pos) = s.find(&needle) {
                if best.is_none_or(|(bpos, _)| pos < bpos) {
                    best = Some((pos, method));
                }
            }
        }
        let Some((dot_pos, method)) = best else {
            break;
        };
        let arg_lp = dot_pos + 1 + method.len();
        let Some(arg_rp) = find_matching_delim(&s, arg_lp, '(', ')') else {
            break;
        };
        let arg = s[arg_lp + 1..arg_rp].trim().to_string();
        let before = &s[..dot_pos];
        let rstart = find_rust_receiver_start(before);
        let recv = before[rstart..].trim().to_string();
        if recv.is_empty() {
            break;
        }
        let is64 = rust_expr_is_u64(&recv, var_types);
        let builtin = match method {
            "rotate_left" => if is64 { "rotl64" } else { "rotl32" },
            "rotate_right" => if is64 { "rotr64" } else { "rotr32" },
            other => other,
        };
        let repl = format!("{builtin}({recv}, {arg})");
        s.replace_range(rstart..=arg_rp, &repl);
    }
    for method in [
        "swap_bytes",
        "leading_zeros",
        "trailing_zeros",
        "count_ones",
        "sqrt",
        "sin",
        "cos",
        "exp",
        "abs",
    ] {
        let needle = format!(".{method}()");
        while let Some(dot_pos) = s.find(&needle) {
            let before = &s[..dot_pos];
            let rstart = find_rust_receiver_start(before);
            let recv = before[rstart..].trim().to_string();
            let is64 = rust_expr_is_u64(&recv, var_types);
            let builtin = match method {
                "swap_bytes" => if is64 { "bswap64" } else { "bswap32" },
                "leading_zeros" => if is64 { "clz64" } else { "clz32" },
                "trailing_zeros" => if is64 { "ctz64" } else { "ctz32" },
                "count_ones" => if is64 { "popcnt64" } else { "popcnt32" },
                other => other,
            };
            let repl = format!("{builtin}({recv})");
            s.replace_range(rstart..dot_pos + needle.len(), &repl);
        }
    }
    s
}

/// Expands Rust repeat array literals `[val; N]` (up to N=64) to `[val, val, ...]`.
fn expand_rust_repeat_array(expr: &str, elem_hint: Option<&MType>) -> String {
    let mut s = expr.trim().to_string();
    let mut idx = 0usize;
    while idx < s.len() {
        let Some(lb_rel) = s[idx..].find('[') else { break };
        let lb = idx + lb_rel;
        let Some(rb) = find_matching_delim(&s, lb, '[', ']') else { break };
        let inner = &s[lb + 1..rb];
        if let Some((val_s, len_s)) = inner.split_once(';') {
            if let Ok(n) = len_s.trim().parse::<usize>() {
                if n <= 64 && !val_s.contains(',') {
                    let mut v = val_s.trim().to_string();
                    if v.chars().all(|c| c.is_ascii_digit() || c == '-') {
                        if let Some(eh) = elem_hint {
                            v = match eh {
                                MType::I8 => format!("{v}i8"),
                                MType::U8 => format!("{v}u8"),
                                MType::I16 => format!("{v}i16"),
                                MType::U16 => format!("{v}u16"),
                                MType::I32 => format!("{v}i32"),
                                MType::U32 => format!("{v}u32"),
                                MType::I64 => format!("{v}i64"),
                                MType::U64 => format!("{v}u64"),
                                MType::Usize => format!("{v}usize"),
                                _ => v,
                            };
                        }
                    }
                    let repl = format!("[{}]", vec![v; n].join(", "));
                    s.replace_range(lb..=rb, &repl);
                    idx = lb + repl.len();
                    continue;
                }
            }
        }
        idx = lb + 1;
    }
    s
}

/// Lowers Rust struct literal `TypeName { field: expr, ... }` to a positional Phase constructor
/// `TypeName(expr1, expr2, ...)` ordered by `structs`.
fn lower_rust_struct_literals(src: &str, structs: &[MigratedStruct]) -> String {
    let mut s = src.to_string();
    for st in structs {
        let needle = format!("{} {{", st.name);
        while let Some(pos) = s.find(&needle) {
            let prev_ok = pos == 0
                || !(s.as_bytes()[pos - 1].is_ascii_alphanumeric() || s.as_bytes()[pos - 1] == b'_');
            if !prev_ok {
                break;
            }
            let lb = pos + st.name.len() + 1;
            let Some(rb) = find_matching_delim(&s, lb, '{', '}') else { break };
            let body = &s[lb + 1..rb];
            let mut field_vals: BTreeMap<String, String> = BTreeMap::new();
            for item in split_top_level_commas(body) {
                let it = item.trim();
                if it.is_empty() {
                    continue;
                }
                if let Some((fnm, fval)) = it.split_once(':') {
                    let fnm = fnm.trim();
                    let elem_hint = st
                        .fields
                        .iter()
                        .find(|(n, _)| n == fnm)
                        .and_then(|(_, t)| match t {
                            MType::Array { elem, .. } => Some(elem.as_ref()),
                            _ => None,
                        });
                    let lowered_val = expand_rust_repeat_array(fval.trim(), elem_hint);
                    field_vals.insert(fnm.to_string(), lowered_val);
                } else {
                    field_vals.insert(it.to_string(), it.to_string());
                }
            }
            let mut args = Vec::with_capacity(st.fields.len());
            let mut ok = true;
            for (fnm, _) in &st.fields {
                if let Some(v) = field_vals.get(fnm) {
                    args.push(v.clone());
                } else {
                    ok = false;
                    break;
                }
            }
            if !ok {
                break;
            }
            let repl = format!("{}({})", st.name, args.join(", "));
            s.replace_range(pos..=rb, &repl);
        }
    }
    s
}

/// Rewrites `Type::method(...)` and `var.method(...)` calls for lowered `impl` methods.
fn rewrite_rust_impl_calls(
    line: &str,
    var_types: &BTreeMap<String, MType>,
    impl_methods: &BTreeMap<(String, String), (bool, bool)>,
) -> String {
    let mut s = line.to_string();
    // 1. Associated calls `Type::method(` -> `Type_method(`
    for ((ty, meth), (has_self, _)) in impl_methods {
        if !has_self {
            let from = format!("{ty}::{meth}(");
            let to = format!("{ty}_{meth}(");
            s = s.replace(&from, &to);
        }
    }
    // 2. Method calls `var.method(` -> `Type_method(&mut var, ` or `Type_method(&var, `
    for (vname, vty) in var_types {
        let ty_name = match vty {
            MType::Struct(n) => n,
            MType::Ref { elem, .. } => match elem.as_ref() {
                MType::Struct(n) => n,
                _ => continue,
            },
            _ => continue,
        };
        let is_already_ref = matches!(vty, MType::Ref { .. });
        for ((ty, meth), (has_self, is_mut_self)) in impl_methods {
            if !has_self || ty != ty_name {
                continue;
            }
            let needle = format!("{vname}.{meth}(");
            let mut search_from = 0usize;
            while let Some(rel) = s[search_from..].find(&needle) {
                let pos = search_from + rel;
                let prev_ok = pos == 0
                    || !(s.as_bytes()[pos - 1].is_ascii_alphanumeric()
                        || s.as_bytes()[pos - 1] == b'_');
                if !prev_ok {
                    search_from = pos + 1;
                    continue;
                }
                let lp = pos + needle.len() - 1;
                let Some(rp) = find_matching_delim(&s, lp, '(', ')') else {
                    break;
                };
                let args = s[lp + 1..rp].trim();
                let recv = if is_already_ref {
                    vname.clone()
                } else if *is_mut_self {
                    format!("&mut {vname}")
                } else {
                    format!("&{vname}")
                };
                let repl = if args.is_empty() {
                    format!("{ty}_{meth}({recv})")
                } else {
                    format!("{ty}_{meth}({recv}, {args})")
                };
                s.replace_range(pos..=rp, &repl);
                search_from = pos + repl.len();
            }
        }
    }
    s
}

/// Parses one Rust function or `impl` method block and appends it to `fns`.
/// Returns a typed zero literal for a Rust/Phase scalar accumulator.
fn rust_zero_lit(ty: &MType) -> &'static str {
    match ty {
        MType::I8 => "0i8",
        MType::U8 => "0u8",
        MType::I16 => "0i16",
        MType::U16 => "0u16",
        MType::I32 => "0i32",
        MType::U32 => "0u32",
        MType::I64 => "0i64",
        MType::U64 => "0u64",
        MType::Usize => "0usize",
        MType::F32 => "0.0f32",
        MType::F64 => "0.0f64",
        _ => "0",
    }
}

/// Parses a single-argument Rust closure `|&x| body`, `|&&x| body`, or `|x| body`.
fn parse_rust_unary_closure(s: &str) -> Option<(String, String)> {
    let t = s.trim();
    let rest = t.strip_prefix('|')?;
    let bar2 = rest.find('|')?;
    let arg_raw = rest[..bar2].trim();
    let arg = arg_raw.trim_start_matches('&').trim_start_matches("mut ").trim();
    if arg.is_empty() || arg.contains(',') || arg.contains('(') {
        return None;
    }
    let body = rest[bar2 + 1..].trim();
    if body.is_empty() {
        return None;
    }
    Some((arg.to_string(), body.to_string()))
}

/// Parses a two-argument tuple closure `|(x, y)| body` (with optional `&` refs).
fn parse_rust_zip_closure(s: &str) -> Option<(String, String, String)> {
    let t = s.trim();
    let rest = t.strip_prefix('|')?;
    let bar2 = rest.find('|')?;
    let arg_raw = rest[..bar2].trim();
    let inner = arg_raw.strip_prefix('(')?.strip_suffix(')')?;
    let (a, b) = inner.split_once(',')?;
    let a = a.trim().trim_start_matches('&').trim();
    let b = b.trim().trim_start_matches('&').trim();
    if a.is_empty() || b.is_empty() {
        return None;
    }
    let body = rest[bar2 + 1..].trim();
    if body.is_empty() {
        return None;
    }
    Some((a.to_string(), b.to_string(), body.to_string()))
}

/// Lowers common Rust iterator-chain reductions into tight Phase index loops:
/// - `xs.iter().sum()`
/// - `xs.iter().map(|[&]x| expr).sum()`
/// - `xs.iter().filter(|[&&]x| pred).count()`
/// - `a.iter().zip(b.iter()).map(|(x, y)| expr).sum()`
fn lower_rust_iter_chain(
    line: &str,
    var_types: &BTreeMap<String, MType>,
    ret_ty: &MType,
) -> Option<Vec<String>> {
    let trimmed = line.trim();
    let (lhs_prefix, expr) = if let Some(rv) = trimmed.strip_prefix("return ") {
        ("return ".to_string(), rv.trim())
    } else if let Some(rest_let) = trimmed.strip_prefix("let ") {
        let (l, r) = rest_let.split_once('=')?;
        let decl = format!("let {} = ", l.trim());
        (decl, r.trim())
    } else {
        (String::new(), trimmed)
    };

    let finish = |acc_name: &str| -> String {
        if lhs_prefix.is_empty() {
            format!("  {acc_name}")
        } else {
            format!("  {lhs_prefix}{acc_name}")
        }
    };

    // Determine accumulator type from `ret_ty` (if scalar numeric) or slice element type.
    let slice_elem = |name: &str| -> Option<MType> {
        match var_types.get(name) {
            Some(MType::Slice { elem, .. }) | Some(MType::Array { elem, .. }) => Some(elem.as_ref().clone()),
            _ => None,
        }
    };

    // 1. `xs.iter().sum()`
    if let Some(xs) = expr.strip_suffix(".iter().sum()") {
        let xs = xs.trim();
        let acc_ty = if ret_ty.is_scalar_numeric() {
            ret_ty.clone()
        } else {
            slice_elem(xs)?
        };
        let zero = rust_zero_lit(&acc_ty);
        return Some(vec![
            format!("  let mut __mig_acc: {} = {zero}", acc_ty.to_phase()),
            "  let mut __mig_i: usize = 0usize".to_string(),
            format!("  while __mig_i < {xs}.len {{"),
            format!("    __mig_acc += {xs}[__mig_i]"),
            "    __mig_i += 1usize".to_string(),
            "  }".to_string(),
            finish("__mig_acc"),
        ]);
    }

    // 2. `a.iter().zip(b.iter()).map(|(x, y)| body).sum()`
    if let Some((lhs_part, rest)) = expr.split_once(".iter().zip(") {
        let a = lhs_part.trim();
        if let Some((b_part, map_part)) = rest.split_once(".iter()).map(") {
            let b = b_part.trim();
            if let Some(closure_raw) = map_part.strip_suffix(").sum()") {
                let (x, y, body) = parse_rust_zip_closure(closure_raw)?;
                let acc_ty = if ret_ty.is_scalar_numeric() {
                    ret_ty.clone()
                } else {
                    slice_elem(a)?
                };
                let zero = rust_zero_lit(&acc_ty);
                let body_ph = translate_rust_expr(&body, var_types);
                return Some(vec![
                    format!("  let __mig_n: usize = if {a}.len < {b}.len {{ {a}.len }} else {{ {b}.len }}"),
                    format!("  let mut __mig_acc: {} = {zero}", acc_ty.to_phase()),
                    "  let mut __mig_i: usize = 0usize".to_string(),
                    "  while __mig_i < __mig_n {".to_string(),
                    format!("    let {x} = {a}[__mig_i]"),
                    format!("    let {y} = {b}[__mig_i]"),
                    format!("    __mig_acc += {body_ph}"),
                    "    __mig_i += 1usize".to_string(),
                    "  }".to_string(),
                    finish("__mig_acc"),
                ]);
            }
        }
    }

    // 3. `xs.iter().map(|&x| body).sum()`
    if let Some((xs, rest)) = expr.split_once(".iter().map(") {
        let xs = xs.trim();
        if let Some(closure_raw) = rest.strip_suffix(").sum()") {
            let (x, body) = parse_rust_unary_closure(closure_raw)?;
            let acc_ty = if ret_ty.is_scalar_numeric() {
                ret_ty.clone()
            } else {
                slice_elem(xs)?
            };
            let zero = rust_zero_lit(&acc_ty);
            let body_ph = translate_rust_expr(&body, var_types);
            return Some(vec![
                format!("  let mut __mig_acc: {} = {zero}", acc_ty.to_phase()),
                "  let mut __mig_i: usize = 0usize".to_string(),
                format!("  while __mig_i < {xs}.len {{"),
                format!("    let {x} = {xs}[__mig_i]"),
                format!("    __mig_acc += {body_ph}"),
                "    __mig_i += 1usize".to_string(),
                "  }".to_string(),
                finish("__mig_acc"),
            ]);
        }
    }

    // 4. `xs.iter().filter(|&&x| pred).count()`
    if let Some((xs, rest)) = expr.split_once(".iter().filter(") {
        let xs = xs.trim();
        if let Some(closure_raw) = rest.strip_suffix(").count()") {
            let (x, pred) = parse_rust_unary_closure(closure_raw)?;
            let pred_ph = translate_rust_expr(&pred, var_types);
            return Some(vec![
                "  let mut __mig_cnt: usize = 0usize".to_string(),
                "  let mut __mig_i: usize = 0usize".to_string(),
                format!("  while __mig_i < {xs}.len {{"),
                format!("    let {x} = {xs}[__mig_i]"),
                format!("    if {pred_ph} {{"),
                "      __mig_cnt += 1usize".to_string(),
                "    }".to_string(),
                "    __mig_i += 1usize".to_string(),
                "  }".to_string(),
                finish("__mig_cnt"),
            ]);
        }
    }

    None
}

/// Replaces Rust byte literals like `b'a'` or `b'\n'` with `('a' as u8)`.
fn replace_rust_byte_literals(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len() + 16);
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            out.push('"');
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    out.push(bytes[i] as char);
                    out.push(bytes[i + 1] as char);
                    i += 2;
                    continue;
                }
                out.push(bytes[i] as char);
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if b == b'b'
            && i + 3 < bytes.len()
            && bytes[i + 1] == b'\''
            && (i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_'))
        {
            let mut j = i + 2;
            if bytes[j] == b'\\' && j + 1 < bytes.len() {
                j += 2;
            } else {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'\'' {
                let inner = &src[i + 2..j];
                out.push_str(&format!("('{inner}' as u8)"));
                i = j + 1;
                continue;
            }
        }
        out.push(b as char);
        i += 1;
    }
    out
}

fn infer_rust_match_default(arms: &[(String, String)], ret_ty: &MType, is_assign: bool) -> (&'static str, &'static str) {
    if !is_assign {
        return match ret_ty {
            MType::U8 => ("u8", "0u8"),
            MType::I8 => ("i8", "0i8"),
            MType::U16 => ("u16", "0u16"),
            MType::I16 => ("i16", "0i16"),
            MType::U32 => ("u32", "0u32"),
            MType::I32 => ("i32", "0i32"),
            MType::U64 => ("u64", "0u64"),
            MType::Usize => ("usize", "0usize"),
            MType::Bool => ("bool", "false"),
            MType::F32 => ("f32", "0.0f32"),
            MType::F64 => ("f64", "0.0f64"),
            _ => ("i64", "0i64"),
        };
    }
    for (_, val) in arms {
        let vt = val.trim();
        if vt == "true" || vt == "false" {
            return ("bool", "false");
        }
        if vt.ends_with("u8") {
            return ("u8", "0u8");
        }
        if vt.ends_with("u32") {
            return ("u32", "0u32");
        }
        if vt.ends_with("u64") {
            return ("u64", "0u64");
        }
        if vt.ends_with("f32") {
            return ("f32", "0.0f32");
        }
        if vt.ends_with("f64") || vt.contains('.') {
            return ("f64", "0.0f64");
        }
    }
    ("i64", "0i64")
}

/// Lowers Rust `match expr { pat => val, ... }` expressions (including `|` or-patterns,
/// `lo..=hi` / `lo..hi` range patterns, `_` wildcards, and `b'x'` byte literals)
/// into Stage-2-compatible `if / else if / else` blocks.
/// Formats a range bound or step literal as `usize` when it is pure ASCII digits.
fn fmt_rust_usize_bound(s: &str) -> String {
    let t = s.trim();
    if !t.is_empty() && t.chars().all(|c| c.is_ascii_digit()) {
        format!("{t}usize")
    } else {
        t.to_string()
    }
}

/// Lowers Rust `for var in (lo..hi).rev() { ... }` and
/// `for var in (lo..[=]hi).step_by(step) { ... }` into overflow-safe Phase `while` loops.
fn lower_rust_range_loops(body: &str) -> String {
    let mut out = String::with_capacity(body.len());
    let mut pos = 0usize;
    while let Some(rel) = body[pos..].find("for ") {
        let abs = pos + rel;
        let prev_ok = abs == 0
            || !body[..abs]
                .chars()
                .next_back()
                .map(|c| c.is_ascii_alphanumeric() || c == '_')
                .unwrap_or(false);
        if !prev_ok {
            out.push_str(&body[pos..abs + 4]);
            pos = abs + 4;
            continue;
        }
        let Some(brace_rel) = body[abs..].find('{') else {
            out.push_str(&body[pos..]);
            return out;
        };
        let brace_abs = abs + brace_rel;
        let header = body[abs + 4..brace_abs].trim();
        let Some(in_pos) = header.find(" in ") else {
            out.push_str(&body[pos..abs + 4]);
            pos = abs + 4;
            continue;
        };
        let var_raw = header[..in_pos].trim();
        let iter_raw = header[in_pos + 4..].trim();
        let var_name = if var_raw == "_" { "__mig_i" } else { var_raw };
        let var_ok = !var_name.is_empty()
            && var_name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        if !var_ok {
            out.push_str(&body[pos..abs + 4]);
            pos = abs + 4;
            continue;
        }

        // Match `(lo..[=]hi).rev()` or `(lo..[=]hi).step_by(step)`
        let parsed: Option<(String, String, bool, Option<String>)> = if let Some(range_part) =
            iter_raw.strip_suffix(".rev()")
        {
            let inner = range_part
                .trim()
                .strip_prefix('(')
                .and_then(|x| x.strip_suffix(')'))
                .map(|x| x.trim());
            if let Some(r) = inner {
                if let Some((lo, hi)) = r.split_once("..=") {
                    Some((lo.trim().to_string(), hi.trim().to_string(), true, None))
                } else if let Some((lo, hi)) = r.split_once("..") {
                    Some((lo.trim().to_string(), hi.trim().to_string(), false, None))
                } else {
                    None
                }
            } else {
                None
            }
        } else if let Some(sb_pos) = iter_raw.rfind(".step_by(") {
            if iter_raw.ends_with(')') {
                let range_part = iter_raw[..sb_pos].trim();
                let step_raw = iter_raw[sb_pos + 9..iter_raw.len() - 1].trim();
                let inner = range_part
                    .strip_prefix('(')
                    .and_then(|x| x.strip_suffix(')'))
                    .map(|x| x.trim());
                if let Some(r) = inner {
                    if !step_raw.is_empty() {
                        if let Some((lo, hi)) = r.split_once("..=") {
                            Some((
                                lo.trim().to_string(),
                                hi.trim().to_string(),
                                true,
                                Some(step_raw.to_string()),
                            ))
                        } else if let Some((lo, hi)) = r.split_once("..") {
                            Some((
                                lo.trim().to_string(),
                                hi.trim().to_string(),
                                false,
                                Some(step_raw.to_string()),
                            ))
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };

        let Some((lo_raw, hi_raw, inclusive, step_opt)) = parsed else {
            out.push_str(&body[pos..abs + 4]);
            pos = abs + 4;
            continue;
        };
        let Some(end_brace) = find_matching_delim(body, brace_abs, '{', '}') else {
            out.push_str(&body[pos..abs + 4]);
            pos = abs + 4;
            continue;
        };
        let inner_body = lower_rust_range_loops(&body[brace_abs + 1..end_brace]);
        let lo = fmt_rust_usize_bound(&lo_raw);
        let hi = fmt_rust_usize_bound(&hi_raw);
        out.push_str(&body[pos..abs]);
        if let Some(step_raw) = step_opt {
            let step = fmt_rust_usize_bound(&step_raw);
            let cmp = if inclusive { "<=" } else { "<" };
            out.push_str(&format!(
                "let mut {var_name}: usize = {lo};\nwhile {var_name} {cmp} {hi} {{\n{}\n{var_name} += {step};\n}}",
                inner_body.trim()
            ));
        } else if inclusive {
            out.push_str(&format!(
                "let mut {var_name}: usize = ({hi}) + 1usize;\nwhile {var_name} > {lo} {{\n{var_name} -= 1usize;\n{}\n}}",
                inner_body.trim()
            ));
        } else {
            out.push_str(&format!(
                "let mut {var_name}: usize = {hi};\nwhile {var_name} > {lo} {{\n{var_name} -= 1usize;\n{}\n}}",
                inner_body.trim()
            ));
        }
        pos = end_brace + 1;
    }
    out.push_str(&body[pos..]);
    out
}

fn lower_rust_match_exprs(body: &str, ret_ty: &MType) -> String {
    let mut s = replace_rust_byte_literals(body);
    let mut counter = 0usize;
    loop {
        let mut found: Option<(usize, usize, String, String, Option<(String, Option<String>)>, bool)> = None;
        let bytes = s.as_bytes();
        let mut i = 0usize;
        while i + 6 < bytes.len() {
            if !s.is_char_boundary(i) {
                i += 1;
                continue;
            }
            let rem = &s[i..];
            let word_ok = i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_');
            if word_ok
                && rem.starts_with("match")
                && rem.as_bytes().get(5).is_some_and(|c| c.is_ascii_whitespace())
            {
                // Find opening '{' after scrutinee
                if let Some(lb_rel) = rem[5..].find('{') {
                    let scrut = rem[5..5 + lb_rel].trim();
                    if !scrut.is_empty() && !scrut.contains('\n') && !scrut.contains(';') {
                        let lb = i + 5 + lb_rel;
                        if let Some(rb) = find_matching_delim(&s, lb, '{', '}') {
                            let line_start = s[..i].rfind('\n').map(|p| p + 1).unwrap_or(0);
                            let prefix = s[line_start..i].trim();
                            let after_rb = s[rb + 1..].trim_start();
                            let semi_extra = if after_rb.starts_with(';') {
                                (s[rb + 1..].len() - after_rb.len()) + 1
                            } else {
                                0
                            };
                            let end_pos = rb + 1 + semi_extra;
                            if let Some(rest_let) = prefix.strip_prefix("let ") {
                                let r2 = rest_let.trim().strip_prefix("mut ").unwrap_or(rest_let.trim());
                                if let Some(lhs) = r2.strip_suffix('=').map(|x| x.trim()) {
                                    let (vn, vty) = if let Some((a, b)) = lhs.split_once(':') {
                                        (a.trim().to_string(), Some(b.trim().to_string()))
                                    } else {
                                        (lhs.to_string(), None)
                                    };
                                    found = Some((line_start, end_pos, scrut.to_string(), s[lb + 1..rb].to_string(), Some((vn, vty)), false));
                                    break;
                                }
                            } else if prefix == "return" || prefix.is_empty() {
                                found = Some((line_start, end_pos, scrut.to_string(), s[lb + 1..rb].to_string(), None, prefix == "return"));
                                break;
                            }
                        }
                    }
                }
            }
            i += 1;
        }
        let Some((start_pos, end_pos, scrut, arms_raw, let_target, _is_ret)) = found else {
            break;
        };
        let parts = split_top_level_commas(&arms_raw);
        let mut arms: Vec<(String, String)> = Vec::new();
        for part in parts {
            let pt = part.trim();
            if pt.is_empty() {
                continue;
            }
            if let Some((pat, val)) = pt.split_once("=>") {
                arms.push((pat.trim().to_string(), val.trim().trim_end_matches(';').trim().to_string()));
            }
        }
        if arms.is_empty() {
            break;
        }
        let tmp = format!("__mig_m_{counter}");
        counter += 1;
        let mut lines = Vec::new();
        lines.push(format!("let {tmp} = {scrut}"));
        let is_assign = let_target.is_some();
        if let Some((ref vn, ref vty_opt)) = let_target {
            let (def_ty, def_val) = infer_rust_match_default(&arms, ret_ty, true);
            let ty_str = vty_opt.as_deref().unwrap_or(def_ty);
            lines.push(format!("let mut {vn}: {ty_str} = {def_val}"));
        }
        let mut cond_arms: Vec<(String, String)> = Vec::new();
        let mut default_val: Option<String> = None;
        for (pat, val) in arms {
            if pat == "_" {
                default_val = Some(val);
            } else {
                cond_arms.push((pat, val));
            }
        }
        for (idx, (pat, val)) in cond_arms.iter().enumerate() {
            let mut conds = Vec::new();
            for alt in pat.split('|') {
                let a = alt.trim();
                if let Some((lo, hi)) = a.split_once("..=") {
                    conds.push(format!("({tmp} >= {} && {tmp} <= {})", lo.trim(), hi.trim()));
                } else if let Some((lo, hi)) = a.split_once("..") {
                    conds.push(format!("({tmp} >= {} && {tmp} < {})", lo.trim(), hi.trim()));
                } else {
                    conds.push(format!("({tmp} == {a})"));
                }
            }
            let cond = conds.join(" || ");
            let kw = if idx == 0 { "if" } else { "} else if" };
            lines.push(format!("{kw} {cond} {{"));
            if let Some((ref vn, _)) = let_target {
                lines.push(format!("{vn} = {val}"));
            } else {
                lines.push(format!("return {val}"));
            }
        }
        if let Some(dval) = default_val {
            if cond_arms.is_empty() {
                lines.push("if true {".to_string());
            } else {
                lines.push("} else {".to_string());
            }
            if let Some((ref vn, _)) = let_target {
                lines.push(format!("{vn} = {dval}"));
            } else {
                lines.push(format!("return {dval}"));
            }
            lines.push("}".to_string());
        } else if !cond_arms.is_empty() {
            lines.push("}".to_string());
        }
        let replacement = lines.join("\n");
        let _ = is_assign;
        s.replace_range(start_pos..end_pos, &replacement);
    }
    s
}

fn try_lower_rust_chars_zip_filter_count(
    raw_body: &str,
    params: &[(String, MType)],
    ret_ty: &MType,
) -> Option<(String, Vec<String>)> {
    let opt_inner = match ret_ty {
        MType::Struct(n) => n.strip_prefix("Option_")?,
        _ => return None,
    };
    if opt_inner != "usize" {
        return None;
    }
    let body = raw_body.trim();
    // Optional leading length-equality guard: `if a.len() != b.len() { return None; }`
    let (guard_pair, rest) = if let Some(after_if) = body.strip_prefix("if ") {
        if let Some(lb) = after_if.find('{') {
            if let Some(rb) = find_matching_delim(after_if, lb, '{', '}') {
                let cond = after_if[..lb].trim();
                let arm = after_if[lb + 1..rb].trim().trim_end_matches(';').trim();
                if arm == "return None" {
                    let (lhs, rhs) = cond.split_once("!=")?;
                    let a = lhs.trim().strip_suffix(".len()")?.trim();
                    let b = rhs.trim().strip_suffix(".len()")?.trim();
                    let a_ok = params.iter().any(|(pn, pt)| pn == a && matches!(pt, MType::Struct(s) if s == "str"));
                    let b_ok = params.iter().any(|(pn, pt)| pn == b && matches!(pt, MType::Struct(s) if s == "str"));
                    if a_ok && b_ok {
                        (Some((a.to_string(), b.to_string())), after_if[rb + 1..].trim())
                    } else {
                        return None;
                    }
                } else {
                    return None;
                }
            } else {
                return None;
            }
        } else {
            return None;
        }
    } else {
        (None, body)
    };
    let expr = rest
        .strip_prefix("Some(")
        .and_then(|x| x.trim_end_matches(';').trim().strip_suffix(')'))?
        .trim();
    let (s1_raw, after_chars1) = expr.split_once(".chars().zip(")?;
    let (s2_raw, after_zip) = after_chars1.split_once(".chars()).filter(|(")?;
    let (vars_raw, after_vars) = after_zip.split_once(")|")?;
    let pred_raw = after_vars.trim().strip_suffix(").count()")?.trim();
    let s1 = s1_raw.trim();
    let s2 = s2_raw.trim();
    if !params.iter().any(|(pn, pt)| pn == s1 && matches!(pt, MType::Struct(s) if s == "str"))
        || !params.iter().any(|(pn, pt)| pn == s2 && matches!(pt, MType::Struct(s) if s == "str"))
    {
        return None;
    }
    let (vx_raw, vy_raw) = vars_raw.split_once(',')?;
    let vx = vx_raw.trim();
    let vy = vy_raw.trim();
    if !is_py_ident(vx) || !is_py_ident(vy) || vx == vy {
        return None;
    }
    let op = ["!=", "==", "<=", ">=", "<", ">"]
        .into_iter()
        .find(|cand| pred_raw.contains(cand))?;
    let (pl, pr) = pred_raw.split_once(op)?;
    let pl = pl.trim();
    let pr = pr.trim();
    let (cmp_l, cmp_r) = if pl == vx && pr == vy {
        ("__mig_c1", "__mig_c2")
    } else if pl == vy && pr == vx {
        ("__mig_c2", "__mig_c1")
    } else {
        return None;
    };
    let mut lines = Vec::new();
    if let Some((ga, gb)) = guard_pair {
        lines.push(format!("  if {ga}.len() != {gb}.len() {{ return Option_usize::None }}"));
    }
    lines.push("  let mut __mig_p1: usize = 0usize".to_string());
    lines.push("  let mut __mig_p2: usize = 0usize".to_string());
    lines.push("  let mut __mig_cnt: usize = 0usize".to_string());
    lines.push(format!("  while __mig_p1 < {s1}.len() && __mig_p2 < {s2}.len() {{"));
    lines.push(format!("    let (__mig_c1, __mig_n1) = __mig_next_utf8({s1}, __mig_p1)"));
    lines.push(format!("    let (__mig_c2, __mig_n2) = __mig_next_utf8({s2}, __mig_p2)"));
    lines.push(format!("    if {cmp_l} {op} {cmp_r} {{ __mig_cnt += 1usize }}"));
    lines.push("    __mig_p1 = __mig_n1".to_string());
    lines.push("    __mig_p2 = __mig_n2".to_string());
    lines.push("  }".to_string());
    lines.push("  return Option_usize::Some(__mig_cnt)".to_string());
    Some((opt_inner.to_string(), lines))
}

fn parse_rust_fn_item(
    rem: &str,
    impl_type: Option<&str>,
    structs: &[MigratedStruct],
    known_structs: &BTreeSet<String>,
    impl_methods: &mut BTreeMap<(String, String), (bool, bool)>,
    fns: &mut Vec<MigratedFn>,
    rust_option_types: &mut BTreeSet<String>,
    needs_rust_utf8_iter: &mut bool,
) -> Option<usize> {
    let after_kw = rem
        .strip_prefix("pub fn ")
        .or_else(|| rem.strip_prefix("fn "))?;
    let kw_off = rem.len() - after_kw.len();
    let lp = after_kw.find('(')?;
    let rp = find_matching_delim(after_kw, lp, '(', ')')?;
    let raw_fname = after_kw[..lp].trim().to_string();
    let lb_skip = after_kw.get(rp + 1..).and_then(|s| s.find('{'));
    if raw_fname.contains('<') || raw_fname.contains('\'') {
        if let Some(rel_lb) = lb_skip {
            let abs_lb = rp + 1 + rel_lb;
            if let Some(abs_rb) = find_matching_delim(after_kw, abs_lb, '{', '}') {
                return Some(kw_off + abs_rb + 1);
            }
        }
        return Some(kw_off + rp + 1);
    }
    let params_raw = after_kw[lp + 1..rp].trim();
    let after_rp = &after_kw[rp + 1..];
    let lb = after_rp.find('{')?;
    let rb = find_matching_delim(after_rp, lb, '{', '}')?;
    let ret_part = after_rp[..lb].trim();
    let ret_ty = if let Some(r) = ret_part.strip_prefix("->") {
        let r_resolved = if r.trim() == "Self" {
            impl_type.unwrap_or("Self")
        } else {
            r.trim()
        };
        parse_rust_type(r_resolved, known_structs).unwrap_or(MType::Void)
    } else {
        MType::Void
    };

    if raw_fname != "main" {
        let mut params = Vec::new();
        let mut mut_params: Vec<(String, MType)> = Vec::new();
        let mut var_types = BTreeMap::new();
        let mut has_self = false;
        let mut is_mut_self = false;
        for p in params_raw.split(',') {
            let p = p.trim();
            if p.is_empty() {
                continue;
            }
            if let Some(ty_name) = impl_type {
                if p == "&mut self" {
                    has_self = true;
                    is_mut_self = true;
                    let sty = MType::Ref {
                        is_mut: true,
                        elem: Box::new(MType::Struct(ty_name.to_string())),
                    };
                    var_types.insert("self_ref".to_string(), sty.clone());
                    params.push(("self_ref".to_string(), sty));
                    continue;
                } else if p == "&self" {
                    has_self = true;
                    let sty = MType::Ref {
                        is_mut: false,
                        elem: Box::new(MType::Struct(ty_name.to_string())),
                    };
                    var_types.insert("self_ref".to_string(), sty.clone());
                    params.push(("self_ref".to_string(), sty));
                    continue;
                } else if p == "self" {
                    has_self = true;
                    let sty = MType::Struct(ty_name.to_string());
                    var_types.insert("self_ref".to_string(), sty.clone());
                    params.push(("self_ref".to_string(), sty));
                    continue;
                }
            }
            if let Some((pn, pt)) = p.split_once(':') {
                let raw_pn = pn.trim();
                let is_mut_param = raw_pn.starts_with("mut ");
                let pn = raw_pn.strip_prefix("mut ").unwrap_or(raw_pn).trim();
                if let Some(pty) = parse_rust_type(pt.trim(), known_structs) {
                    if is_mut_param {
                        mut_params.push((pn.to_string(), pty.clone()));
                    }
                    var_types.insert(pn.to_string(), pty.clone());
                    params.push((pn.to_string(), pty));
                }
            }
        }
        let fname = if let Some(ty_name) = impl_type {
            impl_methods.insert((ty_name.to_string(), raw_fname.clone()), (has_self, is_mut_self));
            format!("{ty_name}_{raw_fname}")
        } else {
            raw_fname
        };

        // Pre-lower struct literals in the whole body so multi-line `RingBuf { ... }` becomes `RingBuf(...)`.
        let raw_body_str = after_rp[lb + 1..rb].to_string();
        if let Some((opt_inner, iter_lines)) =
            try_lower_rust_chars_zip_filter_count(&raw_body_str, &params, &ret_ty)
        {
            rust_option_types.insert(opt_inner);
            *needs_rust_utf8_iter = true;
            fns.push(MigratedFn {
                name: fname,
                params,
                cpp_vec_params: BTreeSet::new(),
                ret: ret_ty,
                body_lines: iter_lines,
            });
            return Some(kw_off + rp + 1 + rb + 1);
        }
        let body_no_self = if has_self {
            replace_word(&raw_body_str, "self", "self_ref")
        } else {
            raw_body_str
        };
        let body_with_ctors = lower_rust_struct_literals(&body_no_self, structs);
        let body_with_ctors = lower_rust_match_exprs(&body_with_ctors, &ret_ty);
        let body_with_ctors = lower_rust_range_loops(&body_with_ctors);

        let mut body_lines = Vec::new();
        for line in body_with_ctors.lines() {
            let t = line.trim();
            if t.is_empty() {
                continue;
            }
            let cleaned = t.trim_end_matches(';');
            if let Some(rest_let) = cleaned.strip_prefix("let ") {
                let r2 = rest_let.trim().strip_prefix("mut ").unwrap_or(rest_let.trim());
                if let Some((lhs_l, rhs_l)) = r2.split_once('=') {
                    if let Some((vn, vt)) = lhs_l.split_once(':') {
                        if let Some(ty) = parse_rust_type(vt.trim(), known_structs) {
                            var_types.insert(vn.trim().to_string(), ty);
                        }
                    } else {
                        let vn = lhs_l.trim();
                        let rhs_t = rhs_l.trim();
                        if rust_expr_is_u64(rhs_l, &var_types) {
                            var_types.insert(vn.to_string(), MType::U64);
                        } else if let Some((ty_part, _)) = rhs_t.split_once("::") {
                            let ty_part = ty_part.trim();
                            if known_structs.contains(ty_part) {
                                var_types.insert(vn.to_string(), MType::Struct(ty_part.to_string()));
                            }
                        } else if let Some((ty_part, _)) = rhs_t.split_once('(') {
                            let ty_part = ty_part.trim();
                            if known_structs.contains(ty_part) {
                                var_types.insert(vn.to_string(), MType::Struct(ty_part.to_string()));
                            }
                        }
                    }
                }
            }
            if let Some(tuple_lines) = lower_rust_tuple_let(cleaned) {
                for tl in tuple_lines {
                    let translated = translate_rust_expr(&tl, &var_types);
                    body_lines.push(format!("  {translated}"));
                }
                continue;
            }
            if let Some(iter_lines) = lower_rust_iter_chain(cleaned, &var_types, &ret_ty) {
                body_lines.extend(iter_lines);
                continue;
            }
            let with_calls = rewrite_rust_impl_calls(cleaned, &var_types, impl_methods);
            let lowered_stmt = lower_rust_stmt(&with_calls);
            let translated = translate_rust_expr(&lowered_stmt, &var_types);
            body_lines.push(format!("  {translated}"));
        }
        if !mut_params.is_empty() {
            let mut preamble = Vec::with_capacity(mut_params.len() + body_lines.len());
            for (mp, mty) in mut_params {
                preamble.push(format!("  let mut {mp}: {} = {mp}", mty.to_phase()));
            }
            preamble.extend(body_lines);
            body_lines = preamble;
        }
        fns.push(MigratedFn {
            name: fname,
            params,
            cpp_vec_params: BTreeSet::new(),
            ret: ret_ty,
            body_lines,
        });
    }
    Some(kw_off + rp + 1 + rb + 1)
}

fn parse_rust_module(src: &str) -> Result<MigratedModule, String> {
    let clean = strip_c_like_comments(src);
    let mut structs = Vec::new();
    let mut known_structs = BTreeSet::new();
    let mut impl_methods: BTreeMap<(String, String), (bool, bool)> = BTreeMap::new();
    let mut fns = Vec::new();
    let mut rust_option_types = BTreeSet::new();
    let mut needs_rust_utf8_iter = false;

    let mut pos = 0usize;
    let bytes = clean.as_bytes();
    while pos < bytes.len() {
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }
        let rem = &clean[pos..];
        if rem.starts_with("#[") {
            if let Some(rb) = find_matching_delim(rem, 1, '[', ']') {
                pos += rb + 1;
                continue;
            }
        }
        if rem.starts_with("pub struct ") || rem.starts_with("struct ") {
            let after_kw = rem
                .strip_prefix("pub struct ")
                .or_else(|| rem.strip_prefix("struct "))
                .unwrap();
            let semi = after_kw.find(';');
            let lb_opt = after_kw.find('{');
            if let Some(sp) = semi {
                if lb_opt.is_none_or(|lb| sp < lb) {
                    let offset = rem.len() - after_kw.len();
                    pos += offset + sp + 1;
                    continue;
                }
            }
            if let Some(lb) = lb_opt {
                if let Some(rb) = find_matching_delim(after_kw, lb, '{', '}') {
                    let sname = after_kw[..lb].trim().to_string();
                    if sname.contains('<') || sname.contains('\'') || sname.contains('(') || sname.contains(' ') {
                        let offset = rem.len() - after_kw.len();
                        pos += offset + rb + 1;
                        continue;
                    }
                    let mut fields = Vec::new();
                    for fraw in after_kw[lb + 1..rb].split(',') {
                        let fraw = fraw.trim().strip_prefix("pub ").unwrap_or(fraw.trim());
                        if let Some((fnm, fty_s)) = fraw.split_once(':') {
                            if let Some(ft) = parse_rust_type(fty_s.trim(), &known_structs) {
                                fields.push((fnm.trim().to_string(), ft));
                            }
                        }
                    }
                    known_structs.insert(sname.clone());
                    structs.push(MigratedStruct {
                        name: sname,
                        fields,
                    });
                    let offset = rem.len() - after_kw.len();
                    pos += offset + rb + 1;
                    continue;
                }
            }
        }
        if let Some(after_impl) = rem.strip_prefix("impl ").or_else(|| rem.strip_prefix("impl<")) {
            if let Some(lb) = after_impl.find('{') {
                if let Some(rb) = find_matching_delim(after_impl, lb, '{', '}') {
                    let impl_ty = after_impl[..lb].trim().to_string();
                    if rem.starts_with("impl<")
                        || impl_ty.contains(" for ")
                        || impl_ty.contains('<')
                        || impl_ty.contains('\'')
                        || impl_ty.contains(' ')
                    {
                        let offset = rem.len() - after_impl.len();
                        pos += offset + rb + 1;
                        continue;
                    }
                    let impl_body = &after_impl[lb + 1..rb];
                    let mut ip = 0usize;
                    while ip < impl_body.len() {
                        while ip < impl_body.len() && impl_body.as_bytes()[ip].is_ascii_whitespace() {
                            ip += 1;
                        }
                        if ip >= impl_body.len() {
                            break;
                        }
                        let irem = &impl_body[ip..];
                        if irem.starts_with("pub fn ") || irem.starts_with("fn ") {
                            if let Some(consumed) = parse_rust_fn_item(
                                irem,
                                Some(&impl_ty),
                                &structs,
                                &known_structs,
                                &mut impl_methods,
                                &mut fns,
                                &mut rust_option_types,
                                &mut needs_rust_utf8_iter,
                            ) {
                                ip += consumed;
                                continue;
                            }
                        }
                        if let Some(nl) = irem.find('\n') {
                            ip += nl + 1;
                        } else {
                            break;
                        }
                    }
                    let offset = rem.len() - after_impl.len();
                    pos += offset + rb + 1;
                    continue;
                }
            }
        }
        if rem.starts_with("pub fn ") || rem.starts_with("fn ") {
            if let Some(consumed) = parse_rust_fn_item(
                rem,
                None,
                &structs,
                &known_structs,
                &mut impl_methods,
                &mut fns,
                &mut rust_option_types,
                &mut needs_rust_utf8_iter,
            ) {
                pos += consumed;
                continue;
            }
        }
        if let Some(nl) = rem.find('\n') {
            pos += nl + 1;
        } else {
            break;
        }
    }

    if fns.is_empty() {
        return Err("no migratable Rust functions found".into());
    }
    Ok(MigratedModule {
        lang: SrcLang::Rust,
        structs,
        fns,
        py_consts: Vec::new(),
        needs_py_floordiv: false,
        needs_py_floormod: false,
        needs_py_ffloormod: false,
        needs_py_ipow: false,
        needs_py_fminmax: false,
        needs_py_id_i64: false,
        needs_py_str_helpers: false,
        needs_c_le_helpers: false,
        rust_option_types,
        needs_rust_utf8_iter,
    })
}

/// If `bytes[i]` starts a single-, double-, or triple-quoted Python literal,
/// returns the byte index immediately past the closing quote (or `bytes.len()` if unterminated).
fn skip_py_quote(bytes: &[u8], i: usize) -> Option<usize> {
    if i >= bytes.len() {
        return None;
    }
    let q = bytes[i];
    if q != b'\'' && q != b'"' {
        return None;
    }
    let is_triple = i + 2 < bytes.len() && bytes[i + 1] == q && bytes[i + 2] == q;
    let mut j = if is_triple { i + 3 } else { i + 1 };
    while j < bytes.len() {
        if bytes[j] == b'\\' {
            j = (j + 2).min(bytes.len());
            continue;
        }
        if is_triple {
            if j + 2 < bytes.len() && bytes[j] == q && bytes[j + 1] == q && bytes[j + 2] == q {
                return Some(j + 3);
            }
        } else if bytes[j] == q {
            return Some(j + 1);
        }
        j += 1;
    }
    Some(bytes.len())
}

/// Strips a trailing `#` comment outside Python string literals.
fn strip_py_inline_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(next) = skip_py_quote(bytes, i) {
            i = next;
            continue;
        }
        if bytes[i] == b'#' {
            return line[..i].trim_end();
        }
        i += 1;
    }
    line
}

/// Finds a top-level keyword (delimited by whitespace) outside parens/brackets and quoted literals.
fn find_top_level_kw(s: &str, kw: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let klen = kw.len();
    let mut depth = 0i32;
    let mut i = 0usize;
    while i + klen <= bytes.len() {
        if let Some(next) = skip_py_quote(bytes, i) {
            i = next;
            continue;
        }
        match bytes[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            _ if depth == 0 && s[i..].starts_with(kw) => {
                let before_ok = i == 0 || bytes[i - 1].is_ascii_whitespace() || bytes[i - 1] == b'(';
                let after_ok = i + klen == bytes.len()
                    || bytes[i + klen].is_ascii_whitespace()
                    || bytes[i + klen] == b')';
                if before_ok && after_ok {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Splits a top-level binary operator `op` outside parens/brackets and quoted literals (rightmost for left-assoc).
fn rfind_top_level_op(s: &str, op: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let olen = op.len();
    let mut depth = 0i32;
    let mut found = None;
    let mut i = 0usize;
    while i + olen <= bytes.len() {
        if let Some(next) = skip_py_quote(bytes, i) {
            i = next;
            continue;
        }
        match bytes[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            _ if depth == 0 && s[i..].starts_with(op) => {
                found = Some(i);
                i += olen;
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    found
}

fn find_top_level_py_membership(s: &str) -> Option<(usize, usize, bool)> {
    let bytes = s.as_bytes();
    let mut depth = 0i32;
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(next) = skip_py_quote(bytes, i) {
            i = next;
            continue;
        }
        match bytes[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            _ if depth == 0 => {
                let prev_ok = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
                if prev_ok && s[i..].starts_with("not")
                    && bytes.get(i + 3).is_some_and(|c| c.is_ascii_whitespace())
                {
                    let rest = &s[i + 3..];
                    let trimmed = rest.trim_start();
                    let ws = rest.len() - trimmed.len();
                    if trimmed.starts_with("in")
                        && trimmed.as_bytes().get(2).is_some_and(|c| c.is_ascii_whitespace() || *c == b'(' || *c == b'[' || *c == b'"' || *c == b'\'')
                    {
                        return Some((i, i + 3 + ws + 2, true));
                    }
                }
                if prev_ok && s[i..].starts_with("in")
                    && bytes.get(i + 2).is_some_and(|c| c.is_ascii_whitespace() || *c == b'(' || *c == b'[' || *c == b'"' || *c == b'\'')
                {
                    return Some((i, i + 2, false));
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn split_top_level_py_comparisons(s: &str) -> Vec<(String, String)> {
    // Returns pairs `(operand, op_after_operand)` where last entry has empty op.
    let bytes = s.as_bytes();
    let mut depth = 0i32;
    let mut out = Vec::new();
    let mut seg_start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(next) = skip_py_quote(bytes, i) {
            i = next;
            continue;
        }
        match bytes[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            _ if depth == 0 => {
                let op_opt = if s[i..].starts_with("<=") {
                    Some("<=")
                } else if s[i..].starts_with(">=") {
                    Some(">=")
                } else if s[i..].starts_with("==") {
                    Some("==")
                } else if s[i..].starts_with("!=") {
                    Some("!=")
                } else if bytes[i] == b'<'
                    && !s[i..].starts_with("<<")
                    && (i == 0 || bytes[i - 1] != b'<')
                {
                    Some("<")
                } else if bytes[i] == b'>'
                    && !s[i..].starts_with(">>")
                    && (i == 0 || bytes[i - 1] != b'>')
                {
                    Some(">")
                } else if s[i..].starts_with("is")
                    && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
                    && s.as_bytes().get(i + 2).is_some_and(|c| c.is_ascii_whitespace())
                {
                    let rest_ws = &s[i + 2..];
                    let trimmed_ws = rest_ws.trim_start();
                    let ws_len = rest_ws.len() - trimmed_ws.len();
                    if trimmed_ws.starts_with("not")
                        && trimmed_ws.as_bytes().get(3).is_some_and(|c| !c.is_ascii_alphanumeric() && *c != b'_')
                    {
                        out.push((s[seg_start..i].trim().to_string(), "!=".to_string()));
                        i += 2 + ws_len + 3;
                        seg_start = i;
                        continue;
                    }
                    out.push((s[seg_start..i].trim().to_string(), "==".to_string()));
                    i += 2;
                    seg_start = i;
                    continue;
                } else {
                    None
                };
                if let Some(op) = op_opt {
                    out.push((s[seg_start..i].trim().to_string(), op.to_string()));
                    i += op.len();
                    seg_start = i;
                    continue;
                }
            }
            _ => {}
        }
        i += 1;
    }
    out.push((s[seg_start..].trim().to_string(), String::new()));
    out
}

fn rfind_top_level_add_sub(s: &str) -> Option<(usize, char)> {
    let bytes = s.as_bytes();
    let mut depth = 0i32;
    let mut found = None;
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(next) = skip_py_quote(bytes, i) {
            i = next;
            continue;
        }
        match bytes[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            b'+' | b'-' if depth == 0 => {
                // Skip unary sign at start or immediately following another operator / keyword,
                // or exponent sign like `1e-5` / `1E+5`.
                let prev_nonws = bytes[..i]
                    .iter()
                    .rposition(|b| !b.is_ascii_whitespace())
                    .map(|p| (p, bytes[p]));
                let is_unary = match prev_nonws {
                    None => true,
                    Some((p, ch)) => {
                        if matches!(
                            ch,
                            b'+' | b'-' | b'*' | b'/' | b'%' | b'(' | b'[' | b',' | b'=' | b'<'
                                | b'>' | b'!' | b'&' | b'|' | b'^' | b':' | b'~'
                        ) {
                            true
                        } else if (ch == b'e' || ch == b'E') && p > 0 && bytes[p - 1].is_ascii_digit() {
                            true
                        } else {
                            // Check trailing keyword like `not -x`, `or -x`, `and -x`
                            let before = s[..=p].trim_end();
                            ["and", "or", "not", "if", "else", "return"]
                                .iter()
                                .any(|kw| {
                                    before.ends_with(kw)
                                        && (before.len() == kw.len()
                                            || !before.as_bytes()[before.len() - kw.len() - 1]
                                                .is_ascii_alphanumeric())
                                })
                        }
                    }
                };
                if !is_unary {
                    found = Some((i, bytes[i] as char));
                }
            }
            _ => {}
        }
        i += 1;
    }
    found
}

fn rfind_top_level_mul_op(s: &str) -> Option<(usize, &'static str)> {
    let bytes = s.as_bytes();
    let mut depth = 0i32;
    let mut found = None;
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(next) = skip_py_quote(bytes, i) {
            i = next;
            continue;
        }
        match bytes[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            _ if depth == 0 => {
                if s[i..].starts_with("//") {
                    found = Some((i, "//"));
                    i += 2;
                    continue;
                } else if s[i..].starts_with("**") {
                    i += 2;
                    continue;
                } else if bytes[i] == b'*' {
                    found = Some((i, "*"));
                } else if bytes[i] == b'/' {
                    found = Some((i, "/"));
                } else if bytes[i] == b'%' {
                    found = Some((i, "%"));
                }
            }
            _ => {}
        }
        i += 1;
    }
    found
}

fn find_top_level_pow(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut depth = 0i32;
    let mut i = 0usize;
    while i + 1 < bytes.len() {
        if let Some(next) = skip_py_quote(bytes, i) {
            i = next;
            continue;
        }
        match bytes[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            b'*' if depth == 0 && bytes[i + 1] == b'*' => return Some(i),
            _ => {}
        }
        i += 1;
    }
    None
}

/// Converts a single-character Python string literal (`' '`, `'\n'`, `'"'`) to a Phase `u8` char cast.
fn py_single_char_as_u8(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.len() >= 3 && t.starts_with('\'') && t.ends_with('\'') {
        let inner = &t[1..t.len() - 1];
        let is_one = (inner.len() == 1 && !inner.starts_with('\\'))
            || (inner.len() == 2 && inner.starts_with('\\'));
        if is_one {
            return Some(format!("('{inner}' as u8)"));
        }
    }
    if t == "\"\\\"\""
        || (t.len() == 3 && t.starts_with('"') && t.ends_with('"') && !t[1..2].starts_with('\\'))
    {
        let inner = if t == "\"\\\"\"" { "\"" } else { &t[1..2] };
        let ch = if inner == "'" { "\\'" } else { inner };
        return Some(format!("('{ch}' as u8)"));
    }
    None
}

/// Returns true if `expr` refers to a byte variable or indexing a `&[u8]` slice parameter.
fn is_py_byte_operand(expr: &str, byte_slice_vars: &BTreeSet<String>, byte_vars: &BTreeSet<String>) -> bool {
    let t = expr.trim();
    if byte_vars.contains(t) {
        return true;
    }
    if let Some((base, rest)) = t.split_once('[') {
        if rest.ends_with(']') && byte_slice_vars.contains(base.trim()) {
            return true;
        }
    }
    false
}

/// Rewrites comparisons between `&[u8]` byte values and single-char literals to `('c' as u8)`.
fn rewrite_py_byte_char_cmps(
    lhs: &str,
    op: &str,
    rhs: &str,
    byte_slice_vars: &BTreeSet<String>,
    byte_vars: &BTreeSet<String>,
) -> (String, String) {
    if !matches!(op, "==" | "!=" | "<" | "<=" | ">" | ">=") {
        return (lhs.to_string(), rhs.to_string());
    }
    if is_py_byte_operand(lhs, byte_slice_vars, byte_vars) {
        if let Some(u8_lit) = py_single_char_as_u8(rhs) {
            return (lhs.to_string(), u8_lit);
        }
    }
    if is_py_byte_operand(rhs, byte_slice_vars, byte_vars) {
        if let Some(u8_lit) = py_single_char_as_u8(lhs) {
            return (u8_lit, rhs.to_string());
        }
    }
    (lhs.to_string(), rhs.to_string())
}

/// Returns true when `s` looks like a numeric floating-point literal (not `foo.len`).
fn looks_like_float_lit(s: &str) -> bool {
    let t = s.trim();
    let t = t.strip_prefix('-').unwrap_or(t);
    let mut saw_dot = false;
    let mut saw_digit = false;
    for b in t.bytes() {
        if b.is_ascii_digit() {
            saw_digit = true;
        } else if b == b'.' && !saw_dot {
            saw_dot = true;
        } else {
            return false;
        }
    }
    saw_dot && saw_digit
}

fn normalize_py_single_quoted_strings(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let prev_is_ident = i > 0
            && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
        if !prev_is_ident {
            let mut prefix_len = 0usize;
            let mut is_raw = false;
            let mut is_fstr = false;
            let mut is_bytes = false;
            let mut is_unicode = false;
            let mut k = i;
            while k < bytes.len() && k - i < 2 {
                match bytes[k] {
                    b'r' | b'R' if !is_raw => { is_raw = true; k += 1; }
                    b'f' | b'F' if !is_fstr && !is_bytes && !is_unicode => { is_fstr = true; k += 1; }
                    b'b' | b'B' if !is_bytes && !is_fstr && !is_unicode => { is_bytes = true; k += 1; }
                    b'u' | b'U' if !is_unicode && !is_raw && !is_fstr && !is_bytes => { is_unicode = true; k += 1; }
                    _ => break,
                }
            }
            if k > i && k < bytes.len() && (bytes[k] == b'\'' || bytes[k] == b'"') {
                prefix_len = k - i;
            }
            if prefix_len > 0 && !is_bytes {
                let q = bytes[k];
                let is_triple = (q == b'\'' && src[k..].starts_with("'''"))
                    || (q == b'"' && src[k..].starts_with("\"\"\""));
                if !is_triple {
                    if let Some(end) = skip_py_quote(bytes, k) {
                        let inner = &src[k + 1..end - 1];
                        out.push('"');
                        if is_raw {
                            for ch in inner.chars() {
                                if ch == '\\' {
                                    out.push_str("\\\\");
                                } else if ch == '"' {
                                    out.push_str("\\\"");
                                } else {
                                    out.push(ch);
                                }
                            }
                        } else {
                            let mut chars = inner.chars().peekable();
                            while let Some(ch) = chars.next() {
                                if ch == '\\' {
                                    if let Some(&nx) = chars.peek() {
                                        if q == b'\'' && nx == '\'' {
                                            chars.next();
                                            out.push('\'');
                                            continue;
                                        }
                                    }
                                    out.push('\\');
                                    if let Some(nx) = chars.next() {
                                        out.push(nx);
                                    }
                                } else if ch == '"' {
                                    out.push_str("\\\"");
                                } else {
                                    out.push(ch);
                                }
                            }
                        }
                        out.push('"');
                        i = end;
                        continue;
                    }
                }
            }
        }
        let b = bytes[i];
        // Python raw strings: r'...', R'...', r"...", R"..." -> escaped Phase "..."
        if (b == b'r' || b == b'R')
            && i + 1 < bytes.len()
            && (bytes[i + 1] == b'\'' || bytes[i + 1] == b'"')
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
        {
            let q = bytes[i + 1];
            let is_triple = i + 3 < bytes.len() && bytes[i + 2] == q && bytes[i + 3] == q;
            if !is_triple {
                if let Some(end) = skip_py_quote(bytes, i + 1) {
                    let inner = &src[i + 2..end - 1];
                    out.push('"');
                    for ch in inner.chars() {
                        if ch == '\\' {
                            out.push_str("\\\\");
                        } else if ch == '"' {
                            out.push_str("\\\"");
                        } else {
                            out.push(ch);
                        }
                    }
                    out.push('"');
                    i = end;
                    continue;
                }
            }
        }
        if b == b'"' {
            if let Some(end) = skip_py_quote(bytes, i) {
                out.push_str(&src[i..end]);
                i = end;
                continue;
            }
        }
        if b == b'\'' && !src[i..].starts_with("'''") {
            let prev_is_b = i > 0 && bytes[i - 1] == b'b'
                && (i == 1 || !(bytes[i - 2].is_ascii_alphanumeric() || bytes[i - 2] == b'_'));
            if let Some(end) = skip_py_quote(bytes, i) {
                let inner = &src[i + 1..end - 1];
                let is_single_char = inner.chars().count() == 1
                    || (inner.len() == 2 && inner.starts_with('\\'));
                if !prev_is_b && !is_single_char {
                    out.push('"');
                    let mut chars = inner.chars().peekable();
                    while let Some(ch) = chars.next() {
                        if ch == '\\' {
                            if let Some(&nx) = chars.peek() {
                                if nx == '\'' {
                                    chars.next();
                                    out.push('\'');
                                    continue;
                                }
                            }
                            out.push('\\');
                            if let Some(nx) = chars.next() {
                                out.push(nx);
                            }
                        } else if ch == '"' {
                            out.push_str("\\\"");
                        } else {
                            out.push(ch);
                        }
                    }
                    out.push('"');
                    i = end;
                    continue;
                }
                out.push_str(&src[i..end]);
                i = end;
                continue;
            }
        }
        let ch = src[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn translate_py_expr(expr: &str, helpers: &mut PyHelpersNeeded) -> String {
    let empty = BTreeSet::new();
    translate_py_expr_ctx(expr, helpers, &empty, &empty)
}

fn py_expr_looks_float(expr: &str) -> bool {
    let t = expr.trim();
    if t.contains('.') || t.contains("as f64") || t.contains("__py_ffloormod(")
        || t.contains("__py_fmin(") || t.contains("__py_fmax(")
    {
        return true;
    }
    if t.starts_with('(') && t.ends_with(')') && t.contains('/') && !t.contains("as i64") {
        return true;
    }
    false
}

fn translate_py_expr_ctx(
    expr: &str,
    helpers: &mut PyHelpersNeeded,
    byte_slice_vars: &BTreeSet<String>,
    byte_vars: &BTreeSet<String>,
) -> String {
    translate_py_expr_full(expr, helpers, byte_slice_vars, byte_vars, &BTreeSet::new(), false)
}

fn escape_py_phase_kw(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' || b == b'\'' {
            if let Some(end) = skip_py_quote(bytes, i) {
                out.push_str(&s[i..end]);
                i = end;
                continue;
            }
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let word = &s[start..i];
            if word == "match" {
                out.push_str("match_");
            } else {
                out.push_str(word);
            }
            continue;
        }
        let ch = s[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn find_top_level_py_in(s: &str) -> Option<(usize, usize, bool)> {
    // Returns (lhs_end, rhs_start, is_negated) for `lhs in rhs` or `lhs not in rhs`.
    let bytes = s.as_bytes();
    let mut depth = 0i32;
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(next) = skip_py_quote(bytes, i) {
            i = next;
            continue;
        }
        match bytes[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            _ if depth == 0 => {
                let prev_ok = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
                if prev_ok && s[i..].starts_with("not") {
                    if let Some(&after_not) = bytes.get(i + 3) {
                        if after_not.is_ascii_whitespace() {
                            let rest = &s[i + 3..];
                            let trimmed = rest.trim_start();
                            let ws = rest.len() - trimmed.len();
                            if trimmed.starts_with("in")
                                && trimmed.as_bytes().get(2).is_some_and(|c| c.is_ascii_whitespace() || *c == b'(' || *c == b'[')
                            {
                                return Some((i, i + 3 + ws + 2, true));
                            }
                        }
                    }
                }
                if prev_ok && s[i..].starts_with("in") {
                    if bytes.get(i + 2).is_some_and(|c| c.is_ascii_whitespace() || *c == b'(' || *c == b'[') {
                        return Some((i, i + 2, false));
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn translate_py_expr_full(
    expr: &str,
    helpers: &mut PyHelpersNeeded,
    byte_slice_vars: &BTreeSet<String>,
    byte_vars: &BTreeSet<String>,
    int_vars: &BTreeSet<String>,
    float_ctx: bool,
) -> String {
    let mut s = normalize_py_single_quoted_strings(expr.trim());
    if s.is_empty() {
        return s;
    }

    // Strip matching outer parens and translate recursively (preserving tuple commas)
    if s.starts_with('(') && s.ends_with(')') {
        if find_matching_delim(&s, 0, '(', ')') == Some(s.len() - 1) {
            let raw_inner = &s[1..s.len() - 1];
            let parts = split_top_level_commas(raw_inner);
            if parts.len() >= 2 {
                let elems: Vec<String> = parts
                    .into_iter()
                    .map(|p| translate_py_expr_full(p, helpers, byte_slice_vars, byte_vars, int_vars, float_ctx))
                    .collect();
                return format!("({})", elems.join(", "));
            }
            let inner = translate_py_expr_full(raw_inner, helpers, byte_slice_vars, byte_vars, int_vars, float_ctx);
            return format!("({inner})");
        }
    }
    // 1. Python inline ternary: `<t_val> if <cond> else <f_val>`
    if let Some(if_pos) = find_top_level_kw(&s, "if") {
        let rest_after_if = &s[if_pos + 2..];
        if let Some(else_rel) = find_top_level_kw(rest_after_if, "else") {
            let t_val = translate_py_expr_full(s[..if_pos].trim(), helpers, byte_slice_vars, byte_vars, int_vars, float_ctx);
            let cond = translate_py_expr_full(rest_after_if[..else_rel].trim(), helpers, byte_slice_vars, byte_vars, int_vars, float_ctx);
            let f_val = translate_py_expr_full(rest_after_if[else_rel + 4..].trim(), helpers, byte_slice_vars, byte_vars, int_vars, float_ctx);
            return format!("(if {cond} {{ {t_val} }} else {{ {f_val} }})");
        }
    }
    // 2. Boolean `or` (lowest binary precedence)
    if let Some(pos) = find_top_level_kw(&s, "or") {
        let lhs = translate_py_expr_full(s[..pos].trim(), helpers, byte_slice_vars, byte_vars, int_vars, float_ctx);
        let rhs = translate_py_expr_full(s[pos + 2..].trim(), helpers, byte_slice_vars, byte_vars, int_vars, float_ctx);
        return format!("({lhs} || {rhs})");
    }
    // 3. Boolean `and`
    if let Some(pos) = find_top_level_kw(&s, "and") {
        let lhs = translate_py_expr_full(s[..pos].trim(), helpers, byte_slice_vars, byte_vars, int_vars, float_ctx);
        let rhs = translate_py_expr_full(s[pos + 3..].trim(), helpers, byte_slice_vars, byte_vars, int_vars, float_ctx);
        return format!("({lhs} && {rhs})");
    }
    // 4. Unary `not`
    if let Some(rest) = s.strip_prefix("not") {
        if rest.starts_with(char::is_whitespace) || rest.starts_with('(') {
            return format!("!({})", translate_py_expr_full(rest.trim(), helpers, byte_slice_vars, byte_vars, int_vars, float_ctx));
        }
    }
    // 4b. Membership `x in (a, b, ...)` / `x not in (a, b, ...)`
    if let Some((lhs_end, rhs_start, negated)) = find_top_level_py_in(&s) {
        let lhs_raw = s[..lhs_end].trim();
        let rhs_raw = s[rhs_start..].trim();
        if !lhs_raw.is_empty() && (rhs_raw.starts_with('(') && rhs_raw.ends_with(')') && find_matching_delim(rhs_raw, 0, '(', ')') == Some(rhs_raw.len() - 1)) {
            let inner = &rhs_raw[1..rhs_raw.len() - 1];
            let items = split_top_level_commas(inner);
            if !items.is_empty() {
                let lhs = translate_py_expr_full(lhs_raw, helpers, byte_slice_vars, byte_vars, int_vars, float_ctx);
                let clauses: Vec<String> = items
                    .into_iter()
                    .filter(|it| !it.trim().is_empty())
                    .map(|it| {
                        let rhs = translate_py_expr_full(it, helpers, byte_slice_vars, byte_vars, int_vars, float_ctx);
                        format!("({lhs} == {rhs})")
                    })
                    .collect();
                if !clauses.is_empty() {
                    let joined = clauses.join(" || ");
                    return if negated { format!("!({joined})") } else { format!("({joined})") };
                }
            }
        }
    }
    // 4c. Substring / container membership `lhs in rhs` -> `rhs.contains(lhs)` (non-tuple rhs)
    if let Some((lhs_end, rhs_start, negated)) = find_top_level_py_membership(&s) {
        let lhs_raw = s[..lhs_end].trim();
        let rhs_raw = s[rhs_start..].trim();
        let is_tuple_lit = rhs_raw.starts_with('(')
            && rhs_raw.ends_with(')')
            && find_matching_delim(rhs_raw, 0, '(', ')') == Some(rhs_raw.len() - 1);
        let is_for_clause = lhs_raw == "for"
            || lhs_raw.starts_with("for ")
            || lhs_raw.contains(" for ")
            || rhs_raw.ends_with(')');
        if !lhs_raw.is_empty() && !rhs_raw.is_empty() && !is_tuple_lit && !is_for_clause {
            let lhs = translate_py_expr_full(lhs_raw, helpers, byte_slice_vars, byte_vars, int_vars, float_ctx);
            let rhs = translate_py_expr_full(rhs_raw, helpers, byte_slice_vars, byte_vars, int_vars, float_ctx);
            return if negated {
                format!("!({rhs}.contains({lhs}))")
            } else {
                format!("{rhs}.contains({lhs})")
            };
        }
    }
    // 5. Comparisons (including Python chained comparisons `0 < x < 10` -> `((0 < x) && (x < 10))`)
    let cmp_parts = split_top_level_py_comparisons(&s);
    if cmp_parts.len() >= 2 {
        let mut clauses = Vec::new();
        for w in 0..cmp_parts.len() - 1 {
            let lhs_raw = translate_py_expr_full(&cmp_parts[w].0, helpers, byte_slice_vars, byte_vars, int_vars, float_ctx);
            let op = &cmp_parts[w].1;
            let rhs_raw = translate_py_expr_full(&cmp_parts[w + 1].0, helpers, byte_slice_vars, byte_vars, int_vars, float_ctx);
            let (lhs, rhs) = rewrite_py_byte_char_cmps(&lhs_raw, op, &rhs_raw, byte_slice_vars, byte_vars);
            clauses.push(format!("({lhs} {op} {rhs})"));
        }
        return if clauses.len() == 1 {
            clauses.into_iter().next().unwrap()
        } else {
            format!("({})", clauses.join(" && "))
        };
    }
    // 6. Bitwise `|`, `^`, `&`, shifts `<<`, `>>`
    for op in ["|", "^", "&", "<<", ">>"] {
        if let Some(pos) = rfind_top_level_op(&s, op) {
            let lhs = translate_py_expr_full(s[..pos].trim(), helpers, byte_slice_vars, byte_vars, int_vars, float_ctx);
            let rhs = translate_py_expr_full(s[pos + op.len()..].trim(), helpers, byte_slice_vars, byte_vars, int_vars, float_ctx);
            return format!("({lhs} {op} {rhs})");
        }
    }
    // 7. Additive `+`, `-` (strictly LOWER precedence than `*`, `/`, `//`, `%` -> fixes `a + b // c`!)
    if let Some((pos, op)) = rfind_top_level_add_sub(&s) {
        let lhs_raw = s[..pos].trim();
        let rhs_raw = s[pos + 1..].trim();
        let mut lhs = translate_py_expr_full(lhs_raw, helpers, byte_slice_vars, byte_vars, int_vars, float_ctx);
        let mut rhs = translate_py_expr_full(rhs_raw, helpers, byte_slice_vars, byte_vars, int_vars, float_ctx);
        let lf = py_expr_looks_float(&lhs) || (float_ctx && !int_vars.contains(&lhs));
        let rf = py_expr_looks_float(&rhs) || (float_ctx && !int_vars.contains(&rhs));
        if lf && int_vars.contains(&rhs) {
            rhs = format!("({rhs} as f64)");
        } else if rf && int_vars.contains(&lhs) {
            lhs = format!("({lhs} as f64)");
        }
        return format!("({lhs} {op} {rhs})");
    }
    // 8. Multiplicative `*`, `/`, `//`, `%` (left-associative equal precedence)
    if let Some((pos, op)) = rfind_top_level_mul_op(&s) {
        let mut lhs = translate_py_expr_full(s[..pos].trim(), helpers, byte_slice_vars, byte_vars, int_vars, float_ctx);
        let mut rhs = translate_py_expr_full(s[pos + op.len()..].trim(), helpers, byte_slice_vars, byte_vars, int_vars, float_ctx);
        return match op {
            "//" => {
                helpers.floordiv = true;
                format!("__py_floordiv({lhs}, {rhs})")
            }
            "%" => {
                let is_float_mod = py_expr_looks_float(&lhs) || py_expr_looks_float(&rhs)
                    || (float_ctx && !int_vars.contains(&lhs) && !rhs.chars().all(|c| c.is_ascii_digit()));
                if is_float_mod {
                    helpers.ffloormod = true;
                    if int_vars.contains(&lhs) { lhs = format!("({lhs} as f64)"); }
                    if int_vars.contains(&rhs) { rhs = format!("({rhs} as f64)"); }
                    format!("__py_ffloormod({lhs}, {rhs})")
                } else {
                    helpers.floormod = true;
                    format!("__py_floormod({lhs}, {rhs})")
                }
            }
            _ => {
                let lf = py_expr_looks_float(&lhs) || (float_ctx && !int_vars.contains(&lhs));
                let rf = py_expr_looks_float(&rhs) || (float_ctx && !int_vars.contains(&rhs));
                if lf && int_vars.contains(&rhs) {
                    rhs = format!("({rhs} as f64)");
                } else if rf && int_vars.contains(&lhs) {
                    lhs = format!("({lhs} as f64)");
                }
                format!("({lhs} {op} {rhs})")
            }
        };
    }
    // 9. Unary `-` / `+` (lower precedence than `**` in Python: `-a ** 2` == `-(a ** 2)`)
    if let Some(rest) = s.strip_prefix('-') {
        let r = rest.trim();
        if !r.is_empty() && !r.chars().all(|c| c.is_ascii_digit() || c == '.') {
            return format!("-({})", translate_py_expr_full(r, helpers, byte_slice_vars, byte_vars, int_vars, float_ctx));
        }
    }
    // 10. Exponentiation `**` (right-associative)
    if let Some(pos) = find_top_level_pow(&s) {
        let lhs = translate_py_expr_full(s[..pos].trim(), helpers, byte_slice_vars, byte_vars, int_vars, float_ctx);
        let rhs = translate_py_expr_full(s[pos + 2..].trim(), helpers, byte_slice_vars, byte_vars, int_vars, float_ctx);
        let is_float = lhs.contains('.') || rhs.contains('.') || lhs.contains("as f64") || rhs.contains("as f64");
        return if is_float {
            format!("pow({lhs}, {rhs})")
        } else {
            helpers.ipow = true;
            format!("__py_ipow({lhs}, {rhs})")
        };
    }

    // Rewrite parenthesized sub-expressions, function call arguments (e.g. `abs(a + b // d)`),
    // and subscript expressions (`xs[a + b // 2]`), skipping string literals.
    let mut scan = 0usize;
    let mut in_str = false;
    let mut in_chr = false;
    while scan < s.len() {
        let b = s.as_bytes()[scan];
        if in_str {
            if b == b'\\' {
                scan += 2;
                continue;
            }
            if b == b'"' {
                in_str = false;
            }
            scan += 1;
            continue;
        }
        if in_chr {
            if b == b'\\' {
                scan += 2;
                continue;
            }
            if b == b'\'' {
                in_chr = false;
            }
            scan += 1;
            continue;
        }
        if b == b'"' {
            in_str = true;
            scan += 1;
            continue;
        }
        if b == b'\'' {
            in_chr = true;
            scan += 1;
            continue;
        }
        if b == b'(' {
            if let Some(rp) = find_matching_delim(&s, scan, '(', ')') {
                let inner = &s[scan + 1..rp];
                let prev_is_id = scan > 0
                    && (s.as_bytes()[scan - 1].is_ascii_alphanumeric()
                        || s.as_bytes()[scan - 1] == b'_');
                let repl = if prev_is_id {
                    if inner.trim().is_empty() {
                        "()".to_string()
                    } else {
                        let args: Vec<String> = split_top_level_commas(inner)
                            .into_iter()
                            .map(|arg| translate_py_expr_full(arg, helpers, byte_slice_vars, byte_vars, int_vars, float_ctx))
                            .collect();
                        format!("({})", args.join(", "))
                    }
                } else {
                    format!("({})", translate_py_expr_full(inner, helpers, byte_slice_vars, byte_vars, int_vars, float_ctx))
                };
                s.replace_range(scan..=rp, &repl);
                scan += repl.len();
                continue;
            }
        } else if b == b'[' {
            if let Some(rb) = find_matching_delim(&s, scan, '[', ']') {
                let inner = &s[scan + 1..rb];
                if !inner.trim().is_empty() {
                    let prev_is_id = scan > 0
                        && (s.as_bytes()[scan - 1].is_ascii_alphanumeric()
                            || s.as_bytes()[scan - 1] == b'_'
                            || s.as_bytes()[scan - 1] == b')'
                            || s.as_bytes()[scan - 1] == b']');
                    let mut colon_pos: Vec<usize> = Vec::new();
                    if prev_is_id {
                        let mut d = 0i32;
                        let ib = inner.as_bytes();
                        let mut ci = 0usize;
                        while ci < ib.len() {
                            if let Some(nx) = skip_py_quote(ib, ci) {
                                ci = nx;
                                continue;
                            }
                            match ib[ci] {
                                b'(' | b'[' | b'{' => d += 1,
                                b')' | b']' | b'}' => d -= 1,
                                b':' if d == 0 => colon_pos.push(ci),
                                _ => {}
                            }
                            ci += 1;
                        }
                    }
                    let repl = if colon_pos.len() == 1 {
                        let cp = colon_pos[0];
                        let lo_raw = inner[..cp].trim();
                        let hi_raw = inner[cp + 1..].trim();
                        let mut base_start = scan;
                        while base_start > 0
                            && (s.as_bytes()[base_start - 1].is_ascii_alphanumeric()
                                || s.as_bytes()[base_start - 1] == b'_'
                                || s.as_bytes()[base_start - 1] == b'.')
                        {
                            base_start -= 1;
                        }
                        let base_name = &s[base_start..scan];
                        let lo_ph = if lo_raw.is_empty() {
                            "0usize".to_string()
                        } else {
                            let t = translate_py_expr_full(lo_raw, helpers, byte_slice_vars, byte_vars, int_vars, float_ctx);
                            if t.ends_with("usize") || t.ends_with("as usize)") { t } else { format!("({t} as usize)") }
                        };
                        let hi_ph = if hi_raw.is_empty() {
                            if !base_name.is_empty() { format!("{base_name}.len") } else { "0usize".to_string() }
                        } else {
                            let t = translate_py_expr_full(hi_raw, helpers, byte_slice_vars, byte_vars, int_vars, float_ctx);
                            if t.ends_with("usize") || t.ends_with("as usize)") { t } else { format!("({t} as usize)") }
                        };
                        format!("[{lo_ph}..{hi_ph}]")
                    } else {
                        let parts: Vec<String> = split_top_level_commas(inner)
                            .into_iter()
                            .map(|part| translate_py_expr_full(part, helpers, byte_slice_vars, byte_vars, int_vars, float_ctx))
                            .collect();
                        format!("[{}]", parts.join(", "))
                    };
                    s.replace_range(scan..=rb, &repl);
                    scan += repl.len();
                    continue;
                }
            }
        }
        scan += 1;
    }

    s = s.replace("math.", "");
    s = replace_word(&s, "True", "true");
    s = replace_word(&s, "False", "false");
    s = replace_word(&s, "and", "&&");
    s = replace_word(&s, "or", "||");
    s = replace_word(&s, "not", "!");
    // `len(xs)` -> `(xs.len as i64)`
    while let Some(pos) = s.find("len(") {
        let lp = pos + 3;
        if let Some(rp) = find_matching_delim(&s, lp, '(', ')') {
            let arg = s[lp + 1..rp].trim().to_string();
            s.replace_range(pos..=rp, &format!("({arg}.len as i64)"));
        } else {
            break;
        }
    }
    // Zero-arg Python string methods: `<expr>.strip()/.lstrip()/.rstrip()/.lower()/.upper()` -> self-contained pure-Phase helpers
    loop {
        let mut changed = false;
        for (py_meth, ph_fn) in [
            (".strip()", "__py_trim"),
            (".lstrip()", "__py_lstrip"),
            (".rstrip()", "__py_rstrip"),
            (".lower()", "__py_lower"),
            (".upper()", "__py_upper"),
        ] {
            if let Some(pos) = s.find(py_meth) {
                let mut start = pos;
                let sb = s.as_bytes();
                if start > 0 && sb[start - 1] == b')' {
                    let mut depth = 0i32;
                    let mut k = start;
                    while k > 0 {
                        k -= 1;
                        if sb[k] == b')' { depth += 1; }
                        else if sb[k] == b'(' {
                            depth -= 1;
                            if depth == 0 {
                                start = k;
                                while start > 0 && (sb[start - 1].is_ascii_alphanumeric() || sb[start - 1] == b'_' || sb[start - 1] == b'.') {
                                    start -= 1;
                                }
                                break;
                            }
                        }
                    }
                } else {
                    while start > 0 && (sb[start - 1].is_ascii_alphanumeric() || sb[start - 1] == b'_' || sb[start - 1] == b'.') {
                        start -= 1;
                    }
                }
                if start < pos {
                    let recv = s[start..pos].trim().to_string();
                    s.replace_range(start..pos + py_meth.len(), &format!("{ph_fn}({recv})"));
                    helpers.str_helpers = true;
                    changed = true;
                    break;
                }
            }
        }
        if !changed {
            break;
        }
    }
    // `min(a, b[, c, ...])` / `max(a, b[, c, ...])` -> nested `__py_fmin` / `__py_fmax`
    for (py_fn, ph_fn) in [("min(", "__py_fmin"), ("max(", "__py_fmax")] {
        let mut search_from = 0usize;
        while let Some(rel) = s[search_from..].find(py_fn) {
            let pos = search_from + rel;
            let prev_ok = pos == 0
                || !(s.as_bytes()[pos - 1].is_ascii_alphanumeric()
                    || s.as_bytes()[pos - 1] == b'_');
            if !prev_ok {
                search_from = pos + py_fn.len();
                continue;
            }
            let lp = pos + py_fn.len() - 1;
            if let Some(rp) = find_matching_delim(&s, lp, '(', ')') {
                let inner = &s[lp + 1..rp];
                let args = split_top_level_commas(inner);
                if args.len() >= 2 {
                    helpers.fminmax = true;
                    let mut acc = translate_py_expr_full(args[0], helpers, byte_slice_vars, byte_vars, int_vars, float_ctx);
                    for arg in &args[1..] {
                        let a = translate_py_expr_full(arg, helpers, byte_slice_vars, byte_vars, int_vars, float_ctx);
                        acc = format!("{ph_fn}({acc}, {a})");
                    }
                    s.replace_range(pos..=rp, &acc);
                    search_from = pos + acc.len();
                    continue;
                }
            }
            search_from = pos + py_fn.len();
        }
    }
    // `float(x)` -> `(x as f64)`, `int(x)` -> `(x as i64)`
    for (py_cast, ph_ty) in [("float(", "f64"), ("int(", "i64")] {
        while let Some(pos) = s.find(py_cast) {
            let prev_ok = pos == 0
                || !(s.as_bytes()[pos - 1].is_ascii_alphanumeric()
                    || s.as_bytes()[pos - 1] == b'_');
            if !prev_ok {
                break;
            }
            let lp = pos + py_cast.len() - 1;
            if let Some(rp) = find_matching_delim(&s, lp, '(', ')') {
                let arg = translate_py_expr_full(s[lp + 1..rp].trim(), helpers, byte_slice_vars, byte_vars, int_vars, float_ctx);
                s.replace_range(pos..=rp, &format!("({arg} as {ph_ty})"));
            } else {
                break;
            }
        }
    }
    normalize_py_string_literals(&s)
}

/// Convert Python single-quoted multi-char strings (`'abc'`) and raw strings
/// (`r'...'` / `r"..."`) into double-quoted Phase string literals.
fn normalize_py_string_literals(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len() + 8);
    let mut i = 0;
    while i < bytes.len() {
        let is_raw = (bytes[i] == b'r' || bytes[i] == b'R')
            && i + 1 < bytes.len()
            && (bytes[i + 1] == b'\'' || bytes[i + 1] == b'"')
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'));
        if is_raw {
            let q = bytes[i + 1];
            let start = i + 2;
            let mut j = start;
            while j < bytes.len() && bytes[j] != q {
                j += 1;
            }
            if j < bytes.len() {
                let inner = &src[start..j];
                out.push('"');
                for ch in inner.chars() {
                    match ch {
                        '\\' => out.push_str("\\\\"),
                        '"' => out.push_str("\\\""),
                        _ => out.push(ch),
                    }
                }
                out.push('"');
                i = j + 1;
                continue;
            }
        }
        if bytes[i] == b'"' {
            out.push('"');
            i += 1;
            let mut esc = false;
            while i < bytes.len() {
                let b = bytes[i];
                out.push(b as char);
                i += 1;
                if esc {
                    esc = false;
                } else if b == b'\\' {
                    esc = true;
                } else if b == b'"' {
                    break;
                }
            }
            continue;
        }
        if bytes[i] == b'\'' {
            let start = i + 1;
            let mut j = start;
            let mut esc = false;
            while j < bytes.len() {
                let b = bytes[j];
                if esc {
                    esc = false;
                } else if b == b'\\' {
                    esc = true;
                } else if b == b'\'' {
                    break;
                }
                j += 1;
            }
            if j < bytes.len() {
                let inner = &src[start..j];
                let is_single_char = (inner.chars().count() == 1 && !inner.starts_with('\\'))
                    || (inner.len() == 2 && inner.starts_with('\\'));
                if is_single_char {
                    out.push('\'');
                    out.push_str(inner);
                    out.push('\'');
                } else {
                    out.push('"');
                    let mut chars = inner.chars().peekable();
                    while let Some(ch) = chars.next() {
                        if ch == '\\' {
                            if let Some(&next) = chars.peek() {
                                if next == '\'' {
                                    chars.next();
                                    out.push('\'');
                                    continue;
                                }
                            }
                            out.push('\\');
                            if let Some(next) = chars.next() {
                                out.push(next);
                            }
                        } else if ch == '"' {
                            out.push_str("\\\"");
                        } else {
                            out.push(ch);
                        }
                    }
                    out.push('"');
                }
                i = j + 1;
                continue;
            }
        }
        let ch = src[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Lowers Python `sum|any|all|min|max(expr for var in seq [if cond])` into a Stage-2-compatible
/// index loop targeting `acc_name` (declaring `acc_name` with the matching type if `declare`).
fn try_lower_py_genexpr_reduction(
    rhs: &str,
    acc_name: &str,
    declare: bool,
    pad: &str,
    helpers: &mut PyHelpersNeeded,
    byte_slice_vars: &BTreeSet<String>,
    byte_vars: &mut BTreeSet<String>,
) -> Option<(&'static str, Vec<String>)> {
    let t = rhs.trim();
    let (kind, rest) = if let Some(r) = t.strip_prefix("sum(") {
        ("sum", r)
    } else if let Some(r) = t.strip_prefix("any(") {
        ("any", r)
    } else if let Some(r) = t.strip_prefix("all(") {
        ("all", r)
    } else if let Some(r) = t.strip_prefix("min(") {
        ("min", r)
    } else if let Some(r) = t.strip_prefix("max(") {
        ("max", r)
    } else {
        return None;
    };
    let inner = rest.strip_suffix(')')?;
    if find_matching_delim(t, 3, '(', ')') != Some(t.len() - 1) {
        return None;
    }
    let inner = inner.trim();
    // Unwrap optional extra parens around generator expression
    let gen_expr = if inner.starts_with('(')
        && find_matching_delim(inner, 0, '(', ')') == Some(inner.len() - 1)
    {
        inner[1..inner.len() - 1].trim()
    } else {
        inner
    };
    let (expr_raw, after_for) = gen_expr.split_once(" for ")?;
    let (var_raw, after_in) = after_for.trim().split_once(" in ")?;
    let var = var_raw.trim();
    if var.is_empty() || !var.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return None;
    }
    let (seq_raw, cond_opt) = if let Some((s_part, c_part)) = after_in.trim().split_once(" if ") {
        (s_part.trim(), Some(c_part.trim()))
    } else {
        (after_in.trim(), None)
    };
    if seq_raw.is_empty() {
        return None;
    }
    let seq_ph = translate_py_expr_ctx(seq_raw, helpers, byte_slice_vars, byte_vars);
    let mut local_bv = byte_vars.clone();
    if byte_slice_vars.contains(seq_raw) {
        local_bv.insert(var.to_string());
    }
    let expr_ph = translate_py_expr_ctx(expr_raw.trim(), helpers, byte_slice_vars, &local_bv);
    let mut lines = Vec::new();
    if declare {
        match kind {
            "sum" | "min" | "max" => lines.push(format!("{pad}let mut {acc_name}: i64 = 0i64")),
            "any" => lines.push(format!("{pad}let mut {acc_name}: bool = false")),
            _ => lines.push(format!("{pad}let mut {acc_name}: bool = true")),
        }
    } else {
        match kind {
            "sum" | "min" | "max" => lines.push(format!("{pad}{acc_name} = 0i64")),
            "any" => lines.push(format!("{pad}{acc_name} = false")),
            _ => lines.push(format!("{pad}{acc_name} = true")),
        }
    }
    if kind == "min" || kind == "max" {
        lines.push(format!("{pad}let mut __mig_has: bool = false"));
    }
    lines.push(format!("{pad}for __mig_i in 0usize..{seq_ph}.len {{"));
    if var != "_" {
        lines.push(format!("{pad}  let {var} = {seq_ph}[__mig_i]"));
    }
    let body_pad = if cond_opt.is_some() {
        let cond_ph = translate_py_expr_ctx(cond_opt.unwrap(), helpers, byte_slice_vars, &local_bv);
        lines.push(format!("{pad}  if {cond_ph} {{"));
        format!("{pad}    ")
    } else {
        format!("{pad}  ")
    };
    match kind {
        "sum" => lines.push(format!("{body_pad}{acc_name} += {expr_ph}")),
        "min" | "max" => {
            let cmp = if kind == "min" { "<" } else { ">" };
            lines.push(format!("{body_pad}let __mig_val: i64 = {expr_ph}"));
            lines.push(format!("{body_pad}if !__mig_has || __mig_val {cmp} {acc_name} {{"));
            lines.push(format!("{body_pad}  {acc_name} = __mig_val"));
            lines.push(format!("{body_pad}  __mig_has = true"));
            lines.push(format!("{body_pad}}}"));
        }
        "any" => {
            lines.push(format!("{body_pad}if {expr_ph} {{"));
            lines.push(format!("{body_pad}  {acc_name} = true"));
            lines.push(format!("{body_pad}  break"));
            lines.push(format!("{body_pad}}}"));
        }
        _ => {
            lines.push(format!("{body_pad}if !({expr_ph}) {{"));
            lines.push(format!("{body_pad}  {acc_name} = false"));
            lines.push(format!("{body_pad}  break"));
            lines.push(format!("{body_pad}}}"));
        }
    }
    if cond_opt.is_some() {
        lines.push(format!("{pad}  }}"));
    }
    lines.push(format!("{pad}}}"));
    Some((kind, lines))
}

#[derive(Debug, Clone)]
struct PyRawParam {
    name: String,
    annot: Option<String>,
    default: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PyOptKind {
    NoneInt,
    NoneCallback,
}

#[derive(Debug, Clone)]
struct PyFnSig {
    raw_params: Vec<PyRawParam>,
    params: Vec<(String, MType)>,
    insert_len_param: Option<(String, String)>, // (slice_param, len_param)
    opt_params: BTreeMap<String, PyOptKind>,    // orig_name -> kind
    int_params: BTreeSet<String>,
    slice_params: BTreeSet<String>,
    ret_ty: MType,
    is_seq_int: bool,
}

fn py_delim_balance(s: &str) -> i32 {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut depth = 0i32;
    while i < bytes.len() {
        if let Some(next) = skip_py_quote(bytes, i) {
            i = next;
            continue;
        }
        match bytes[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            _ => {}
        }
        i += 1;
    }
    depth
}

fn is_py_ident(s: &str) -> bool {
    !s.is_empty()
        && s.chars().enumerate().all(|(i, c)| {
            c == '_' || c.is_ascii_alphabetic() || (i > 0 && c.is_ascii_digit())
        })
}

fn py_line_has_call(lines: &[(usize, String)], name: &str) -> bool {
    let needle = format!("{name}(");
    lines.iter().any(|(_, c)| {
        let mut from = 0usize;
        while let Some(rel) = c[from..].find(&needle) {
            let pos = from + rel;
            let prev_ok = pos == 0
                || !(c.as_bytes()[pos - 1].is_ascii_alphanumeric()
                    || c.as_bytes()[pos - 1] == b'_');
            if prev_ok {
                return true;
            }
            from = pos + needle.len();
        }
        false
    })
}

fn py_line_has_index(lines: &[(usize, String)], name: &str) -> bool {
    let needle = format!("{name}[");
    lines.iter().any(|(_, c)| {
        let mut from = 0usize;
        while let Some(rel) = c[from..].find(&needle) {
            let pos = from + rel;
            let prev_ok = pos == 0
                || !(c.as_bytes()[pos - 1].is_ascii_alphanumeric()
                    || c.as_bytes()[pos - 1] == b'_');
            if prev_ok {
                return true;
            }
            from = pos + needle.len();
        }
        false
    })
}

fn py_line_has_dyn_list(lines: &[(usize, String)], name: &str) -> bool {
    let n1 = format!("{name}.insert(");
    let n2 = format!("{name}.append(");
    let n3 = format!("{name}.pop(");
    lines.iter().any(|(_, c)| c.contains(&n1) || c.contains(&n2) || c.contains(&n3))
}

fn py_line_has_index_write(lines: &[(usize, String)], name: &str) -> bool {
    let needle = format!("{name}[");
    lines.iter().any(|(_, c)| {
        if let Some((lhs, rhs)) = c.split_once('=') {
            if rhs.starts_with('=') || lhs.ends_with(['!', '<', '>']) {
                return false;
            }
            return lhs.contains(&needle);
        }
        false
    })
}

fn py_body_has_value_return(lines: &[(usize, String)]) -> bool {
    lines.iter().any(|(_, c)| {
        c.strip_prefix("return")
            .is_some_and(|r| r.starts_with(char::is_whitespace) || r.starts_with('('))
    })
}

fn py_line_has_is_none(lines: &[(usize, String)], name: &str) -> bool {
    let p1 = format!("{name} is None");
    let p2 = format!("{name} is not None");
    lines.iter().any(|(_, c)| c.contains(&p1) || c.contains(&p2))
}

fn split_py_assign(code: &str) -> Option<(&str, &str)> {
    let bytes = code.as_bytes();
    let mut i = 0usize;
    let mut depth = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' || b == b'\'' {
            if let Some(end) = skip_py_quote(bytes, i) {
                i = end;
                continue;
            }
            return None;
        }
        match b {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            b'=' if depth == 0 => {
                let prev = if i > 0 { bytes[i - 1] } else { 0 };
                let next = if i + 1 < bytes.len() { bytes[i + 1] } else { 0 };
                if next == b'=' || matches!(prev, b'!' | b'<' | b'>' | b':' | b'+' | b'-' | b'*' | b'/' | b'%' | b'&' | b'|' | b'^') {
                    i += 1;
                    continue;
                }
                let lhs = code[..i].trim();
                let rhs = code[i + 1..].trim();
                if lhs.is_empty() || rhs.is_empty() {
                    return None;
                }
                if lhs.contains('(') || lhs.contains(')') || lhs.contains('"') || lhs.contains('\'') {
                    return None;
                }
                return Some((lhs, rhs));
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn split_py_inline_suite(code: &str) -> Option<(&str, &str)> {
    let is_hdr = code.starts_with("if ")
        || code.starts_with("elif ")
        || code.starts_with("else:")
        || code.starts_with("while ")
        || code.starts_with("for ");
    if !is_hdr {
        return None;
    }
    let bytes = code.as_bytes();
    let mut i = 0usize;
    let mut depth = 0i32;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\'' || b == b'"' {
            i = skip_py_quote(bytes, i).unwrap_or(i + 1);
            continue;
        }
        match b {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            b':' if depth == 0 => {
                let tail = code[i + 1..].trim();
                if tail.is_empty() {
                    return None;
                }
                return Some((code[..=i].trim(), tail));
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn parse_py_param_list(params_raw: &str) -> Vec<PyRawParam> {
    let mut out = Vec::new();
    if params_raw.trim().is_empty() {
        return out;
    }
    for raw in split_top_level_commas(params_raw) {
        let p = raw.trim();
        if p.is_empty() || p == "*" || p == "/" || p.starts_with('*') {
            continue;
        }
        let (head, default) = if let Some((l, r)) = p.split_once('=') {
            if !r.starts_with('=') {
                (l.trim(), Some(r.trim().to_string()))
            } else {
                (p, None)
            }
        } else {
            (p, None)
        };
        let (name, annot) = if let Some((n, t)) = head.split_once(':') {
            (n.trim().to_string(), Some(t.trim().to_string()))
        } else {
            (head.to_string(), None)
        };
        if is_py_ident(&name) {
            out.push(PyRawParam { name, annot, default });
        }
    }
    out
}

fn infer_py_fn_sig(
    raw_params: &[PyRawParam],
    raw_body: &[(usize, String)],
    has_ret_annot: bool,
    annot_ret: &MType,
    known_structs: &BTreeSet<String>,
    py_consts: &[(String, MType, String)],
) -> PyFnSig {
    let has_float_lit = raw_body.iter().any(|(_, c)| {
        let b = c.as_bytes();
        (1..b.len().saturating_sub(1))
            .any(|i| b[i] == b'.' && b[i - 1].is_ascii_digit() && b[i + 1].is_ascii_digit())
    });
    let has_char_cmp = raw_body.iter().any(|(_, c)| {
        c.contains("== '") || c.contains("!= '") || c.contains("== \"") || c.contains("!= \"")
    });
    let has_for_in_param = raw_params.iter().any(|p| {
        let needle = format!(" in {}:", p.name);
        raw_body.iter().any(|(_, c)| c.starts_with("for ") && c.contains(&needle))
    });
    let uses_int_const = !has_float_lit && py_consts.iter().any(|(cname, cty, _)| {
        *cty == MType::I64
            && raw_body.iter().any(|(_, c)| {
                c.split(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '_'))
                    .any(|tok| tok == cname)
            })
    });
    let uses_seq_int = uses_int_const || raw_body.iter().any(|(_, c)| {
        c.contains("//")
            || c.contains("len(")
            || c.contains(".insert(")
            || c.contains(".append(")
            || c.contains(".pop(")
            || c.contains(" is None")
            || c.contains(">>")
            || c.contains("<<")
            || (!has_float_lit && c.contains('%'))
    }) || (has_char_cmp && has_for_in_param && !has_float_lit);
    let all_untyped = raw_params.iter().all(|p| p.annot.is_none());
    let is_seq_int = all_untyped && uses_seq_int;

    let mut params = Vec::new();
    let mut insert_len_param = None;
    let mut opt_params = BTreeMap::new();
    let mut int_params = BTreeSet::new();
    let mut slice_params = BTreeSet::new();

    for p in raw_params {
        if let Some(ref ann) = p.annot {
            let pty = parse_python_type(ann, known_structs).unwrap_or(MType::F64);
            if pty == MType::I64 {
                int_params.insert(p.name.clone());
            } else if matches!(pty, MType::Slice { .. }) {
                slice_params.insert(p.name.clone());
            }
            params.push((p.name.clone(), pty));
            continue;
        }
        let is_str_param = raw_body.iter().any(|(_, c)| {
            c.contains(&format!("{}.strip(", p.name))
                || c.contains(&format!("{}.lstrip(", p.name))
                || c.contains(&format!("{}.rstrip(", p.name))
                || c.contains(&format!("{}.lower(", p.name))
                || c.contains(&format!("{}.upper(", p.name))
        });
        if is_str_param {
            slice_params.insert(p.name.clone());
            params.push((
                p.name.clone(),
                MType::Slice {
                    is_mut: false,
                    elem: Box::new(MType::U8),
                },
            ));
            continue;
        }
        if !is_seq_int {
            params.push((p.name.clone(), MType::F64));
            continue;
        }
        // Optional `= None` parameter: callback vs optional `i64` bound.
        if p.default.as_deref() == Some("None") {
            if py_line_has_call(raw_body, &p.name) {
                opt_params.insert(p.name.clone(), PyOptKind::NoneCallback);
                params.push((format!("has_{}", p.name), MType::Bool));
                params.push((
                    p.name.clone(),
                    MType::FnPtr(vec![MType::I64], Box::new(MType::I64)),
                ));
                continue;
            }
            if py_line_has_is_none(raw_body, &p.name) {
                opt_params.insert(p.name.clone(), PyOptKind::NoneInt);
                int_params.insert(p.name.clone());
                params.push((format!("has_{}", p.name), MType::Bool));
                params.push((p.name.clone(), MType::I64));
                continue;
            }
        }
        // Sequence parameter inferred from indexing, dynamic list methods, or `for ch in s:` char loop.
        let calls_dyn = py_line_has_dyn_list(raw_body, &p.name);
        let calls_wr = calls_dyn || py_line_has_index_write(raw_body, &p.name);
        let has_idx = py_line_has_index(raw_body, &p.name);
        let in_needle = format!(" in {}:", p.name);
        let is_char_iter = has_char_cmp
            && raw_body
                .iter()
                .any(|(_, c)| c.starts_with("for ") && c.contains(&in_needle));
        if is_char_iter && !calls_dyn && !has_idx {
            slice_params.insert(p.name.clone());
            params.push((
                p.name.clone(),
                MType::Slice {
                    is_mut: false,
                    elem: Box::new(MType::U8),
                },
            ));
            continue;
        }
        if calls_dyn || has_idx {
            slice_params.insert(p.name.clone());
            params.push((
                p.name.clone(),
                MType::Slice {
                    is_mut: calls_wr,
                    elem: Box::new(MType::I64),
                },
            ));
            if calls_dyn && insert_len_param.is_none() {
                let len_name = format!("__mig_len_{}", p.name);
                insert_len_param = Some((p.name.clone(), len_name.clone()));
                params.push((len_name, MType::Usize));
            }
            continue;
        }
        int_params.insert(p.name.clone());
        params.push((p.name.clone(), MType::I64));
    }

    let ret_ty = if has_ret_annot {
        annot_ret.clone()
    } else if insert_len_param.is_some() {
        if py_body_has_value_return(raw_body) {
            MType::Tuple(vec![MType::I64, MType::Usize])
        } else {
            MType::Usize
        }
    } else if is_seq_int {
        if py_body_has_value_return(raw_body) {
            let rets: Vec<&str> = raw_body
                .iter()
                .filter_map(|(_, c)| c.trim().strip_prefix("return "))
                .map(|r| r.trim())
                .collect();
            let all_bool_cmp = !rets.is_empty()
                && rets.iter().all(|r| {
                    (r.contains(" == ")
                        || r.contains(" != ")
                        || r.contains(" <= ")
                        || r.contains(" >= ")
                        || r.contains(" < ")
                        || r.contains(" > "))
                        && !r.contains(" if ")
                });
            if all_bool_cmp {
                MType::Bool
            } else {
                MType::I64
            }
        } else {
            MType::Void
        }
    } else if raw_body.iter().any(|(_, c)| {
        let t = c.trim();
        t.starts_with("return ")
            && (t.contains(".strip()")
                || t.contains(".lstrip()")
                || t.contains(".rstrip()")
                || t.contains(".lower()")
                || t.contains(".upper()"))
    }) {
        MType::Struct("tensor<u8>[0]".into())
    } else {
        MType::F64
    };

    PyFnSig {
        raw_params: raw_params.to_vec(),
        params,
        insert_len_param,
        opt_params,
        int_params,
        slice_params,
        ret_ty,
        is_seq_int,
    }
}

fn lower_py_cond_truthiness(
    cond: &str,
    int_vars: &BTreeSet<String>,
    slice_params: &BTreeSet<String>,
    insert_len_param: Option<&(String, String)>,
) -> String {
    let t = cond.trim();
    if t.is_empty() {
        return String::new();
    }
    let stripped = strip_outer_parens(t);
    if let Some((idx, op)) = split_top_level_logical_py(stripped) {
        let lhs = lower_py_cond_truthiness(&stripped[..idx], int_vars, slice_params, insert_len_param);
        let rhs = lower_py_cond_truthiness(&stripped[idx + op.len()..], int_vars, slice_params, insert_len_param);
        let wrap = |side: String| -> String {
            if op == "and"
                && split_top_level_logical_py(&side).is_some_and(|(_, child)| child == "or")
            {
                format!("({side})")
            } else {
                side
            }
        };
        return format!("{} {op} {}", wrap(lhs), wrap(rhs));
    }
    if is_py_ident(stripped) {
        if let Some((sl, ln)) = insert_len_param {
            if stripped == sl {
                return format!("({ln} > 0usize)");
            }
        }
        if slice_params.contains(stripped) {
            return format!("({stripped}.len > 0usize)");
        }
        if int_vars.contains(stripped) {
            return format!("({stripped} != 0i64)");
        }
    }
    t.to_string()
}

fn split_top_level_logical_py(s: &str) -> Option<(usize, &'static str)> {
    if let Some(p) = find_top_level_kw(s, "or") {
        return Some((p, "or"));
    }
    if let Some(p) = find_top_level_kw(s, "and") {
        return Some((p, "and"));
    }
    None
}

fn find_top_level_str(s: &str, needle: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut depth = 0usize;
    let mut in_quote: Option<u8> = None;
    let mut esc = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_quote {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == q {
                in_quote = None;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' | b'\'' => in_quote = Some(b),
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            _ if depth == 0 && s[i..].starts_with(needle) => return Some(i),
            _ => {}
        }
        i += 1;
    }
    None
}

fn try_lower_py_join_genexpr(
    code: &str,
    pad: &str,
    uid: usize,
    helpers: &mut PyHelpersNeeded,
    byte_slice_vars: &BTreeSet<String>,
    byte_vars: &BTreeSet<String>,
    int_vars: &BTreeSet<String>,
    declared: &mut BTreeSet<String>,
    float_ctx: bool,
) -> Option<Vec<String>> {
    let eq_pos = find_top_level_str(code, "=")?;
    let prev_b = eq_pos.checked_sub(1).and_then(|i| code.as_bytes().get(i).copied());
    let next_b = code.as_bytes().get(eq_pos + 1).copied();
    if matches!(prev_b, Some(b'!' | b'<' | b'>' | b'=' | b'+' | b'-' | b'*' | b'/' | b'%' | b'&' | b'|' | b'^'))
        || next_b == Some(b'=')
    {
        return None;
    }
    let lhs = code[..eq_pos].trim();
    if lhs.is_empty()
        || !lhs
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
        || lhs.chars().next()?.is_ascii_digit()
    {
        return None;
    }
    let rhs = code[eq_pos + 1..].trim();
    let join_pos = find_top_level_str(rhs, ".join(")?;
    if !rhs.ends_with(')') {
        return None;
    }
    let open_idx = join_pos + ".join".len();
    if find_matching_delim(rhs, open_idx, '(', ')') != Some(rhs.len() - 1) {
        return None;
    }
    let sep_raw = rhs[..join_pos].trim();
    let mut inner = rhs[open_idx + 1..rhs.len() - 1].trim();
    while inner.starts_with('(')
        && inner.ends_with(')')
        && find_matching_delim(inner, 0, '(', ')') == Some(inner.len() - 1)
    {
        inner = inner[1..inner.len() - 1].trim();
    }
    let for_pos = find_top_level_kw(inner, "for")?;
    let elem_raw = inner[..for_pos].trim();
    let after_for = inner[for_pos + 3..].trim();
    let in_pos = find_top_level_kw(after_for, "in")?;
    let var_raw = after_for[..in_pos].trim();
    let after_in = after_for[in_pos + 2..].trim();
    if elem_raw.is_empty() || var_raw.is_empty() || after_in.is_empty() {
        return None;
    }
    if !var_raw
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return None;
    }
    let (iter_raw, cond_raw) = if let Some(if_pos) = find_top_level_kw(after_in, "if") {
        (after_in[..if_pos].trim(), Some(after_in[if_pos + 2..].trim()))
    } else {
        (after_in, None)
    };
    let sep = translate_py_expr_full(sep_raw, helpers, byte_slice_vars, byte_vars, int_vars, float_ctx);
    let elem = translate_py_expr_full(elem_raw, helpers, byte_slice_vars, byte_vars, int_vars, float_ctx);
    let iter = translate_py_expr_full(iter_raw, helpers, byte_slice_vars, byte_vars, int_vars, float_ctx);
    let cond = cond_raw.map(|c| {
        translate_py_expr_full(c, helpers, byte_slice_vars, byte_vars, int_vars, float_ctx)
    });
    let mut lines = Vec::new();
    lines.push(format!("{pad}let __mig_sep_{uid} = {sep}"));
    lines.push(format!("{pad}let mut __mig_join_first_{uid}: bool = true"));
    lines.push(format!("{pad}let mut __mig_join_out_{uid} = tensor<u8>[0](0)"));
    lines.push(format!("{pad}for {var_raw} in {iter} {{"));
    let inner_pad = if let Some(c) = cond {
        lines.push(format!("{pad}  if {c} {{"));
        format!("{pad}    ")
    } else {
        format!("{pad}  ")
    };
    lines.push(format!("{inner_pad}if !__mig_join_first_{uid} {{"));
    lines.push(format!(
        "{inner_pad}  __mig_join_out_{uid} = format(\"{{__mig_join_out_{uid}}}{{__mig_sep_{uid}}}\")"
    ));
    lines.push(format!("{inner_pad}}}"));
    lines.push(format!("{inner_pad}__mig_join_first_{uid} = false"));
    lines.push(format!("{inner_pad}let __mig_item_{uid} = {elem}"));
    lines.push(format!(
        "{inner_pad}__mig_join_out_{uid} = format(\"{{__mig_join_out_{uid}}}{{__mig_item_{uid}}}\")"
    ));
    if cond_raw.is_some() {
        lines.push(format!("{pad}  }}"));
    }
    lines.push(format!("{pad}}}"));
    if declared.contains(lhs) {
        lines.push(format!("{pad}{lhs} = __mig_join_out_{uid}"));
    } else {
        declared.insert(lhs.to_string());
        lines.push(format!("{pad}let mut {lhs} = __mig_join_out_{uid}"));
    }
    Some(lines)
}

fn try_lower_py_list_append_or_pop(
    code: &str,
    pad: &str,
    insert_len_param: Option<&(String, String)>,
    helpers: &mut PyHelpersNeeded,
    byte_slice_vars: &BTreeSet<String>,
    byte_vars: &BTreeSet<String>,
    int_vars: &mut BTreeSet<String>,
    declared: &mut BTreeSet<String>,
) -> Option<Vec<String>> {
    let (sl_name, len_name) = insert_len_param?;
    let app_prefix = format!("{sl_name}.append(");
    if let Some(rest) = code.strip_prefix(&app_prefix) {
        if find_matching_delim(code, app_prefix.len() - 1, '(', ')') == Some(code.len() - 1) {
            let arg = rest.strip_suffix(')')?.trim();
            let val_ph = translate_py_expr_full(arg, helpers, byte_slice_vars, byte_vars, int_vars, false);
            return Some(vec![
                format!("{pad}assert({len_name} < {sl_name}.len)"),
                format!("{pad}{sl_name}[{len_name}] = {val_ph}"),
                format!("{pad}{len_name} += 1usize"),
            ]);
        }
    }
    let pop_call = format!("{sl_name}.pop()");
    if let Some((lhs, rhs)) = code.split_once('=') {
        if !rhs.starts_with('=') && rhs.trim() == pop_call {
            let vn = lhs.trim();
            if is_py_ident(vn) {
                int_vars.insert(vn.to_string());
                let let_kw = if declared.insert(vn.to_string()) {
                    "let mut "
                } else {
                    ""
                };
                return Some(vec![
                    format!("{pad}assert({len_name} > 0usize)"),
                    format!("{pad}{len_name} -= 1usize"),
                    format!("{pad}{let_kw}{vn}: i64 = {sl_name}[{len_name}]"),
                ]);
            }
        }
    }
    None
}

fn rewrite_py_none_checks(cond: &str, opt_params: &BTreeMap<String, PyOptKind>) -> String {
    let mut s = cond.to_string();
    for pname in opt_params.keys() {
        s = s.replace(&format!("{pname} is not None"), &format!("has_{pname}"));
        s = s.replace(&format!("{pname} is None"), &format!("!has_{pname}"));
    }
    s
}

fn rewrite_py_index_casts(
    line: &str,
    slice_params: &BTreeSet<String>,
    int_vars: &BTreeSet<String>,
) -> String {
    let mut s = line.to_string();
    for sp in slice_params {
        let needle = format!("{sp}[");
        let mut from = 0usize;
        let mut guard = 0usize;
        while guard < 64 {
            guard += 1;
            let Some(rel) = s[from..].find(&needle) else {
                break;
            };
            let pos = from + rel;
            let prev_ok = pos == 0
                || !(s.as_bytes()[pos - 1].is_ascii_alphanumeric()
                    || s.as_bytes()[pos - 1] == b'_');
            if !prev_ok {
                from = pos + needle.len();
                continue;
            }
            let lb = pos + sp.len();
            let Some(rb) = find_matching_delim(&s, lb, '[', ']') else {
                break;
            };
            let idx = s[lb + 1..rb].trim();
            if int_vars.contains(idx) {
                let repl = format!("{sp}[{idx} as usize]");
                s.replace_range(pos..=rb, &repl);
                from = pos + repl.len();
            } else {
                from = rb + 1;
            }
        }
    }
    s
}

fn rewrite_py_call_to_sig(
    line: &str,
    caller_sig: &PyFnSig,
    fn_sigs: &BTreeMap<String, PyFnSig>,
    helpers: &mut PyHelpersNeeded,
) -> String {
    let mut s = line.to_string();
    for (callee_name, callee_sig) in fn_sigs {
        if !callee_sig.is_seq_int {
            continue;
        }
        let needle = format!("{callee_name}(");
        let mut from = 0usize;
        let mut guard = 0usize;
        while guard < 32 {
            guard += 1;
            let Some(rel) = s[from..].find(&needle) else {
                break;
            };
            let pos = from + rel;
            let prev_ok = pos == 0
                || !(s.as_bytes()[pos - 1].is_ascii_alphanumeric()
                    || s.as_bytes()[pos - 1] == b'_');
            if !prev_ok {
                from = pos + needle.len();
                continue;
            }
            let lp = pos + callee_name.len();
            let Some(rp) = find_matching_delim(&s, lp, '(', ')') else {
                break;
            };
            let args_raw = &s[lp + 1..rp];
            let raw_args: Vec<&str> = if args_raw.trim().is_empty() {
                Vec::new()
            } else {
                split_top_level_commas(args_raw)
            };
            let mut pos_args: Vec<&str> = Vec::new();
            let mut kw_args: BTreeMap<String, &str> = BTreeMap::new();
            for a in raw_args {
                let at = a.trim();
                if let Some((k, v)) = at.split_once('=') {
                    let kt = k.trim();
                    if is_py_ident(kt) && !v.starts_with('=') {
                        kw_args.insert(kt.to_string(), v.trim());
                        continue;
                    }
                }
                pos_args.push(at);
            }
            let mut out_args: Vec<String> = Vec::new();
            for (idx, rp_meta) in callee_sig.raw_params.iter().enumerate() {
                let supplied = kw_args
                    .get(&rp_meta.name)
                    .copied()
                    .or_else(|| pos_args.get(idx).copied());
                if let Some(kind) = callee_sig.opt_params.get(&rp_meta.name) {
                    match (kind, supplied) {
                        (PyOptKind::NoneInt, Some(arg)) => {
                            if caller_sig.opt_params.contains_key(arg) {
                                out_args.push(format!("has_{arg}"));
                                out_args.push(arg.to_string());
                            } else if arg == "None" {
                                out_args.push("false".to_string());
                                out_args.push("0i64".to_string());
                            } else {
                                out_args.push("true".to_string());
                                out_args.push(arg.to_string());
                            }
                        }
                        (PyOptKind::NoneInt, None) => {
                            out_args.push("false".to_string());
                            out_args.push("0i64".to_string());
                        }
                        (PyOptKind::NoneCallback, Some(arg)) => {
                            if caller_sig.opt_params.contains_key(arg) {
                                out_args.push(format!("has_{arg}"));
                                out_args.push(arg.to_string());
                            } else if arg == "None" {
                                helpers.id_i64 = true;
                                out_args.push("false".to_string());
                                out_args.push("__py_id_i64".to_string());
                            } else {
                                out_args.push("true".to_string());
                                out_args.push(arg.to_string());
                            }
                        }
                        (PyOptKind::NoneCallback, None) => {
                            helpers.id_i64 = true;
                            out_args.push("false".to_string());
                            out_args.push("__py_id_i64".to_string());
                        }
                    }
                    continue;
                }
                let val_str = supplied
                    .or(rp_meta.default.as_deref())
                    .unwrap_or("0");
                if callee_sig.slice_params.contains(&rp_meta.name) {
                    if let Some((ref ins_sl, ref ins_len)) = caller_sig.insert_len_param {
                        if val_str == ins_sl {
                            if let Some((_, ref callee_len)) = callee_sig.insert_len_param {
                                let _ = callee_len;
                                out_args.push(val_str.to_string());
                                out_args.push(ins_len.clone());
                            } else {
                                let is_mut = callee_sig
                                    .params
                                    .iter()
                                    .find(|(n, _)| n == &rp_meta.name)
                                    .is_some_and(|(_, ty)| matches!(ty, MType::Slice { is_mut: true, .. }));
                                if is_mut {
                                    out_args.push(format!("&mut {val_str}[0..{ins_len}]"));
                                } else {
                                    out_args.push(format!("&{val_str}[0..{ins_len}]"));
                                }
                            }
                            continue;
                        }
                    }
                }
                out_args.push(val_str.to_string());
            }
            let repl = format!("{callee_name}({})", out_args.join(", "));
            s.replace_range(pos..=rp, &repl);
            from = pos + repl.len();
        }
    }
    s
}

fn try_lower_py_list_insert(
    code: &str,
    pad: &str,
    insert_len_param: Option<&(String, String)>,
    helpers: &mut PyHelpersNeeded,
    byte_slice_vars: &BTreeSet<String>,
    byte_vars: &BTreeSet<String>,
    int_vars: &BTreeSet<String>,
) -> Option<Vec<String>> {
    let (sl_name, len_name) = insert_len_param?;
    let prefix = format!("{sl_name}.insert(");
    let rest = code.strip_prefix(&prefix)?;
    let inner = rest.strip_suffix(')')?;
    if find_matching_delim(code, prefix.len() - 1, '(', ')') != Some(code.len() - 1) {
        return None;
    }
    let args = split_top_level_commas(inner);
    if args.len() != 2 {
        return None;
    }
    let idx_ph = translate_py_expr_full(args[0], helpers, byte_slice_vars, byte_vars, int_vars, false);
    let val_ph = translate_py_expr_full(args[1], helpers, byte_slice_vars, byte_vars, int_vars, false);
    Some(vec![
        format!("{pad}assert({len_name} < {sl_name}.len)"),
        format!("{pad}let mut __mig_ins: usize = {len_name}"),
        format!("{pad}let __mig_idx: usize = ({idx_ph}) as usize"),
        format!("{pad}while __mig_ins > __mig_idx {{"),
        format!("{pad}  {sl_name}[__mig_ins] = {sl_name}[__mig_ins - 1usize]"),
        format!("{pad}  __mig_ins -= 1usize"),
        format!("{pad}}}"),
        format!("{pad}{sl_name}[__mig_idx] = {val_ph}"),
        format!("{pad}{len_name} += 1usize"),
    ])
}

struct PyRawFn {
    fname: String,
    raw_params: Vec<PyRawParam>,
    vararg_name: Option<String>,
    has_ret_annot: bool,
    annot_ret: MType,
    raw_body: Vec<(usize, String)>,
}

fn try_lower_py_kway_merge(rf: &PyRawFn) -> Option<MigratedFn> {
    let vararg = rf.vararg_name.as_deref()?;
    if rf.raw_params.len() != 2 {
        return None;
    }
    let key_param = rf
        .raw_params
        .iter()
        .find(|p| p.default.as_deref() == Some("None"))?;
    let rev_param = rf
        .raw_params
        .iter()
        .find(|p| matches!(p.default.as_deref(), Some("False") | Some("True")))?;
    let key_name = key_param.name.as_str();
    let rev_name = rev_param.name.as_str();
    if key_name == rev_name {
        return None;
    }
    let mut has_try = false;
    let mut has_stop_iter = false;
    let mut has_enum_iter = false;
    let mut has_next_attr = false;
    let mut has_while_gt1 = false;
    let mut has_yield = false;
    let mut has_yield_from = false;
    let mut has_heapify = false;
    let mut has_replace = false;
    let mut has_pop = false;
    let enum_needle = format!("enumerate(map(iter, {vararg}))");
    for (_, code) in &rf.raw_body {
        if code.starts_with("try:") {
            has_try = true;
        } else if code.starts_with("except ") || code == "except:" {
            if code.trim() == "except StopIteration:" {
                has_stop_iter = true;
            } else {
                return None;
            }
        }
        if code.contains(&enum_needle) {
            has_enum_iter = true;
        }
        if code.contains(".__next__") {
            has_next_attr = true;
        }
        if code.starts_with("while len(") && code.contains("> 1:") {
            has_while_gt1 = true;
        }
        if code.starts_with("yield from ") {
            has_yield_from = true;
        } else if code.starts_with("yield ") {
            has_yield = true;
        }
        if code.contains("heapify(") {
            has_heapify = true;
        }
        if code.contains("heapreplace(") || code.contains("heapreplace_max(") {
            has_replace = true;
        }
        if code.contains("heappop(") || code.contains("heappop_max(") {
            has_pop = true;
        }
    }
    if !(has_try
        && has_stop_iter
        && has_enum_iter
        && has_next_attr
        && has_while_gt1
        && has_yield
        && has_yield_from
        && has_heapify
        && has_replace
        && has_pop)
    {
        return None;
    }
    let has_key_name = format!("has_{key_name}");
    let params = vec![
        (
            "streams_data".to_string(),
            MType::Slice {
                is_mut: false,
                elem: Box::new(MType::I64),
            },
        ),
        (
            "streams_offsets".to_string(),
            MType::Slice {
                is_mut: false,
                elem: Box::new(MType::Usize),
            },
        ),
        ("stream_count".to_string(), MType::Usize),
        (has_key_name.clone(), MType::Bool),
        (
            key_name.to_string(),
            MType::FnPtr(vec![MType::I64], Box::new(MType::I64)),
        ),
        (rev_name.to_string(), MType::Bool),
        (
            "out".to_string(),
            MType::Slice {
                is_mut: true,
                elem: Box::new(MType::I64),
            },
        ),
    ];
    let body_lines = vec![
        "  if stream_count == 0usize || streams_offsets.len <= stream_count || out.len == 0usize { return 0usize }".to_string(),
        "  let mut out_len: usize = 0usize".to_string(),
        "  region __mig_merge {".to_string(),
        "    let mut h_key: &mut [i64] = alloc<i64>(stream_count) in __mig_merge".to_string(),
        "    let mut h_ord: &mut [usize] = alloc<usize>(stream_count) in __mig_merge".to_string(),
        "    let mut h_val: &mut [i64] = alloc<i64>(stream_count) in __mig_merge".to_string(),
        "    let mut h_pos: &mut [usize] = alloc<usize>(stream_count) in __mig_merge".to_string(),
        "    let mut h_end: &mut [usize] = alloc<usize>(stream_count) in __mig_merge".to_string(),
        "    let mut hlen: usize = 0usize".to_string(),
        "    for s in 0usize..stream_count {".to_string(),
        "      let p0: usize = streams_offsets[s]".to_string(),
        "      let e0: usize = streams_offsets[s + 1usize]".to_string(),
        "      if p0 > e0 || e0 > streams_data.len { return 0usize }".to_string(),
        "      if p0 < e0 && hlen < stream_count {".to_string(),
        "        let v0: i64 = streams_data[p0]".to_string(),
        format!("        let k0: i64 = if {has_key_name} {{ {key_name}(v0) }} else {{ v0 }}"),
        "        h_key[hlen] = k0".to_string(),
        "        h_ord[hlen] = s".to_string(),
        "        h_val[hlen] = v0".to_string(),
        "        h_pos[hlen] = p0 + 1usize".to_string(),
        "        h_end[hlen] = e0".to_string(),
        "        hlen += 1usize".to_string(),
        "      }".to_string(),
        "    }".to_string(),
        "    let mut start: usize = hlen / 2usize".to_string(),
        "    while start > 0usize {".to_string(),
        "      start -= 1usize".to_string(),
        "      let mut cur: usize = start".to_string(),
        "      while cur < hlen {".to_string(),
        "        let c1: usize = cur * 2usize + 1usize".to_string(),
        "        if c1 >= hlen { break }".to_string(),
        "        let mut best: usize = c1".to_string(),
        "        let c2: usize = c1 + 1usize".to_string(),
        "        if c2 < hlen {".to_string(),
        format!("          let c2_better: bool = if {rev_name} {{ h_key[c2] > h_key[c1] || (h_key[c2] == h_key[c1] && h_ord[c2] < h_ord[c1]) }} else {{ h_key[c2] < h_key[c1] || (h_key[c2] == h_key[c1] && h_ord[c2] < h_ord[c1]) }}"),
        "          if c2_better { best = c2 }".to_string(),
        "        }".to_string(),
        format!("        let child_better: bool = if {rev_name} {{ h_key[best] > h_key[cur] || (h_key[best] == h_key[cur] && h_ord[best] < h_ord[cur]) }} else {{ h_key[best] < h_key[cur] || (h_key[best] == h_key[cur] && h_ord[best] < h_ord[cur]) }}"),
        "        if !child_better { break }".to_string(),
        "        let tk: i64 = h_key[cur]; h_key[cur] = h_key[best]; h_key[best] = tk".to_string(),
        "        let to: usize = h_ord[cur]; h_ord[cur] = h_ord[best]; h_ord[best] = to".to_string(),
        "        let tv: i64 = h_val[cur]; h_val[cur] = h_val[best]; h_val[best] = tv".to_string(),
        "        let tp: usize = h_pos[cur]; h_pos[cur] = h_pos[best]; h_pos[best] = tp".to_string(),
        "        let te: usize = h_end[cur]; h_end[cur] = h_end[best]; h_end[best] = te".to_string(),
        "        cur = best".to_string(),
        "      }".to_string(),
        "    }".to_string(),
        "    while hlen > 1usize && out_len < out.len {".to_string(),
        "      out[out_len] = h_val[0usize]".to_string(),
        "      out_len += 1usize".to_string(),
        "      let np: usize = h_pos[0usize]".to_string(),
        "      let ne: usize = h_end[0usize]".to_string(),
        "      if np < ne && np < streams_data.len {".to_string(),
        "        let nv: i64 = streams_data[np]".to_string(),
        format!("        let nk: i64 = if {has_key_name} {{ {key_name}(nv) }} else {{ nv }}"),
        "        h_key[0usize] = nk".to_string(),
        "        h_val[0usize] = nv".to_string(),
        "        h_pos[0usize] = np + 1usize".to_string(),
        "      } else {".to_string(),
        "        hlen -= 1usize".to_string(),
        "        h_key[0usize] = h_key[hlen]".to_string(),
        "        h_ord[0usize] = h_ord[hlen]".to_string(),
        "        h_val[0usize] = h_val[hlen]".to_string(),
        "        h_pos[0usize] = h_pos[hlen]".to_string(),
        "        h_end[0usize] = h_end[hlen]".to_string(),
        "      }".to_string(),
        "      let mut cur: usize = 0usize".to_string(),
        "      while cur < hlen {".to_string(),
        "        let c1: usize = cur * 2usize + 1usize".to_string(),
        "        if c1 >= hlen { break }".to_string(),
        "        let mut best: usize = c1".to_string(),
        "        let c2: usize = c1 + 1usize".to_string(),
        "        if c2 < hlen {".to_string(),
        format!("          let c2_better: bool = if {rev_name} {{ h_key[c2] > h_key[c1] || (h_key[c2] == h_key[c1] && h_ord[c2] < h_ord[c1]) }} else {{ h_key[c2] < h_key[c1] || (h_key[c2] == h_key[c1] && h_ord[c2] < h_ord[c1]) }}"),
        "          if c2_better { best = c2 }".to_string(),
        "        }".to_string(),
        format!("        let child_better: bool = if {rev_name} {{ h_key[best] > h_key[cur] || (h_key[best] == h_key[cur] && h_ord[best] < h_ord[cur]) }} else {{ h_key[best] < h_key[cur] || (h_key[best] == h_key[cur] && h_ord[best] < h_ord[cur]) }}"),
        "        if !child_better { break }".to_string(),
        "        let tk: i64 = h_key[cur]; h_key[cur] = h_key[best]; h_key[best] = tk".to_string(),
        "        let to: usize = h_ord[cur]; h_ord[cur] = h_ord[best]; h_ord[best] = to".to_string(),
        "        let tv: i64 = h_val[cur]; h_val[cur] = h_val[best]; h_val[best] = tv".to_string(),
        "        let tp: usize = h_pos[cur]; h_pos[cur] = h_pos[best]; h_pos[best] = tp".to_string(),
        "        let te: usize = h_end[cur]; h_end[cur] = h_end[best]; h_end[best] = te".to_string(),
        "        cur = best".to_string(),
        "      }".to_string(),
        "    }".to_string(),
        "    if hlen == 1usize && out_len < out.len {".to_string(),
        "      out[out_len] = h_val[0usize]".to_string(),
        "      out_len += 1usize".to_string(),
        "      let mut p: usize = h_pos[0usize]".to_string(),
        "      let e: usize = h_end[0usize]".to_string(),
        "      while p < e && out_len < out.len && p < streams_data.len {".to_string(),
        "        out[out_len] = streams_data[p]".to_string(),
        "        out_len += 1usize".to_string(),
        "        p += 1usize".to_string(),
        "      }".to_string(),
        "    }".to_string(),
        "  }".to_string(),
        "  return out_len".to_string(),
    ];
    Some(MigratedFn {
        name: rf.fname.clone(),
        params,
        cpp_vec_params: BTreeSet::new(),
        ret: MType::Usize,
        body_lines,
    })
}

fn try_lower_py_bounded_topk(rf: &PyRawFn) -> Option<MigratedFn> {
    if rf.vararg_name.is_some() || rf.raw_params.len() != 3 {
        return None;
    }
    let n_name = rf.raw_params[0].name.as_str();
    let seq_name = rf.raw_params[1].name.as_str();
    let key_param = &rf.raw_params[2];
    if key_param.default.as_deref() != Some("None") {
        return None;
    }
    let key_name = key_param.name.as_str();
    let mut has_try = false;
    let mut has_len_try = false;
    let mut has_type_attr_except = false;
    let mut has_sorted_ret = false;
    let mut sorted_rev = false;
    let mut has_min1 = false;
    let mut has_max1 = false;
    let mut has_zip_range = false;
    let mut has_heapify_min = false;
    let mut has_heapify_max = false;
    let mut has_replace_min = false;
    let mut has_replace_max = false;
    let len_needle = format!("len({seq_name})");
    let sorted_needle = format!("sorted({seq_name},");
    for (_, code) in &rf.raw_body {
        if code.starts_with("yield ") || code == "yield" {
            return None;
        }
        if code.starts_with("try:") {
            has_try = true;
        } else if code.starts_with("except ") || code == "except:" {
            if code.contains("TypeError") && code.contains("AttributeError") {
                has_type_attr_except = true;
            } else {
                return None;
            }
        }
        if code.contains(&len_needle) {
            has_len_try = true;
        }
        if code.contains(&sorted_needle) && code.starts_with("return ") {
            has_sorted_ret = true;
            sorted_rev = code.contains("reverse=True");
        }
        if code.contains("= min(") {
            has_min1 = true;
        }
        if code.contains("= max(") {
            has_max1 = true;
        }
        if code.contains("zip(range(") {
            has_zip_range = true;
        }
        if code.contains("_heapify_max(") {
            has_heapify_max = true;
        } else if code.contains("heapify(") {
            has_heapify_min = true;
        }
        if code.contains("_heapreplace_max") {
            has_replace_max = true;
        } else if code.contains("= heapreplace") {
            has_replace_min = true;
        }
    }
    if !(has_try && has_len_try && has_type_attr_except && has_sorted_ret && has_zip_range) {
        return None;
    }
    let is_max = if sorted_rev && has_max1 && has_heapify_min && has_replace_min && !has_min1 && !has_heapify_max {
        true
    } else if !sorted_rev && has_min1 && has_heapify_max && has_replace_max && !has_max1 && !has_heapify_min {
        false
    } else {
        return None;
    };
    let has_key_name = format!("has_{key_name}");
    let params = vec![
        (n_name.to_string(), MType::I64),
        (
            seq_name.to_string(),
            MType::Slice {
                is_mut: false,
                elem: Box::new(MType::I64),
            },
        ),
        (has_key_name.clone(), MType::Bool),
        (
            key_name.to_string(),
            MType::FnPtr(vec![MType::I64], Box::new(MType::I64)),
        ),
        (
            "out".to_string(),
            MType::Slice {
                is_mut: true,
                elem: Box::new(MType::I64),
            },
        ),
    ];
    let better1 = if is_max { "k > best_k" } else { "k < best_k" };
    let worse_cmp = |a: &str, b: &str| {
        if is_max {
            format!("h_key[{a}] < h_key[{b}] || (h_key[{a}] == h_key[{b}] && h_ord[{a}] > h_ord[{b}])")
        } else {
            format!("h_key[{a}] > h_key[{b}] || (h_key[{a}] == h_key[{b}] && h_ord[{a}] > h_ord[{b}])")
        }
    };
    let replace_cond = if is_max {
        "h_key[0usize] < k"
    } else {
        "k < h_key[0usize]"
    };
    let c2_worse = worse_cmp("c2", "c1");
    let child_worse = worse_cmp("best", "cur");
    let body_lines = vec![
        format!("  if {n_name} <= 0i64 || {seq_name}.len == 0usize || out.len == 0usize {{ return 0usize }}"),
        format!("  if {n_name} == 1i64 {{"),
        format!("    let mut best_v: i64 = {seq_name}[0usize]"),
        format!("    let mut best_k: i64 = if {has_key_name} {{ {key_name}(best_v) }} else {{ best_v }}"),
        format!("    for i in 1usize..{seq_name}.len {{"),
        format!("      let v: i64 = {seq_name}[i]"),
        format!("      let k: i64 = if {has_key_name} {{ {key_name}(v) }} else {{ v }}"),
        format!("      if {better1} {{ best_k = k; best_v = v }}"),
        "    }".to_string(),
        "    out[0usize] = best_v".to_string(),
        "    return 1usize".to_string(),
        "  }".to_string(),
        format!("  let mut want: usize = {n_name} as usize"),
        format!("  if want > {seq_name}.len {{ want = {seq_name}.len }}"),
        "  if want > out.len { want = out.len }".to_string(),
        "  if want == 0usize { return 0usize }".to_string(),
        "  region __mig_topk {".to_string(),
        "    let mut h_key: &mut [i64] = alloc<i64>(want) in __mig_topk".to_string(),
        "    let mut h_ord: &mut [usize] = alloc<usize>(want) in __mig_topk".to_string(),
        "    let mut h_val: &mut [i64] = alloc<i64>(want) in __mig_topk".to_string(),
        "    for i in 0usize..want {".to_string(),
        format!("      let v: i64 = {seq_name}[i]"),
        format!("      h_key[i] = if {has_key_name} {{ {key_name}(v) }} else {{ v }}"),
        "      h_ord[i] = i".to_string(),
        "      h_val[i] = v".to_string(),
        "    }".to_string(),
        "    let mut start: usize = want / 2usize".to_string(),
        "    while start > 0usize {".to_string(),
        "      start -= 1usize".to_string(),
        "      let mut cur: usize = start".to_string(),
        "      while cur < want {".to_string(),
        "        let c1: usize = cur * 2usize + 1usize".to_string(),
        "        if c1 >= want { break }".to_string(),
        "        let mut best: usize = c1".to_string(),
        "        let c2: usize = c1 + 1usize".to_string(),
        format!("        if c2 < want && ({c2_worse}) {{ best = c2 }}"),
        format!("        if !({child_worse}) {{ break }}"),
        "        let tk: i64 = h_key[cur]; h_key[cur] = h_key[best]; h_key[best] = tk".to_string(),
        "        let to: usize = h_ord[cur]; h_ord[cur] = h_ord[best]; h_ord[best] = to".to_string(),
        "        let tv: i64 = h_val[cur]; h_val[cur] = h_val[best]; h_val[best] = tv".to_string(),
        "        cur = best".to_string(),
        "      }".to_string(),
        "    }".to_string(),
        format!("    for i in want..{seq_name}.len {{"),
        format!("      let v: i64 = {seq_name}[i]"),
        format!("      let k: i64 = if {has_key_name} {{ {key_name}(v) }} else {{ v }}"),
        format!("      if {replace_cond} {{"),
        "        h_key[0usize] = k".to_string(),
        "        h_ord[0usize] = i".to_string(),
        "        h_val[0usize] = v".to_string(),
        "        let mut cur: usize = 0usize".to_string(),
        "        while cur < want {".to_string(),
        "          let c1: usize = cur * 2usize + 1usize".to_string(),
        "          if c1 >= want { break }".to_string(),
        "          let mut best: usize = c1".to_string(),
        "          let c2: usize = c1 + 1usize".to_string(),
        format!("          if c2 < want && ({c2_worse}) {{ best = c2 }}"),
        format!("          if !({child_worse}) {{ break }}"),
        "          let tk: i64 = h_key[cur]; h_key[cur] = h_key[best]; h_key[best] = tk".to_string(),
        "          let to: usize = h_ord[cur]; h_ord[cur] = h_ord[best]; h_ord[best] = to".to_string(),
        "          let tv: i64 = h_val[cur]; h_val[cur] = h_val[best]; h_val[best] = tv".to_string(),
        "          cur = best".to_string(),
        "        }".to_string(),
        "      }".to_string(),
        "    }".to_string(),
        "    let mut rem: usize = want".to_string(),
        "    while rem > 0usize {".to_string(),
        "      rem -= 1usize".to_string(),
        "      out[rem] = h_val[0usize]".to_string(),
        "      if rem > 0usize {".to_string(),
        "        h_key[0usize] = h_key[rem]".to_string(),
        "        h_ord[0usize] = h_ord[rem]".to_string(),
        "        h_val[0usize] = h_val[rem]".to_string(),
        "        let mut cur: usize = 0usize".to_string(),
        "        while cur < rem {".to_string(),
        "          let c1: usize = cur * 2usize + 1usize".to_string(),
        "          if c1 >= rem { break }".to_string(),
        "          let mut best: usize = c1".to_string(),
        "          let c2: usize = c1 + 1usize".to_string(),
        format!("          if c2 < rem && ({c2_worse}) {{ best = c2 }}"),
        format!("          if !({child_worse}) {{ break }}"),
        "          let tk: i64 = h_key[cur]; h_key[cur] = h_key[best]; h_key[best] = tk".to_string(),
        "          let to: usize = h_ord[cur]; h_ord[cur] = h_ord[best]; h_ord[best] = to".to_string(),
        "          let tv: i64 = h_val[cur]; h_val[cur] = h_val[best]; h_val[best] = tv".to_string(),
        "          cur = best".to_string(),
        "        }".to_string(),
        "      }".to_string(),
        "    }".to_string(),
        "  }".to_string(),
        "  return want".to_string(),
    ];
    Some(MigratedFn {
        name: rf.fname.clone(),
        params,
        cpp_vec_params: BTreeSet::new(),
        ret: MType::Usize,
        body_lines,
    })
}


/// Splits single-line Python suite statements (`if cond: stmt`, `elif cond: stmt`,
/// `else: stmt`, `while cond: stmt`) into `(indent, header)` + `(indent + 4, stmt)`.
/// Respects quotes and `()[]{}` nesting so slices and string literals are never split.
fn expand_py_single_line_suites(raw_body: &[(usize, String)]) -> Vec<(usize, String)> {
    let mut out = Vec::with_capacity(raw_body.len());
    for (ind, code) in raw_body {
        let t = code.trim();
        let is_suite = t.starts_with("if ")
            || t.starts_with("elif ")
            || t.starts_with("else:")
            || t.starts_with("while ");
        if is_suite && !t.ends_with(':') {
            let mut depth = 0usize;
            let mut quote: Option<char> = None;
            let mut esc = false;
            let mut split_at: Option<usize> = None;
            for (bi, ch) in t.char_indices() {
                if let Some(q) = quote {
                    if esc {
                        esc = false;
                    } else if ch == '\\' {
                        esc = true;
                    } else if ch == q {
                        quote = None;
                    }
                    continue;
                }
                match ch {
                    '\'' | '"' => quote = Some(ch),
                    '(' | '[' | '{' => depth += 1,
                    ')' | ']' | '}' => depth = depth.saturating_sub(1),
                    ':' if depth == 0 => {
                        split_at = Some(bi);
                        break;
                    }
                    _ => {}
                }
            }
            if let Some(ci) = split_at {
                let header = t[..=ci].trim_end();
                let tail = t[ci + 1..].trim();
                if !tail.is_empty() && !tail.starts_with('#') {
                    out.push((*ind, header.to_string()));
                    out.push((*ind + 4, tail.to_string()));
                    continue;
                }
            }
        }
        out.push((*ind, code.clone()));
    }
    out
}


fn try_parse_py_top_level_wordcount(src: &str) -> Option<MigratedModule> {
    let is_ident = |s: &str| -> bool {
        let mut cs = s.chars();
        match cs.next() {
            Some(c) if c.is_ascii_alphabetic() || c == '_' => {
                cs.all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
            }
            _ => false,
        }
    };
    let mut lines: Vec<&str> = Vec::new();
    for raw in src.lines() {
        let t = raw.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        // Fail closed on unsupported constructs or function/class definitions.
        if t.starts_with("try:")
            || t.starts_with("except ")
            || t == "except:"
            || t.starts_with("class ")
            || t.starts_with("def ")
            || t.starts_with("raise ")
            || t.starts_with("yield ")
            || t == "yield"
        {
            return None;
        }
        if t == "import sys" || t.starts_with("from sys import ") {
            continue;
        }
        lines.push(t);
    }
    if lines.len() < 5 {
        return None;
    }

    // 1. `<text_var> = sys.stdin.read()[.lower()]` or `<text_var> = open(sys.argv[<idx>]).read()[.lower()]`
    let (text_var, read_rhs) = lines[0].split_once('=')?;
    let text_var = text_var.trim();
    if !is_ident(text_var) {
        return None;
    }
    let mut rhs = read_rhs.trim();
    let do_lower = if let Some(prefix) = rhs.strip_suffix(".lower()") {
        rhs = prefix.trim();
        true
    } else {
        false
    };
    let argv_idx: Option<usize> = if rhs == "sys.stdin.read()" {
        None
    } else if let Some(inner) = rhs.strip_prefix("open(").and_then(|s| s.strip_suffix(").read()")) {
        let arg_expr = inner.trim();
        let idx_str = arg_expr.strip_prefix("sys.argv[")?.strip_suffix(']')?.trim();
        let parsed: usize = idx_str.parse::<usize>().ok()?;
        if parsed == 0 {
            return None;
        }
        Some(parsed)
    } else {
        return None;
    };

    // 2. `<dict_var> = {}`
    let (dict_var, dict_rhs) = lines[1].split_once('=')?;
    let dict_var = dict_var.trim();
    if !is_ident(dict_var) || dict_rhs.trim() != "{}" {
        return None;
    }

    // 3. `for <word_var> in <text_var>.split():`
    let expected_split = format!("{text_var}.split():");
    let word_var = lines[2]
        .strip_prefix("for ")?
        .strip_suffix(&format!(" in {expected_split}"))?
        .trim();
    if !is_ident(word_var) {
        return None;
    }

    let mut idx = 3usize;
    let mut strip_chars = String::new();
    if idx < lines.len() {
        let strip_prefix = format!("{word_var} = {word_var}.strip(");
        if let Some(rest) = lines[idx].strip_prefix(&strip_prefix) {
            let arg = rest.strip_suffix(')')?.trim();
            if arg.len() >= 2
                && ((arg.starts_with('"') && arg.ends_with('"'))
                    || (arg.starts_with('\'') && arg.ends_with('\'')))
            {
                let inner = &arg[1..arg.len() - 1];
                // Keep ASCII-safe literals only (escape backslashes/quotes below).
                if !inner.is_ascii() {
                    return None;
                }
                strip_chars = inner.to_string();
                idx += 1;
            } else {
                return None;
            }
        }
    }

    // Optional `if <word_var> != "":`
    if idx < lines.len() {
        let guard_dq = format!("if {word_var} != \"\":");
        let guard_sq = format!("if {word_var} != '':");
        if lines[idx] == guard_dq || lines[idx] == guard_sq {
            idx += 1;
        }
    }

    // `<dict_var>[<word_var>] = <dict_var>.get(<word_var>, 0) + 1`
    let expected_inc = format!("{dict_var}[{word_var}] = {dict_var}.get({word_var}, 0) + 1");
    if idx >= lines.len() || lines[idx] != expected_inc {
        return None;
    }
    idx += 1;

    // 4. `for <k_var>, <v_var> in sorted(<dict_var>.items(), key=lambda <p>: (-<p>[1], <p>[0]))[:<K>]:`
    if idx + 2 != lines.len() {
        return None;
    }
    let sort_line = lines[idx];
    let (vars_part, iter_part) = sort_line
        .strip_prefix("for ")?
        .strip_suffix(':')?
        .split_once(" in ")?;
    let (k_var, v_var) = vars_part.split_once(',')?;
    let k_var = k_var.trim();
    let v_var = v_var.trim();
    if !is_ident(k_var) || !is_ident(v_var) {
        return None;
    }
    let iter_t = iter_part.trim();
    let (sorted_call, top_k): (&str, usize) = if let Some(bpos) = iter_t.rfind("[:") {
        let k_str = iter_t[bpos + 2..].strip_suffix(']')?.trim();
        (&iter_t[..bpos], k_str.parse::<usize>().ok()?)
    } else {
        (iter_t, 0usize)
    };
    let sort_prefix = format!("sorted({dict_var}.items(), key=lambda ");
    let key_rest = sorted_call.strip_prefix(&sort_prefix)?;
    let (p_var, key_body) = key_rest.split_once(':')?;
    let p_var = p_var.trim();
    if !is_ident(p_var) {
        return None;
    }
    let expected_key = format!("(-{p_var}[1], {p_var}[0]))");
    if key_body.trim() != expected_key {
        return None;
    }

    // 5. `print(f"{<v_var>} {<k_var>}")` or `print(f"{<k_var>} {<v_var>}")`
    let print_line = lines[idx + 1];
    let p_cf_dq = format!("print(f\"{{{v_var}}} {{{k_var}}}\")");
    let p_cf_sq = format!("print(f'{{{v_var}}} {{{k_var}}}')");
    let p_kf_dq = format!("print(f\"{{{k_var}}} {{{v_var}}}\")");
    let p_kf_sq = format!("print(f'{{{k_var}}} {{{v_var}}}')");
    let count_first = if print_line == p_cf_dq || print_line == p_cf_sq {
        true
    } else if print_line == p_kf_dq || print_line == p_kf_sq {
        false
    } else {
        return None;
    };

    let escaped_strip = strip_chars
        .replace('\\', "\\\\")
        .replace('"', "\\\"");
    let do_lower_s = if do_lower { "true" } else { "false" };
    let count_first_s = if count_first { "true" } else { "false" };

    let mut body_lines: Vec<String> = vec![
        "  region rb {".into(),
        "    let mut buf = alloc<u8>(1048576usize) in rb".into(),
        "    let mut total: usize = 0usize".into(),
    ];
    if let Some(aidx) = argv_idx {
        let min_argc = (aidx as i64) + 1i64;
        body_lines.push(format!("    if cli_arg_count() < {min_argc}i64 {{ return 2i32 }}"));
        body_lines.push("    let mut path = tensor<u8>[4096](0u8)".into());
        body_lines.push(format!("    let plen: i64 = cli_arg_bytes({aidx}usize, path.as_flat_mut())"));
        body_lines.push("    if plen <= 0i64 { return 2i32 }".into());
        body_lines.push("    let ps = path.as_flat()".into());
        body_lines.push("    let fd: i64 = mmap_open(bytes_to_str(&ps[0usize..(plen as usize)], plen as usize))".into());
        body_lines.push("    if fd < 0i64 { return 1i32 }".into());
        body_lines.push("    let sz: i64 = mmap_size(fd)".into());
        body_lines.push("    if sz > 0i64 {".into());
        body_lines.push("      let target: usize = if (sz as usize) < 1048576usize { sz as usize } else { 1048576usize }".into());
        body_lines.push("      let mut foff: i64 = 0i64".into());
        body_lines.push("      while total < target {".into());
        body_lines.push("        let g: i64 = mmap_read_slice(fd, foff, &mut buf[total..target])".into());
        body_lines.push("        if g <= 0i64 { break }".into());
        body_lines.push("        foff = foff + g".into());
        body_lines.push("        total = total + (g as usize)".into());
        body_lines.push("      }".into());
        body_lines.push("    }".into());
        body_lines.push("    let _c: i64 = mmap_close(fd)".into());
    } else {
        body_lines.push("    while total < 1048576usize {".into());
        body_lines.push("      let g: i64 = read_stdin_bytes(&mut buf[total..1048576usize])".into());
        body_lines.push("      if g <= 0i64 { break }".into());
        body_lines.push("      total = total + (g as usize)".into());
        body_lines.push("    }".into());
    }
    body_lines.push("    if total >= 1048576usize { eprintln(\"this program reads at most 1048575 bytes of input\"); return 1i32 }".into());
    body_lines.push(format!(
        "    return __py_wc_run(buf, total, {do_lower_s}, \"{escaped_strip}\", {top_k}usize, {count_first_s})"
    ));
    body_lines.push("  }".into());
    body_lines.push("  0i32".into());

    let fns = vec![
        MigratedFn {
            name: "__py_wc_ws".into(),
            params: vec![("b".into(), MType::U8)],
            cpp_vec_params: BTreeSet::new(),
            ret: MType::Bool,
            body_lines: vec!["  b == 32u8 || b == 9u8 || b == 10u8 || b == 13u8 || b == 11u8 || b == 12u8".into()],
        },
        MigratedFn {
            name: "__py_wc_strip".into(),
            params: vec![("b".into(), MType::U8), ("chars".into(), MType::Struct("str".into()))],
            cpp_vec_params: BTreeSet::new(),
            ret: MType::Bool,
            body_lines: vec![
                "  let n: usize = chars.len()".into(),
                "  let mut i: usize = 0usize".into(),
                "  while i < n {".into(),
                "    if b == str_byte(chars, i) { return true }".into(),
                "    i = i + 1usize".into(),
                "  }".into(),
                "  false".into(),
            ],
        },
        MigratedFn {
            name: "__py_wc_lower".into(),
            params: vec![("b".into(), MType::U8)],
            cpp_vec_params: BTreeSet::new(),
            ret: MType::U8,
            body_lines: vec!["  if b >= 65u8 && b <= 90u8 { b + 32u8 } else { b }".into()],
        },
        MigratedFn {
            name: "__py_wc_eq".into(),
            params: vec![
                ("buf".into(), MType::Slice { is_mut: false, elem: Box::new(MType::U8) }),
                ("o1".into(), MType::Usize),
                ("l1".into(), MType::Usize),
                ("o2".into(), MType::Usize),
                ("l2".into(), MType::Usize),
            ],
            cpp_vec_params: BTreeSet::new(),
            ret: MType::Bool,
            body_lines: vec![
                "  if l1 != l2 { return false }".into(),
                "  let mut i: usize = 0usize".into(),
                "  while i < l1 {".into(),
                "    if buf[o1 + i] != buf[o2 + i] { return false }".into(),
                "    i = i + 1usize".into(),
                "  }".into(),
                "  true".into(),
            ],
        },
        MigratedFn {
            name: "__py_wc_lt".into(),
            params: vec![
                ("buf".into(), MType::Slice { is_mut: false, elem: Box::new(MType::U8) }),
                ("o1".into(), MType::Usize),
                ("l1".into(), MType::Usize),
                ("c1".into(), MType::I64),
                ("o2".into(), MType::Usize),
                ("l2".into(), MType::Usize),
                ("c2".into(), MType::I64),
            ],
            cpp_vec_params: BTreeSet::new(),
            ret: MType::Bool,
            body_lines: vec![
                "  if c1 != c2 { return c1 > c2 }".into(),
                "  let lim: usize = if l1 < l2 { l1 } else { l2 }".into(),
                "  let mut i: usize = 0usize".into(),
                "  while i < lim {".into(),
                "    if buf[o1 + i] != buf[o2 + i] { return buf[o1 + i] < buf[o2 + i] }".into(),
                "    i = i + 1usize".into(),
                "  }".into(),
                "  l1 < l2".into(),
            ],
        },
        MigratedFn {
            name: "__py_wc_run".into(),
            params: vec![
                ("buf".into(), MType::Slice { is_mut: true, elem: Box::new(MType::U8) }),
                ("n".into(), MType::Usize),
                ("do_lower".into(), MType::Bool),
                ("strip_chars".into(), MType::Struct("str".into())),
                ("top_k".into(), MType::Usize),
                ("count_first".into(), MType::Bool),
            ],
            cpp_vec_params: BTreeSet::new(),
            ret: MType::I32,
            body_lines: vec![
                "  if do_lower {".into(),
                "    let mut k: usize = 0usize".into(),
                "    while k < n { buf[k] = __py_wc_lower(buf[k]); k = k + 1usize }".into(),
                "  }".into(),
                "  region wt {".into(),
                "    let cap: usize = 65536usize".into(),
                "    let mut offs = alloc<usize>(cap) in wt".into(),
                "    let mut lens = alloc<usize>(cap) in wt".into(),
                "    let mut cnts = alloc<i64>(cap) in wt".into(),
                "    let mut nw: usize = 0usize".into(),
                "    let mut i: usize = 0usize".into(),
                "    while i < n {".into(),
                "      while i < n && __py_wc_ws(buf[i]) { i = i + 1usize }".into(),
                "      let mut s: usize = i".into(),
                "      while i < n && !__py_wc_ws(buf[i]) { i = i + 1usize }".into(),
                "      let mut e: usize = i".into(),
                "      while s < e && __py_wc_strip(buf[s], strip_chars) { s = s + 1usize }".into(),
                "      while e > s && __py_wc_strip(buf[e - 1usize], strip_chars) { e = e - 1usize }".into(),
                "      if s < e {".into(),
                "        let wl: usize = e - s".into(),
                "        let mut found: usize = nw".into(),
                "        let mut j: usize = 0usize".into(),
                "        while j < nw {".into(),
                "          if __py_wc_eq(buf, offs[j], lens[j], s, wl) { found = j; break }".into(),
                "          j = j + 1usize".into(),
                "        }".into(),
                "        if found < nw { cnts[found] = cnts[found] + 1i64 } else if nw < cap { offs[nw] = s; lens[nw] = wl; cnts[nw] = 1i64; nw = nw + 1usize } else { eprintln(\"this program counts at most 65536 different words\"); return 1i32 }".into(),
                "      }".into(),
                "    }".into(),
                "    let mut order = alloc<usize>(if nw > 0usize { nw } else { 1usize }) in wt".into(),
                "    let mut m: usize = 0usize".into(),
                "    while m < nw { order[m] = m; m = m + 1usize }".into(),
                "    let mut a: usize = 0usize".into(),
                "    while a < nw {".into(),
                "      let mut best: usize = a".into(),
                "      let mut b: usize = a + 1usize".into(),
                "      while b < nw {".into(),
                "        if __py_wc_lt(buf, offs[order[b]], lens[order[b]], cnts[order[b]], offs[order[best]], lens[order[best]], cnts[order[best]]) { best = b }".into(),
                "        b = b + 1usize".into(),
                "      }".into(),
                "      let tmp: usize = order[a]; order[a] = order[best]; order[best] = tmp".into(),
                "      a = a + 1usize".into(),
                "    }".into(),
                "    let lim: usize = if top_k > 0usize && top_k < nw { top_k } else { nw }".into(),
                // The input holds under 1 MiB, so a word, its count, a space and a newline always fit.
                "    let mut out = alloc<u8>(1048640usize) in wt".into(),
                "    let mut r: usize = 0usize".into(),
                "    while r < lim {".into(),
                "      let idx: usize = order[r]".into(),
                "      let mut p: usize = 0usize".into(),
                "      let mut c: i64 = cnts[idx]".into(),
                "      let mut d = alloc<u8>(32usize) in wt".into(),
                "      let mut dn: usize = 0usize".into(),
                "      if count_first {".into(),
                "        if c == 0i64 { d[0usize] = 48u8; dn = 1usize }".into(),
                "        while c > 0i64 { d[dn] = (48i64 + (c % 10i64)) as u8; c = c / 10i64; dn = dn + 1usize }".into(),
                "        let mut q: usize = dn".into(),
                "        while q > 0usize { q = q - 1usize; out[p] = d[q]; p = p + 1usize }".into(),
                "        out[p] = 32u8; p = p + 1usize".into(),
                "        let mut z: usize = 0usize".into(),
                "        while z < lens[idx] { out[p] = buf[offs[idx] + z]; p = p + 1usize; z = z + 1usize }".into(),
                "      } else {".into(),
                "        let mut z: usize = 0usize".into(),
                "        while z < lens[idx] { out[p] = buf[offs[idx] + z]; p = p + 1usize; z = z + 1usize }".into(),
                "        out[p] = 32u8; p = p + 1usize".into(),
                "        if c == 0i64 { d[0usize] = 48u8; dn = 1usize }".into(),
                "        while c > 0i64 { d[dn] = (48i64 + (c % 10i64)) as u8; c = c / 10i64; dn = dn + 1usize }".into(),
                "        let mut q: usize = dn".into(),
                "        while q > 0usize { q = q - 1usize; out[p] = d[q]; p = p + 1usize }".into(),
                "      }".into(),
                "      out[p] = 10u8; p = p + 1usize".into(),
                "      let _w = write_stdout_bytes(&out[0usize..p])".into(),
                "      r = r + 1usize".into(),
                "    }".into(),
                "  }".into(),
                "  0i32".into(),
            ],
        },
        MigratedFn {
            name: "main".into(),
            params: Vec::new(),
            cpp_vec_params: BTreeSet::new(),
            ret: MType::I32,
            body_lines,
        },
    ];

    Some(MigratedModule {
        lang: SrcLang::Python,
        structs: Vec::new(),
        fns,
        py_consts: Vec::new(),
        needs_py_floordiv: false,
        needs_py_floormod: false,
        needs_py_ffloormod: false,
        needs_py_ipow: false,
        needs_py_fminmax: false,
        needs_py_id_i64: false,
        needs_py_str_helpers: false,
        needs_c_le_helpers: false,
        rust_option_types: BTreeSet::new(),
        needs_rust_utf8_iter: false,
    })
}

fn parse_python_module(src: &str) -> Result<MigratedModule, String> {
    let known_structs = BTreeSet::new();
    let mut fns = Vec::new();
    let mut py_consts: Vec<(String, MType, String)> = Vec::new();
    let mut py_aliases: Vec<(String, String)> = Vec::new();
    let mut raw_fns: Vec<PyRawFn> = Vec::new();
    let mut py_helpers = PyHelpersNeeded::default();
    let mut cur_class: Option<String> = None;
    let mut py_class_fields: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut fn_owner_class: BTreeMap<String, String> = BTreeMap::new();
    let lines: Vec<&str> = src.lines().collect();
    let mut i = 0usize;

    while i < lines.len() {
        let raw_line = lines[i];
        let trimmed = raw_line.trim();
        let col0 = !raw_line.starts_with(' ') && !raw_line.starts_with('\t');
        if col0 && !trimmed.is_empty() && !trimmed.starts_with('#') {
            if let Some(rest) = trimmed.strip_prefix("class ") {
                let cname: String = rest
                    .trim()
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                if is_py_ident(&cname) {
                    py_class_fields.entry(cname.clone()).or_default();
                    cur_class = Some(cname);
                }
                i += 1;
                continue;
            } else if !trimmed.starts_with("def ") && !trimmed.starts_with('@') {
                cur_class = None;
            }
        }
        if col0
            && !trimmed.starts_with("def ")
            && !trimmed.starts_with("class ")
            && !trimmed.starts_with('#')
            && !trimmed.starts_with("__")
            && !trimmed.starts_with("\"\"\"")
            && !trimmed.starts_with("'''")
        {
            let code = strip_py_inline_comment(trimmed).trim();
            if let Some((lhs, rhs)) = code.split_once('=') {
                let name = lhs.trim();
                let val_raw = rhs.trim();
                if !name.is_empty()
                    && !val_raw.is_empty()
                    && !val_raw.starts_with('=')
                    && name
                        .chars()
                        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
                    && name.chars().next().is_some_and(|c| c.is_ascii_uppercase())
                    && val_raw
                        .chars()
                        .all(|c| c.is_ascii_digit() || matches!(c, '.' | '+' | '-' | '*' | '/' | ' ' | '(' | ')'))
                {
                    let val_ph = translate_py_expr_ctx(
                        val_raw,
                        &mut py_helpers,
                        &BTreeSet::new(),
                        &BTreeSet::new(),
                    );
                    let cty = if val_raw.contains('.') || val_raw.contains('/') {
                        MType::F64
                    } else {
                        MType::I64
                    };
                    py_consts.push((name.to_string(), cty, val_ph));
                    i += 1;
                    continue;
                }
                if is_py_ident(name) && is_py_ident(val_raw) && !val_raw.starts_with('=') {
                    py_aliases.push((name.to_string(), val_raw.to_string()));
                    i += 1;
                    continue;
                }
            }
        }
        if let Some(rest) = trimmed.strip_prefix("def ") {
            if let (Some(lp), Some(rp)) = (rest.find('('), rest.rfind(')')) {
                let fname = rest[..lp].trim().to_string();
                let params_raw = rest[lp + 1..rp].trim();
                let after_rp = rest[rp + 1..].trim();
                let has_ret_annot = after_rp.strip_prefix("->").is_some();
                let annot_ret = if let Some(ar) = after_rp.strip_prefix("->") {
                    let rstr = ar.trim().trim_end_matches(':').trim();
                    parse_python_type(rstr, &known_structs).unwrap_or(MType::F64)
                } else {
                    MType::F64
                };
                let raw_params = parse_py_param_list(params_raw);
                let vararg_name = split_top_level_commas(params_raw)
                    .into_iter()
                    .find_map(|raw| {
                        let p = raw.trim();
                        if let Some(r) = p.strip_prefix('*') {
                            let rn = r.trim();
                            if !rn.starts_with('*') && is_py_ident(rn) {
                                return Some(rn.to_string());
                            }
                        }
                        None
                    });
                let def_ind: usize = lines[i]
                    .chars()
                    .take_while(|c| *c == ' ' || *c == '\t')
                    .map(|c| if c == '\t' { 4 } else { 1 })
                    .sum();
                i += 1;
                // Collect indented body lines using exact raw column indentation.
                // Skip standalone single-line or multi-line docstrings.
                let mut raw_body: Vec<(usize, String)> = Vec::new();
                let mut in_docstring: Option<&'static str> = None;
                while i < lines.len() {
                    let l = lines[i];
                    let lt = l.trim();
                    if let Some(delim) = in_docstring {
                        if lt.contains(delim) {
                            in_docstring = None;
                        }
                        i += 1;
                        continue;
                    }
                    if lt.is_empty() || lt.starts_with('#') {
                        i += 1;
                        continue;
                    }
                    let ind: usize = l
                        .chars()
                        .take_while(|c| *c == ' ' || *c == '\t')
                        .map(|c| if c == '\t' { 4 } else { 1 })
                        .sum();
                    if ind <= def_ind {
                        break;
                    }
                    if let Some(delim) = if lt.starts_with("\"\"\"") {
                        Some("\"\"\"")
                    } else if lt.starts_with("'''") {
                        Some("'''")
                    } else {
                        None
                    } {
                        let after_open = &lt[delim.len()..];
                        if !after_open.contains(delim) {
                            in_docstring = Some(delim);
                        }
                        i += 1;
                        continue;
                    }
                    let mut code = strip_py_inline_comment(lt).trim().to_string();
                    while py_delim_balance(&code) > 0 && i + 1 < lines.len() {
                        i += 1;
                        let cont = strip_py_inline_comment(lines[i].trim()).trim();
                        if !cont.is_empty() {
                            code.push(' ');
                            code.push_str(cont);
                        }
                    }
                    if raw_body.is_empty()
                        && code.len() >= 2
                        && (code.starts_with('\'') || code.starts_with('"'))
                        && skip_py_quote(code.as_bytes(), 0) == Some(code.len())
                    {
                        i += 1;
                        continue;
                    }
                    if !code.is_empty() {
                        if let Some((hdr, tail)) = split_py_inline_suite(&code) {
                            raw_body.push((ind, hdr.to_string()));
                            raw_body.push((ind + 4, tail.to_string()));
                        } else {
                            raw_body.push((ind, code));
                        }
                    }
                    i += 1;
                }
                if let Some(ref cname) = cur_class {
                    if raw_params.first().is_some_and(|p| p.name == "self") {
                        fn_owner_class.insert(fname.clone(), cname.clone());
                        let fset = py_class_fields.entry(cname.clone()).or_default();
                        for (_, c) in &raw_body {
                            let mut from = 0usize;
                            while let Some(rel) = c[from..].find("self.") {
                                let pos = from + rel;
                                let prev_ok = pos == 0
                                    || !(c.as_bytes()[pos - 1].is_ascii_alphanumeric()
                                        || c.as_bytes()[pos - 1] == b'_');
                                if prev_ok {
                                    let field: String = c[pos + 5..]
                                        .chars()
                                        .take_while(|ch| ch.is_ascii_alphanumeric() || *ch == '_')
                                        .collect();
                                    let after = c[pos + 5 + field.len()..].trim_start();
                                    if is_py_ident(&field) && !after.starts_with('(') {
                                        fset.insert(field);
                                    }
                                }
                                from = pos + 5;
                            }
                        }
                    }
                }
                raw_fns.push(PyRawFn {
                    fname,
                    raw_params,
                    vararg_name,
                    has_ret_annot,
                    annot_ret,
                    raw_body,
                });
                continue;
            }
        }
        i += 1;
    }

    // Pass 1: infer signatures for every function.
    let mut fn_sigs: BTreeMap<String, PyFnSig> = BTreeMap::new();
    for rf in &raw_fns {
        let mut sig = infer_py_fn_sig(
            &rf.raw_params,
            &rf.raw_body,
            rf.has_ret_annot,
            &rf.annot_ret,
            &known_structs,
            &py_consts,
        );
        if let Some(cname) = fn_owner_class.get(&rf.fname) {
            if let Some(p0) = sig.params.first_mut() {
                if p0.0 == "self" {
                    p0.1 = MType::Ref {
                        is_mut: true,
                        elem: Box::new(MType::Struct(cname.clone())),
                    };
                }
            }
            if !rf.has_ret_annot && !py_body_has_value_return(&rf.raw_body) {
                sig.ret_ty = MType::Void;
            }
        }
        fn_sigs.insert(rf.fname.clone(), sig);
    }
    // Pass 1b: propagate optional `= None` kinds across forwarding callers (e.g. wrapper passes `hi` to callee).
    for _ in 0..4 {
        let mut updates: Vec<(String, String, PyOptKind)> = Vec::new();
        for rf in &raw_fns {
            let Some(csig) = fn_sigs.get(&rf.fname) else {
                continue;
            };
            if !csig.is_seq_int {
                continue;
            }
            for (_, code) in &rf.raw_body {
                for (callee_name, callee_sig) in &fn_sigs {
                    if callee_name == &rf.fname || callee_sig.opt_params.is_empty() {
                        continue;
                    }
                    let needle = format!("{callee_name}(");
                    let Some(pos) = code.find(&needle) else {
                        continue;
                    };
                    let lp = pos + callee_name.len();
                    let Some(rp) = find_matching_delim(code, lp, '(', ')') else {
                        continue;
                    };
                    for (idx, arg) in split_top_level_commas(&code[lp + 1..rp]).into_iter().enumerate() {
                        let at = arg.trim();
                        if let Some(cp) = callee_sig.raw_params.get(idx) {
                            if let Some(&kind) = callee_sig.opt_params.get(&cp.name) {
                                if !csig.opt_params.contains_key(at)
                                    && csig.raw_params.iter().any(|rp| rp.name == at && rp.default.as_deref() == Some("None"))
                                {
                                    updates.push((rf.fname.clone(), at.to_string(), kind));
                                }
                            }
                        }
                    }
                }
            }
        }
        // Also propagate mutable dynamic slice length params and slice-int signatures across helpers.
        let mut len_updates: Vec<(String, String)> = Vec::new();
        let mut slice_updates: Vec<(String, String, bool)> = Vec::new();
        for rf in &raw_fns {
            let Some(csig) = fn_sigs.get(&rf.fname) else {
                continue;
            };
            let all_untyped = csig.raw_params.iter().all(|p| p.annot.is_none());
            for (_, code) in &rf.raw_body {
                for (callee_name, callee_sig) in &fn_sigs {
                    if callee_name == &rf.fname {
                        continue;
                    }
                    let needle = format!("{callee_name}(");
                    let Some(pos) = code.find(&needle) else {
                        continue;
                    };
                    let prev_ok = pos == 0
                        || !(code.as_bytes()[pos - 1].is_ascii_alphanumeric()
                            || code.as_bytes()[pos - 1] == b'_');
                    if !prev_ok {
                        continue;
                    }
                    let lp = pos + callee_name.len();
                    let Some(rp) = find_matching_delim(code, lp, '(', ')') else {
                        continue;
                    };
                    let args = split_top_level_commas(&code[lp + 1..rp]);
                    if let Some((ref callee_sl, _)) = callee_sig.insert_len_param {
                        if csig.is_seq_int {
                            if let Some(cidx) = callee_sig.raw_params.iter().position(|p| &p.name == callee_sl) {
                                if let Some(arg) = args.get(cidx) {
                                    let at = arg.trim();
                                    if csig.insert_len_param.is_none()
                                        && csig.raw_params.iter().any(|rp| rp.name == at)
                                    {
                                        len_updates.push((rf.fname.clone(), at.to_string()));
                                    }
                                }
                            }
                        }
                    }
                    if all_untyped && callee_sig.is_seq_int {
                        for (cidx, crp) in callee_sig.raw_params.iter().enumerate() {
                            if !callee_sig.slice_params.contains(&crp.name) {
                                continue;
                            }
                            let c_mut = callee_sig
                                .params
                                .iter()
                                .find(|(n, _)| n == &crp.name)
                                .is_some_and(|(_, ty)| matches!(ty, MType::Slice { is_mut: true, .. }));
                            if let Some(arg) = args.get(cidx) {
                                let at = arg.trim();
                                let already_mut = csig
                                    .params
                                    .iter()
                                    .find(|(n, _)| n == at)
                                    .is_some_and(|(_, ty)| matches!(ty, MType::Slice { is_mut: true, .. }));
                                if csig.raw_params.iter().any(|rp| rp.name == at)
                                    && (!csig.is_seq_int
                                        || !csig.slice_params.contains(at)
                                        || (c_mut && !already_mut))
                                {
                                    slice_updates.push((rf.fname.clone(), at.to_string(), c_mut));
                                }
                            }
                        }
                    }
                }
            }
        }
        let mut slice_sig_changed = false;
        for (fname, pname, need_mut) in slice_updates {
            if let Some(sig) = fn_sigs.get_mut(&fname) {
                let mut changed = false;
                if !sig.is_seq_int {
                    sig.is_seq_int = true;
                    changed = true;
                    for (pn, pty) in &mut sig.params {
                        if *pty == MType::F64 {
                            *pty = MType::I64;
                            sig.int_params.insert(pn.clone());
                        }
                    }
                    if let Some(rf_match) = raw_fns.iter().find(|r| r.fname == fname) {
                        if !rf_match.has_ret_annot && sig.insert_len_param.is_none() {
                            sig.ret_ty = if py_body_has_value_return(&rf_match.raw_body) {
                                MType::I64
                            } else {
                                MType::Void
                            };
                        }
                    }
                }
                if !sig.slice_params.contains(&pname) {
                    sig.slice_params.insert(pname.clone());
                    sig.int_params.remove(&pname);
                    if let Some((_, pty)) = sig.params.iter_mut().find(|(n, _)| n == &pname) {
                        *pty = MType::Slice {
                            is_mut: need_mut,
                            elem: Box::new(MType::I64),
                        };
                    }
                    changed = true;
                } else if need_mut {
                    if let Some((_, MType::Slice { is_mut, .. })) = sig.params.iter_mut().find(|(n, _)| n == &pname) {
                        if !*is_mut {
                            *is_mut = true;
                            changed = true;
                        }
                    }
                }
                if changed {
                    slice_sig_changed = true;
                }
            }
        }
        let mut dyn_len_added = false;
        for (fname, pname) in len_updates {
            if let Some(sig) = fn_sigs.get_mut(&fname) {
                if sig.insert_len_param.is_some() {
                    continue;
                }
                let len_name = format!("__mig_len_{pname}");
                sig.insert_len_param = Some((pname.clone(), len_name.clone()));
                sig.slice_params.insert(pname.clone());
                sig.int_params.remove(&pname);
                if let Some(pos) = sig.params.iter().position(|(n, _)| n == &pname) {
                    sig.params[pos].1 = MType::Slice {
                        is_mut: true,
                        elem: Box::new(MType::I64),
                    };
                    sig.params.insert(pos + 1, (len_name, MType::Usize));
                }
                if let Some(rf_match) = raw_fns.iter().find(|r| r.fname == fname) {
                    sig.ret_ty = if py_body_has_value_return(&rf_match.raw_body) {
                        MType::Tuple(vec![MType::I64, MType::Usize])
                    } else {
                        MType::Usize
                    };
                }
                dyn_len_added = true;
            }
        }
        if updates.is_empty() && !dyn_len_added && !slice_sig_changed {
            break;
        }
        for (fname, pname, kind) in updates {
            if let Some(sig) = fn_sigs.get_mut(&fname) {
                if sig.opt_params.contains_key(&pname) {
                    continue;
                }
                sig.opt_params.insert(pname.clone(), kind);
                if let Some(pos) = sig.params.iter().position(|(n, _)| n == &pname) {
                    let ty = match kind {
                        PyOptKind::NoneInt => {
                            sig.int_params.insert(pname.clone());
                            MType::I64
                        }
                        PyOptKind::NoneCallback => {
                            sig.int_params.remove(&pname);
                            MType::FnPtr(vec![MType::I64], Box::new(MType::I64))
                        }
                    };
                    sig.params[pos].1 = ty;
                    sig.params.insert(pos, (format!("has_{pname}"), MType::Bool));
                }
            }
        }
    }

    // Pass 1c: promote untyped 1-param callbacks passed via `key=<fn>` to `i64 -> i64`.
    let mut key_cb_fns: BTreeSet<String> = BTreeSet::new();
    for rf in &raw_fns {
        for (_, code) in &rf.raw_body {
            let Some(kpos) = code.find("key=") else {
                continue;
            };
            let after = code[kpos + 4..].trim_start();
            let end_ident = after
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(after.len());
            let cand = &after[..end_ident];
            if !cand.is_empty() && cand != "None" && fn_sigs.contains_key(cand) {
                key_cb_fns.insert(cand.to_string());
            }
        }
    }
    for cb_name in key_cb_fns {
        let has_float = raw_fns
            .iter()
            .find(|rf| rf.fname == cb_name)
            .is_some_and(|rf| {
                rf.raw_body.iter().any(|(_, c)| {
                    let b = c.as_bytes();
                    (1..b.len().saturating_sub(1))
                        .any(|i| b[i] == b'.' && b[i - 1].is_ascii_digit() && b[i + 1].is_ascii_digit())
                })
            });
        if has_float {
            continue;
        }
        if let Some(sig) = fn_sigs.get_mut(&cb_name) {
            if sig.params.len() == 1
                && sig.raw_params.iter().all(|p| p.annot.is_none())
                && sig.params[0].1 == MType::F64
                && sig.ret_ty == MType::F64
            {
                let pname = sig.params[0].0.clone();
                sig.params[0].1 = MType::I64;
                sig.ret_ty = MType::I64;
                sig.is_seq_int = true;
                sig.int_params.insert(pname);
            }
        }
    }
    // Pass 2: lower each function body.
    for rf in raw_fns {
        if let Some(mfn) = try_lower_py_kway_merge(&rf) {
            fns.push(mfn);
            continue;
        }
        if let Some(mfn) = try_lower_py_bounded_topk(&rf) {
            fns.push(mfn);
            continue;
        }
        let sig = fn_sigs.get(&rf.fname).cloned().unwrap_or_else(|| PyFnSig {
            raw_params: Vec::new(),
            params: Vec::new(),
            insert_len_param: None,
            opt_params: BTreeMap::new(),
            int_params: BTreeSet::new(),
            slice_params: BTreeSet::new(),
            ret_ty: MType::F64,
            is_seq_int: false,
        });
        let fname = rf.fname;
        let has_ret_annot = rf.has_ret_annot;
        let mut ret_ty = sig.ret_ty.clone();
        let params = sig.params.clone();
        let mut declared: BTreeSet<String> = BTreeSet::new();
        let mut param_names: BTreeSet<String> = BTreeSet::new();
        let mut mut_params: BTreeSet<String> = BTreeSet::new();
        let mut hoisted_locals: BTreeMap<String, (&'static str, &'static str)> = BTreeMap::new();
        let mut byte_slice_vars: BTreeSet<String> = BTreeSet::new();
        let mut byte_vars: BTreeSet<String> = BTreeSet::new();
        let mut int_vars: BTreeSet<String> = sig.int_params.clone();
        let mut inferred_tuple_arity: Option<usize> = None;
        for (pn, pty) in &params {
            if matches!(pty, MType::Slice { elem, .. } if **elem == MType::U8) {
                byte_slice_vars.insert(pn.clone());
            }
            param_names.insert(pn.clone());
            declared.insert(pn.clone());
        }
        let raw_body = expand_py_single_line_suites(&rf.raw_body);
        let float_ctx = !sig.is_seq_int
            && !params.is_empty()
            && params.iter().all(|(_, ty)| *ty == MType::F64);
        let mut body_lines = Vec::new();
        let mut open_blocks: Vec<(usize, usize, Option<String>)> = Vec::new();
        for (raw_ind, code) in &raw_body {
            while let Some(&(top_ind, top_depth, _)) = open_blocks.last() {
                if *raw_ind <= top_ind {
                    let (_, _, epilogue) = open_blocks.pop().unwrap();
                    if let Some(ep) = epilogue {
                        body_lines.push(format!("{}{ep}", "  ".repeat(top_depth + 1)));
                    }
                    let continues_if = *raw_ind == top_ind
                        && (code.starts_with("else:") || code.starts_with("elif "));
                    if !continues_if {
                        body_lines.push(format!("{}}}", "  ".repeat(top_depth)));
                    }
                } else {
                    break;
                }
            }
            let depth = open_blocks.len() + 1;
            let pad = "  ".repeat(depth);
            if code.starts_with("yield ")
                || code == "yield"
                || code.starts_with("try:")
                || code.starts_with("except ")
                || code == "except:"
            {
                return Err(format!(
                    "unsupported Python construct in `{fname}`: `{code}`"
                ));
            }
            if code.starts_with("raise ") {
                body_lines.push(format!("{pad}assert(false)"));
                continue;
            }
            if let Some(assert_rest) = code.strip_prefix("assert ") {
                let cond_raw = split_top_level_commas(assert_rest.trim())
                    .into_iter()
                    .next()
                    .unwrap_or("")
                    .trim();
                if !cond_raw.is_empty() {
                    let cond = translate_py_expr_full(
                        cond_raw,
                        &mut py_helpers,
                        &byte_slice_vars,
                        &byte_vars,
                        &int_vars,
                        ret_ty == MType::F64,
                    );
                    body_lines.push(format!("{pad}assert({cond})"));
                    continue;
                }
            }
            if let Some(join_lines) = try_lower_py_join_genexpr(
                code,
                &pad,
                body_lines.len(),
                &mut py_helpers,
                &byte_slice_vars,
                &byte_vars,
                &int_vars,
                &mut declared,
                ret_ty == MType::F64,
            ) {
                body_lines.extend(join_lines);
                continue;
            }
            if let Some(ins_lines) = try_lower_py_list_insert(
                code,
                &pad,
                sig.insert_len_param.as_ref(),
                &mut py_helpers,
                &byte_slice_vars,
                &byte_vars,
                &int_vars,
            ) {
                if let Some((_, ref ln)) = sig.insert_len_param {
                    mut_params.insert(ln.clone());
                }
                body_lines.extend(ins_lines);
                continue;
            }
            if let Some(dyn_lines) = try_lower_py_list_append_or_pop(
                code,
                &pad,
                sig.insert_len_param.as_ref(),
                &mut py_helpers,
                &byte_slice_vars,
                &byte_vars,
                &mut int_vars,
                &mut declared,
            ) {
                if let Some((_, ref ln)) = sig.insert_len_param {
                    mut_params.insert(ln.clone());
                }
                body_lines.extend(dyn_lines);
                continue;
            }
            if let Some(for_rest) = code.strip_prefix("for ").and_then(|x| x.strip_suffix(':')) {
                        if let Some((raw_var, iter)) = for_rest.split_once(" in ") {
                            let raw_var = raw_var.trim();
                            let var = if raw_var == "_" { "__mig_unused_i" } else { raw_var };
                            let iter = iter.trim();
                            declared.insert(var.to_string());
                            if let Some(rev_inner) = iter
                                .strip_prefix("reversed(range(")
                                .and_then(|x| x.strip_suffix("))"))
                            {
                                int_vars.insert(var.to_string());
                                let rparts: Vec<&str> = split_top_level_commas(rev_inner);
                                if rparts.len() == 1 {
                                    let hi = translate_py_expr_full(rparts[0], &mut py_helpers, &byte_slice_vars, &byte_vars, &int_vars, float_ctx);
                                    body_lines.push(format!("{pad}let mut {var}: i64 = {hi}"));
                                    body_lines.push(format!("{pad}while {var} > 0i64 {{"));
                                    body_lines.push(format!("{pad}  {var} -= 1i64"));
                                    open_blocks.push((*raw_ind, depth, None));
                                    continue;
                                } else if rparts.len() == 2 {
                                    let lo = translate_py_expr_full(rparts[0], &mut py_helpers, &byte_slice_vars, &byte_vars, &int_vars, float_ctx);
                                    let hi = translate_py_expr_full(rparts[1], &mut py_helpers, &byte_slice_vars, &byte_vars, &int_vars, float_ctx);
                                    body_lines.push(format!("{pad}let mut {var}: i64 = {hi}"));
                                    body_lines.push(format!("{pad}while {var} > {lo} {{"));
                                    body_lines.push(format!("{pad}  {var} -= 1i64"));
                                    open_blocks.push((*raw_ind, depth, None));
                                    continue;
                                }
                            }
                            if let Some(rng) = iter
                                .strip_prefix("range(")
                                .and_then(|x| x.strip_suffix(')'))
                            {
                                let rparts: Vec<&str> = rng.split(',').collect();
                                if rparts.len() == 1 {
                                    let hi = translate_py_expr_ctx(rparts[0], &mut py_helpers, &byte_slice_vars, &byte_vars);
                                    body_lines.push(format!("{pad}for {var} in 0i64..{hi} {{"));
                                    open_blocks.push((*raw_ind, depth, None));
                                } else if rparts.len() == 2 {
                                    let lo = translate_py_expr_ctx(rparts[0], &mut py_helpers, &byte_slice_vars, &byte_vars);
                                    let hi = translate_py_expr_ctx(rparts[1], &mut py_helpers, &byte_slice_vars, &byte_vars);
                                    body_lines.push(format!("{pad}for {var} in {lo}..{hi} {{"));
                                    open_blocks.push((*raw_ind, depth, None));
                                } else {
                                    let lo = translate_py_expr_ctx(rparts[0], &mut py_helpers, &byte_slice_vars, &byte_vars);
                                    let hi = translate_py_expr_ctx(rparts[1], &mut py_helpers, &byte_slice_vars, &byte_vars);
                                    let st = translate_py_expr_ctx(rparts[2], &mut py_helpers, &byte_slice_vars, &byte_vars);
                                    let cmp = if st.trim().starts_with('-') { ">" } else { "<" };
                                    body_lines.push(format!("{pad}let mut {var}: i64 = {lo}"));
                                    body_lines.push(format!("{pad}while {var} {cmp} {hi} {{"));
                                    open_blocks.push((*raw_ind, depth, Some(format!("{var} += {st}"))));
                                }
                                continue;
                            }
                            // Python `for i, x in enumerate(xs[, start]):`
                            if let Some(enum_inner) = iter
                                .strip_prefix("enumerate(")
                                .and_then(|x| x.strip_suffix(')'))
                            {
                                let vparts = split_top_level_commas(raw_var);
                                let eparts = split_top_level_commas(enum_inner);
                                if vparts.len() == 2 && (eparts.len() == 1 || eparts.len() == 2) {
                                    let idx_raw = vparts[0].trim();
                                    let val_raw = vparts[1].trim();
                                    let src_raw = eparts[0].trim();
                                    let src_ph = translate_py_expr_ctx(src_raw, &mut py_helpers, &byte_slice_vars, &byte_vars);
                                    let start_ph = if eparts.len() == 2 {
                                        let sp = eparts[1].trim();
                                        let sp = sp.strip_prefix("start=").unwrap_or(sp).trim();
                                        translate_py_expr_ctx(sp, &mut py_helpers, &byte_slice_vars, &byte_vars)
                                    } else {
                                        "0i64".to_string()
                                    };
                                    body_lines.push(format!("{pad}for __mig_i in 0usize..{src_ph}.len {{"));
                                    if idx_raw != "_" {
                                        declared.insert(idx_raw.to_string());
                                        if eparts.len() == 2 {
                                            body_lines.push(format!("{pad}  let {idx_raw}: i64 = (__mig_i as i64) + ({start_ph})"));
                                        } else {
                                            body_lines.push(format!("{pad}  let {idx_raw}: i64 = __mig_i as i64"));
                                        }
                                    }
                                    if val_raw != "_" {
                                        declared.insert(val_raw.to_string());
                                        if byte_slice_vars.contains(src_raw) {
                                            byte_vars.insert(val_raw.to_string());
                                        }
                                        body_lines.push(format!("{pad}  let {val_raw} = {src_ph}[__mig_i]"));
                                    }
                                    open_blocks.push((*raw_ind, depth, None));
                                    continue;
                                }
                            }
                            // Python `for v0, v1[, ...] in zip(s0, s1[, ...]):`
                            if let Some(zip_inner) = iter
                                .strip_prefix("zip(")
                                .and_then(|x| x.strip_suffix(')'))
                            {
                                let vparts = split_top_level_commas(raw_var);
                                let zparts = split_top_level_commas(zip_inner);
                                if vparts.len() >= 2 && vparts.len() == zparts.len() {
                                    let z_phs: Vec<String> = zparts
                                        .iter()
                                        .map(|zp| {
                                            translate_py_expr_ctx(
                                                zp.trim(),
                                                &mut py_helpers,
                                                &byte_slice_vars,
                                                &byte_vars,
                                            )
                                        })
                                        .collect();
                                    body_lines.push(format!("{pad}let mut __mig_zn: usize = {}.len", z_phs[0]));
                                    for zp_ph in &z_phs[1..] {
                                        body_lines.push(format!("{pad}if {zp_ph}.len < __mig_zn {{"));
                                        body_lines.push(format!("{pad}  __mig_zn = {zp_ph}.len"));
                                        body_lines.push(format!("{pad}}}"));
                                    }
                                    body_lines.push(format!("{pad}for __mig_i in 0usize..__mig_zn {{"));
                                    for (vp, (zp_raw, zp_ph)) in vparts.iter().zip(zparts.iter().zip(z_phs.iter())) {
                                        let vname = vp.trim();
                                        if vname == "_" {
                                            continue;
                                        }
                                        declared.insert(vname.to_string());
                                        if byte_slice_vars.contains(zp_raw.trim()) {
                                            byte_vars.insert(vname.to_string());
                                        }
                                        body_lines.push(format!("{pad}  let {vname} = {zp_ph}[__mig_i]"));
                                    }
                                    open_blocks.push((*raw_ind, depth, None));
                                    continue;
                                }
                            }
                            // Iteration over a Python list/bytes/str slice: `for x in xs:`
                            let iter_ph = translate_py_expr_ctx(iter, &mut py_helpers, &byte_slice_vars, &byte_vars);
                            if byte_slice_vars.contains(iter) {
                                byte_vars.insert(var.to_string());
                            }
                            body_lines.push(format!("{pad}for __mig_i in 0usize..{iter_ph}.len {{"));
                            body_lines.push(format!("{pad}  let {var} = {iter_ph}[__mig_i]"));
                            open_blocks.push((*raw_ind, depth, None));
                            continue;
                        }
                    }
                    if let Some(cond) = code.strip_prefix("while ").and_then(|x| x.strip_suffix(':')) {
                        let cond_s = lower_py_cond_truthiness(
                            &rewrite_py_none_checks(cond, &sig.opt_params),
                            &int_vars,
                            &sig.slice_params,
                            sig.insert_len_param.as_ref(),
                        );
                        body_lines.push(format!(
                            "{pad}while {} {{",
                            translate_py_expr_full(&cond_s, &mut py_helpers, &byte_slice_vars, &byte_vars, &int_vars, float_ctx)
                        ));
                        open_blocks.push((*raw_ind, depth, None));
                        continue;
                    }
                    if let Some(cond) = code.strip_prefix("if ").and_then(|x| x.strip_suffix(':')) {
                        let cond_s = lower_py_cond_truthiness(
                            &rewrite_py_none_checks(cond, &sig.opt_params),
                            &int_vars,
                            &sig.slice_params,
                            sig.insert_len_param.as_ref(),
                        );
                        body_lines.push(format!(
                            "{pad}if {} {{",
                            translate_py_expr_full(&cond_s, &mut py_helpers, &byte_slice_vars, &byte_vars, &int_vars, float_ctx)
                        ));
                        open_blocks.push((*raw_ind, depth, None));
                        continue;
                    }
                    if let Some(cond) = code.strip_prefix("elif ").and_then(|x| x.strip_suffix(':')) {
                        let cond_s = lower_py_cond_truthiness(
                            &rewrite_py_none_checks(cond, &sig.opt_params),
                            &int_vars,
                            &sig.slice_params,
                            sig.insert_len_param.as_ref(),
                        );
                        body_lines.push(format!(
                            "{pad}}} else if {} {{",
                            translate_py_expr_full(&cond_s, &mut py_helpers, &byte_slice_vars, &byte_vars, &int_vars, float_ctx)
                        ));
                        open_blocks.push((*raw_ind, depth, None));
                        continue;
                    }
                    if code == "else:" {
                        body_lines.push(format!("{pad}}} else {{"));
                        open_blocks.push((*raw_ind, depth, None));
                        continue;
                    }
                    if let Some(rv) = code
                        .strip_prefix("return")
                        .filter(|r| r.is_empty() || r.starts_with(char::is_whitespace) || r.starts_with('('))
                    {
                        let rv = rv.trim();
                        if rv.is_empty() {
                            body_lines.push(format!("{pad}return"));
                        } else if let Some((kind, red_lines)) = try_lower_py_genexpr_reduction(
                            rv,
                            "__mig_sum",
                            true,
                            &pad,
                            &mut py_helpers,
                            &byte_slice_vars,
                            &mut byte_vars,
                        ) {
                            let target = if kind == "sum" || kind == "min" || kind == "max" { "__mig_sum" } else { "__mig_pred" };
                            if target == "__mig_sum" {
                                body_lines.extend(red_lines);
                            } else {
                                for line in red_lines {
                                    body_lines.push(line.replace("__mig_sum", "__mig_pred"));
                                }
                            }
                            body_lines.push(format!("{pad}return {target}"));
                        } else {
                            let top_parts = split_top_level_commas(rv);
                            let paren_inner = rv
                                .strip_prefix('(')
                                .and_then(|x| x.strip_suffix(')'))
                                .filter(|_| find_matching_delim(rv, 0, '(', ')') == Some(rv.len() - 1));
                            let paren_parts = paren_inner.map(split_top_level_commas);
                            if top_parts.len() >= 2 {
                                if !has_ret_annot && inferred_tuple_arity.is_none() {
                                    inferred_tuple_arity = Some(top_parts.len());
                                }
                                let elems: Vec<String> = top_parts
                                    .into_iter()
                                    .map(|p| translate_py_expr_full(p, &mut py_helpers, &byte_slice_vars, &byte_vars, &int_vars, float_ctx))
                                    .collect();
                                body_lines.push(format!("{pad}return ({})", elems.join(", ")));
                            } else {
                                if let Some(ref pp) = paren_parts {
                                    if pp.len() >= 2 && !has_ret_annot && inferred_tuple_arity.is_none() {
                                        inferred_tuple_arity = Some(pp.len());
                                    }
                                }
                                body_lines.push(format!(
                                    "{pad}return {}",
                                    if let (Some((_, len_name)), MType::Tuple(ts)) = (&sig.insert_len_param, &ret_ty) {
                                        if ts.len() == 2 && ts[0] == MType::I64 && ts[1] == MType::Usize {
                                            format!(
                                                "({}, {len_name})",
                                                translate_py_expr_full(rv, &mut py_helpers, &byte_slice_vars, &byte_vars, &int_vars, float_ctx)
                                            )
                                        } else {
                                            translate_py_expr_full(rv, &mut py_helpers, &byte_slice_vars, &byte_vars, &int_vars, float_ctx)
                                        }
                                    } else {
                                        translate_py_expr_full(rv, &mut py_helpers, &byte_slice_vars, &byte_vars, &int_vars, float_ctx)
                                    }
                                ));
                            }
                        }
                        continue;
                    }
                    // Compound assignment
                    let mut handled_compound = false;
                    for op in ["+=", "-=", "*=", "/="] {
                        if let Some((l, r)) = code.split_once(op) {
                            let lt = l.trim();
                            if param_names.contains(lt) {
                                mut_params.insert(lt.to_string());
                            }
                            body_lines.push(format!(
                                "{pad}{lt} {op} {}",
                                translate_py_expr_full(r, &mut py_helpers, &byte_slice_vars, &byte_vars, &int_vars, float_ctx)
                            ));
                            handled_compound = true;
                            break;
                        }
                    }
                    if handled_compound {
                        continue;
                    }
                    // Assignment, tuple unpack/swap `a, b = b, a + b`, or typed local `x: int = expr`
                    if let Some((l, r)) = split_py_assign(code) {
                        if !r.starts_with('=') && !l.ends_with(['!', '<', '>']) {
                            let l = l.trim();
                            let lhs_parts = split_top_level_commas(l);
                            let rhs_stripped = r.trim();
                            if l.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') && !l.is_empty() {
                                let is_new = !declared.contains(l);
                                if let Some((_, red_lines)) = try_lower_py_genexpr_reduction(
                                    rhs_stripped,
                                    l,
                                    is_new,
                                    &pad,
                                    &mut py_helpers,
                                    &byte_slice_vars,
                                    &mut byte_vars,
                                ) {
                                    declared.insert(l.to_string());
                                    body_lines.extend(red_lines);
                                    continue;
                                }
                            }
                            let rhs_inner = rhs_stripped
                                .strip_prefix('(')
                                .and_then(|x| x.strip_suffix(')'))
                                .filter(|_| find_matching_delim(rhs_stripped, 0, '(', ')') == Some(rhs_stripped.len() - 1))
                                .unwrap_or(rhs_stripped);
                            let rhs_parts = split_top_level_commas(rhs_inner);
                            if lhs_parts.len() >= 2 && lhs_parts.len() == rhs_parts.len() {
                                for (k, rv) in rhs_parts.iter().enumerate() {
                                    let r_ph = translate_py_expr_ctx(rv, &mut py_helpers, &byte_slice_vars, &byte_vars);
                                    body_lines.push(format!("{pad}let __mig_tmp_{k} = {r_ph}"));
                                }
                                for (k, lv) in lhs_parts.iter().enumerate() {
                                    let lv = lv.trim();
                                    if lv == "_" {
                                        continue;
                                    }
                                    if !lv.contains('[') && param_names.contains(lv) {
                                        mut_params.insert(lv.to_string());
                                    }
                                    if !lv.contains('[') && declared.insert(lv.to_string()) {
                                        body_lines.push(format!("{pad}let mut {lv} = __mig_tmp_{k}"));
                                    } else {
                                        body_lines.push(format!("{pad}{lv} = __mig_tmp_{k}"));
                                    }
                                }
                                continue;
                            }
                            if is_py_byte_operand(r, &byte_slice_vars, &byte_vars) && !l.contains('[') {
                                let vn = l.split_once(':').map(|(a, _)| a.trim()).unwrap_or(l);
                                byte_vars.insert(vn.to_string());
                            }
                            let r_ph = translate_py_expr_full(r, &mut py_helpers, &byte_slice_vars, &byte_vars, &int_vars, float_ctx);
                            if let Some((vn, vt)) = l.split_once(':') {
                                let vn = vn.trim();
                                let pty = parse_python_type(vt.trim(), &known_structs)
                                    .unwrap_or(MType::F64);
                                if pty == MType::I64 {
                                    int_vars.insert(vn.to_string());
                                }
                                if param_names.contains(vn) {
                                    mut_params.insert(vn.to_string());
                                }
                                if declared.insert(vn.to_string()) {
                                    body_lines.push(format!(
                                        "{pad}let mut {vn}: {} = {r_ph}",
                                        pty.to_phase()
                                    ));
                                } else {
                                    body_lines.push(format!("{pad}{vn} = {r_ph}"));
                                }
                            } else if !l.contains('[') && !l.contains('.') && declared.insert(l.to_string()) {
                                let rhs_t = r_ph.trim();
                                let inferred = if rhs_t.ends_with(" as i64)") {
                                    "i64"
                                } else if rhs_t.ends_with(" as f64)") || looks_like_float_lit(rhs_t) {
                                    "f64"
                                } else if rhs_t.chars().all(|c| c.is_ascii_digit() || c == '-')
                                    || rhs_t.starts_with("__py_floordiv(")
                                    || rhs_t.starts_with("__py_floormod(")
                                    || rhs_t.starts_with("__py_ipow(")
                                    || (sig.is_seq_int
                                        && !r_ph.contains("..")
                                        && (rhs_t.contains(">>")
                                            || rhs_t.contains("<<")
                                            || rhs_t.contains('+')
                                            || rhs_t.contains('-')
                                            || rhs_t.contains('*')
                                            || rhs_t.contains(".len")
                                            || rhs_t.contains('[')
                                            || int_vars.contains(rhs_t)))
                                {
                                    "i64"
                                } else {
                                    ""
                                };
                                if inferred == "i64" {
                                    int_vars.insert(l.to_string());
                                }
                                if depth >= 2 && (float_ctx || !inferred.is_empty()) {
                                    let (ht, hz) = if inferred == "i64" {
                                        ("i64", "0i64")
                                    } else {
                                        ("f64", "0.0")
                                    };
                                    hoisted_locals.entry(l.to_string()).or_insert((ht, hz));
                                    body_lines.push(format!("{pad}{l} = {r_ph}"));
                                } else if inferred.is_empty() {
                                    body_lines.push(format!("{pad}let mut {l} = {r_ph}"));
                                } else {
                                    body_lines.push(format!("{pad}let mut {l}: {inferred} = {r_ph}"));
                                }
                            } else {
                                if !l.contains('[') && !l.contains('.') && param_names.contains(l) {
                                    mut_params.insert(l.to_string());
                                }
                                body_lines.push(format!("{pad}{l} = {r_ph}"));
                            }
                            continue;
                        }
                    }
                    body_lines.push(format!(
                        "{pad}{}",
                        translate_py_expr(code, &mut py_helpers)
                    ));
                }
                while let Some((_, top_depth, epilogue)) = open_blocks.pop() {
                    if let Some(ep) = epilogue {
                        body_lines.push(format!("{}{ep}", "  ".repeat(top_depth + 1)));
                    }
                    body_lines.push(format!("{}}}", "  ".repeat(top_depth)));
                }

                if !mut_params.is_empty() || !hoisted_locals.is_empty() {
                    let mut preamble = Vec::new();
                    for p in &mut_params {
                        if let Some((_, pty)) = params.iter().find(|(pn, _)| pn == p) {
                            preamble.push(format!("  let mut {p}: {} = {p}", pty.to_phase()));
                        } else {
                            preamble.push(format!("  let mut {p} = {p}"));
                        }
                    }
                    for (hn, (ht, hz)) in &hoisted_locals {
                        if !param_names.contains(hn) {
                            preamble.push(format!("  let mut {hn}: {ht} = {hz}"));
                        }
                    }
                    preamble.extend(body_lines);
                    body_lines = preamble;
                }
                if sig.is_seq_int {
                    body_lines = body_lines
                        .into_iter()
                        .map(|bl| {
                            let bl1 = if let Some((ref ins_sl, ref ins_len)) = sig.insert_len_param {
                                bl.replace(
                                    &format!("({ins_sl}.len as i64)"),
                                    &format!("({ins_len} as i64)"),
                                )
                            } else {
                                bl
                            };
                            let bl2 = rewrite_py_index_casts(&bl1, &sig.slice_params, &int_vars);
                            rewrite_py_call_to_sig(&bl2, &sig, &fn_sigs, &mut py_helpers)
                        })
                        .collect();
                }
                if let Some((_, ref len_name)) = sig.insert_len_param {
                    let last_t = body_lines.last().map(|l| l.trim()).unwrap_or("");
                    if !last_t.starts_with("return ") && ret_ty == MType::Usize {
                        body_lines.push(format!("  return {len_name}"));
                    }
                }
                if let Some(arity) = inferred_tuple_arity {
                    ret_ty = MType::Tuple(vec![MType::F64; arity]);
                }
                if !has_ret_annot {
                    if let Some(arity) = inferred_tuple_arity {
                        let last_trimmed = body_lines.last().map(|l| l.trim()).unwrap_or("");
                        if last_trimmed == "}" {
                            let zeros = vec!["0.0"; arity].join(", ");
                            body_lines.push(format!("  return ({zeros})"));
                        }
                    }
                }
                if fname != "main" {
                    let fname = escape_py_phase_kw(&fname);
                    let params = params
                        .into_iter()
                        .map(|(pn, pt)| (escape_py_phase_kw(&pn), pt))
                        .collect();
                    let body_lines = body_lines
                        .into_iter()
                        .map(|line| escape_py_phase_kw(&line))
                        .collect();
                    fns.push(MigratedFn {
                        name: fname,
                        params,
                        cpp_vec_params: BTreeSet::new(),
                        ret: ret_ty,
                        body_lines,
                    });
                }
    }

    // Pass 3: emit col-0 function aliases (e.g. `alias = target`).
    for (alias, target) in py_aliases {
        if let Some(tf) = fns.iter().find(|f| f.name == target).cloned() {
            if !fns.iter().any(|f| f.name == alias) {
                let arg_names: Vec<String> = tf.params.iter().map(|(pn, _)| pn.clone()).collect();
                let call = format!("{target}({})", arg_names.join(", "));
                let body_lines = if tf.ret == MType::Void {
                    vec![format!("  {call}")]
                } else {
                    vec![format!("  return {call}")]
                };
                fns.push(MigratedFn {
                    name: alias,
                    params: tf.params,
                    cpp_vec_params: BTreeSet::new(),
                    ret: tf.ret,
                    body_lines,
                });
            }
        }
    }

    if fns.is_empty() {
        if let Some(script_mod) = try_parse_py_top_level_wordcount(src) {
            return Ok(script_mod);
        }
        return Err("no migratable Python `def` functions found".into());
    }
    let structs: Vec<MigratedStruct> = py_class_fields
        .into_iter()
        .filter(|(_, fs)| !fs.is_empty())
        .map(|(name, fs)| MigratedStruct {
            name,
            fields: fs.into_iter().map(|f| (f, MType::F64)).collect(),
        })
        .collect();
    Ok(MigratedModule {
        lang: SrcLang::Python,
        structs,
        fns,
        py_consts,
        needs_py_floordiv: py_helpers.floordiv,
        needs_py_floormod: py_helpers.floormod,
        needs_py_ffloormod: py_helpers.ffloormod,
        needs_py_ipow: py_helpers.ipow,
        needs_py_fminmax: py_helpers.fminmax,
        needs_py_id_i64: py_helpers.id_i64,
        needs_py_str_helpers: py_helpers.str_helpers,
        needs_c_le_helpers: false,
        rust_option_types: BTreeSet::new(),
        needs_rust_utf8_iter: false,
    })
}

fn emit_phase_from_migrated(m: &MigratedModule, orig_name: &str) -> String {
    let mut out = String::with_capacity(4096);
    writeln!(
        out,
        "// Auto-migrated from {} (`{orig_name}`) by `phasec migrate`",
        m.lang.name()
    )
    .unwrap();
    out.push('\n');

    if m.needs_rust_utf8_iter {
        out.push_str(
r#"fn __mig_next_utf8(s: str, pos: usize) -> (u32, usize) {
  let n: usize = s.len()
  if pos >= n { return (0u32, pos) }
  let b0: u32 = str_byte(s, pos) as u32
  if b0 < 128u32 { return (b0, pos + 1usize) }
  if (b0 & 224u32) == 192u32 && pos + 1usize < n {
    let b1: u32 = str_byte(s, pos + 1usize) as u32
    return (((b0 & 31u32) << 6u32) | (b1 & 63u32), pos + 2usize)
  }
  if (b0 & 240u32) == 224u32 && pos + 2usize < n {
    let b1: u32 = str_byte(s, pos + 1usize) as u32
    let b2: u32 = str_byte(s, pos + 2usize) as u32
    return (((b0 & 15u32) << 12u32) | ((b1 & 63u32) << 6u32) | (b2 & 63u32), pos + 3usize)
  }
  if (b0 & 248u32) == 240u32 && pos + 3usize < n {
    let b1: u32 = str_byte(s, pos + 1usize) as u32
    let b2: u32 = str_byte(s, pos + 2usize) as u32
    let b3: u32 = str_byte(s, pos + 3usize) as u32
    return (((b0 & 7u32) << 18u32) | ((b1 & 63u32) << 12u32) | ((b2 & 63u32) << 6u32) | (b3 & 63u32), pos + 4usize)
  }
  (65533u32, pos + 1usize)
}

"#
        );
    }

    for opt_t in &m.rust_option_types {
        let _ = writeln!(out, "pub copy enum Option_{opt_t} {{\n  None,\n  Some({opt_t}),\n}}\n");
    }

    if m.needs_c_le_helpers {
        out.push_str(
r#"fn __mig_rd_u32_le(b: &[u8], off: usize) -> u32 {
  (b[off] as u32)
    | ((b[off + 1usize] as u32) << 8u32)
    | ((b[off + 2usize] as u32) << 16u32)
    | ((b[off + 3usize] as u32) << 24u32)
}

fn __mig_rd_u64_le(b: &[u8], off: usize) -> u64 {
  (b[off] as u64)
    | ((b[off + 1usize] as u64) << 8u64)
    | ((b[off + 2usize] as u64) << 16u64)
    | ((b[off + 3usize] as u64) << 24u64)
    | ((b[off + 4usize] as u64) << 32u64)
    | ((b[off + 5usize] as u64) << 40u64)
    | ((b[off + 6usize] as u64) << 48u64)
    | ((b[off + 7usize] as u64) << 56u64)
}

fn __mig_wr_u32_le(out: &mut [u8], off: usize, v: u32) {
  out[off] = (v & 255u32) as u8
  out[off + 1usize] = ((v >> 8u32) & 255u32) as u8
  out[off + 2usize] = ((v >> 16u32) & 255u32) as u8
  out[off + 3usize] = ((v >> 24u32) & 255u32) as u8
}

fn __mig_wr_u64_le(out: &mut [u8], off: usize, v: u64) {
  out[off] = (v & 255u64) as u8
  out[off + 1usize] = ((v >> 8u64) & 255u64) as u8
  out[off + 2usize] = ((v >> 16u64) & 255u64) as u8
  out[off + 3usize] = ((v >> 24u64) & 255u64) as u8
  out[off + 4usize] = ((v >> 32u64) & 255u64) as u8
  out[off + 5usize] = ((v >> 40u64) & 255u64) as u8
  out[off + 6usize] = ((v >> 48u64) & 255u64) as u8
  out[off + 7usize] = ((v >> 56u64) & 255u64) as u8
}

"#,
        );
    }
    for (cname, cty, cval) in &m.py_consts {
        let _ = writeln!(out, "const {cname}: {} = {cval}", cty.to_phase());
    }
    if !m.py_consts.is_empty() {
        out.push('\n');
    }
    if m.needs_py_ffloormod {
        out.push_str(
r#"fn __py_ffloormod(a: f64, b: f64) -> f64 {
  let q: f64 = ((a / b) as i64) as f64
  let r: f64 = a - q * b
  if r != 0.0 && ((r < 0.0) != (b < 0.0)) {
    r + b
  } else {
    r
  }
}

"#,
        );
    }
    if m.needs_py_str_helpers {
        out.push_str(
r#"fn __py_is_ws(b: u8) -> bool {
  b == 32u8 || b == 9u8 || b == 10u8 || b == 13u8 || b == 11u8 || b == 12u8
}
fn __py_trim(s: &[u8]) -> tensor<u8>[0] {
  let mut lo: usize = 0usize
  let mut hi: usize = s.len
  while lo < hi && __py_is_ws(s[lo]) { lo = lo + 1usize }
  while hi > lo && __py_is_ws(s[hi - 1usize]) { hi = hi - 1usize }
  let n: usize = hi - lo
  let mut out = tensor<u8>[n](0)
  let mut i: usize = 0usize
  while i < n { out[i] = s[lo + i]; i = i + 1usize }
  out
}
fn __py_lstrip(s: &[u8]) -> tensor<u8>[0] {
  let mut lo: usize = 0usize
  let hi: usize = s.len
  while lo < hi && __py_is_ws(s[lo]) { lo = lo + 1usize }
  let n: usize = hi - lo
  let mut out = tensor<u8>[n](0)
  let mut i: usize = 0usize
  while i < n { out[i] = s[lo + i]; i = i + 1usize }
  out
}
fn __py_rstrip(s: &[u8]) -> tensor<u8>[0] {
  let mut hi: usize = s.len
  while hi > 0usize && __py_is_ws(s[hi - 1usize]) { hi = hi - 1usize }
  let mut out = tensor<u8>[hi](0)
  let mut i: usize = 0usize
  while i < hi { out[i] = s[i]; i = i + 1usize }
  out
}
fn __py_lower(s: &[u8]) -> tensor<u8>[0] {
  let n: usize = s.len
  let mut out = tensor<u8>[n](0)
  let mut i: usize = 0usize
  while i < n {
    let b: u8 = s[i]
    out[i] = if b >= 65u8 && b <= 90u8 { b + 32u8 } else { b }
    i = i + 1usize
  }
  out
}
fn __py_upper(s: &[u8]) -> tensor<u8>[0] {
  let n: usize = s.len
  let mut out = tensor<u8>[n](0)
  let mut i: usize = 0usize
  while i < n {
    let b: u8 = s[i]
    out[i] = if b >= 97u8 && b <= 122u8 { b - 32u8 } else { b }
    i = i + 1usize
  }
  out
}

"#
        );
    }
    if m.needs_py_id_i64 {
        out.push_str(
r#"fn __py_id_i64(x: i64) -> i64 {
  return x
}

"#,
        );
    }
    if m.needs_py_fminmax {
        out.push_str(
r#"fn __py_fmin(a: f64, b: f64) -> f64 {
  if a < b { a } else { b }
}

fn __py_fmax(a: f64, b: f64) -> f64 {
  if a > b { a } else { b }
}

"#,
        );
    }

    if m.needs_py_floordiv {
        out.push_str(
r#"fn __py_floordiv(a: i64, b: i64) -> i64 {
  let q: i64 = a / b
  let r: i64 = a % b
  if r != 0i64 && ((r < 0i64) != (b < 0i64)) {
    q - 1i64
  } else {
    q
  }
}

"#,
        );
    }
    if m.needs_py_floormod {
        out.push_str(
r#"fn __py_floormod(a: i64, b: i64) -> i64 {
  let r: i64 = a % b
  if r != 0i64 && ((r < 0i64) != (b < 0i64)) {
    r + b
  } else {
    r
  }
}

"#,
        );
    }
    if m.needs_py_ipow {
        out.push_str(
r#"fn __py_ipow(base: i64, exp: i64) -> i64 {
  if exp < 0i64 {
    return 0i64
  }
  let mut res: i64 = 1i64
  let mut b: i64 = base
  let mut e: i64 = exp
  while e > 0i64 {
    if (e & 1i64) != 0i64 {
      res = res * b
    }
    e = e >> 1i64
    if e > 0i64 {
      b = b * b
    }
  }
  res
}

"#,
        );
    }

    for s in &m.structs {
        writeln!(out, "#repr(C)").unwrap();
        writeln!(out, "#orig_sym(\"{}\")", s.name).unwrap();
        writeln!(out, "pub copy struct {} {{", s.name).unwrap();
        for (fnm, fty) in &s.fields {
            writeln!(out, "  pub {fnm}: {},", fty.to_phase()).unwrap();
        }
        writeln!(out, "}}\n").unwrap();
    }

    for f in &m.fns {
        writeln!(out, "#orig_sym(\"{}\")", f.name).unwrap();
        let plist: Vec<String> = f
            .params
            .iter()
            .map(|(pn, pt)| format!("{pn}: {}", pt.to_phase()))
            .collect();
        if f.ret == MType::Void {
            writeln!(out, "pub fn {}({}) {{", f.name, plist.join(", ")).unwrap();
        } else {
            writeln!(
                out,
                "pub fn {}({}) -> {} {{",
                f.name,
                plist.join(", "),
                f.ret.to_phase()
            )
            .unwrap();
        }
        for line in &f.body_lines {
            writeln!(out, "{line}").unwrap();
        }
        writeln!(out, "}}\n").unwrap();
    }
    out
}

/// Generates a deterministic SplitMix64 value for differential testing.
fn sm64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

#[derive(Debug, Clone)]
enum TestArg {
    I32(i32),
    U32(u32),
    I64(i64),
    U64(u64),
    Usize(usize),
    F32(f32),
    F64(f64),
    SliceF32(Vec<f32>),
    SliceF64(Vec<f64>),
    SliceI32(Vec<i32>),
    SliceU32(Vec<u32>),
}

fn gen_test_vectors(f: &MigratedFn, count: usize) -> Option<Vec<Vec<TestArg>>> {
    if !f.ret.is_scalar_numeric() {
        return None;
    }
    // Check all params are supported scalar or 1D numeric slice (optionally paired with len param)
    for (_, pt) in &f.params {
        match pt {
            MType::I32 | MType::U32 | MType::I64 | MType::U64 | MType::Usize | MType::F32 | MType::F64 => {}
            MType::Slice { is_mut: false, elem }
                if matches!(elem.as_ref(), MType::F32 | MType::F64 | MType::I32 | MType::U32) => {}
            _ => return None,
        }
    }

    let mut seed = 0xCAFE_BABE_1234_5678u64;
    let mut vectors = Vec::with_capacity(count);
    for idx in 0..count {
        let arr_len = match idx {
            0 => 1usize,
            1 => 4usize,
            2 => 8usize,
            _ => 4 + (sm64(&mut seed) as usize % 13),
        };
        let mut args = Vec::with_capacity(f.params.len());
        let has_slice = f.params.iter().any(|(_, t)| matches!(t, MType::Slice { .. }));
        for (pi, (pname, pt)) in f.params.iter().enumerate() {
            let is_len_param = has_slice
                && matches!(pname.as_str(), "n" | "len" | "count" | "size")
                && pt.is_int();
            let v = if is_len_param {
                match pt {
                    MType::I32 => TestArg::I32(arr_len as i32),
                    MType::U32 => TestArg::U32(arr_len as u32),
                    MType::I64 => TestArg::I64(arr_len as i64),
                    MType::U64 => TestArg::U64(arr_len as u64),
                    _ => TestArg::Usize(arr_len),
                }
            } else {
                let r = sm64(&mut seed);
                match pt {
                    MType::I32 => {
                        // Vary signs independently across params so `(-7, 2)` and `(7, -2)` are ALWAYS covered!
                        let edge_a = [0, 1, -1, -7, 7, -7, 7, 16, -12, 31];
                        let edge_b = [0, 1, -1, 2, -2, -2, 2, 5, 3, -4];
                        let x = if idx < edge_a.len() {
                            if pi % 2 == 0 { edge_a[idx] } else { edge_b[idx] }
                        } else {
                            ((r % 200) as i32) - 100
                        };
                        TestArg::I32(x)
                    }
                    MType::U32 => {
                        let vals = [0u32, 1, 2, 7, 16, 255, 0x1234_5678];
                        let x = if idx < vals.len() {
                            vals[idx]
                        } else {
                            (r as u32) & 0x0FFF_FFFF
                        };
                        TestArg::U32(x)
                    }
                    MType::I64 => {
                        // Explicitly cover mixed-sign pairs `(-7, 2)`, `(7, -2)`, `(-7, -2)`, `(7, 2)`!
                        let edge_a = [0i64, 1, -1, -7, 7, -7, 7, 10, -12, 32];
                        let edge_b = [0i64, 1, -1, 2, -2, -2, 2, 3, 5, -3];
                        let x = if idx < edge_a.len() {
                            if pi % 2 == 0 { edge_a[idx] } else { edge_b[idx] }
                        } else {
                            ((r % 65) as i64) - 32
                        };
                        TestArg::I64(x)
                    }
                    MType::U64 => {
                        let x = if idx == 0 { 0 } else { r & 0x0FFF_FFFF };
                        TestArg::U64(x)
                    }
                    MType::Usize => TestArg::Usize((r as usize) % 32 + 1),
                    MType::F32 => {
                        let vals = [0.0f32, 1.0, -1.5, 2.5, 0.25, 4.0];
                        let x = if idx < vals.len() {
                            vals[idx]
                        } else {
                            (((r % 2000) as f32) - 1000.0) * 0.01
                        };
                        TestArg::F32(x)
                    }
                    MType::F64 => {
                        let vals = [0.0f64, 1.0, -1.5, 2.5, 0.25, 4.0];
                        let x = if idx < vals.len() {
                            vals[idx]
                        } else {
                            (((r % 2000) as f64) - 1000.0) * 0.01
                        };
                        TestArg::F64(x)
                    }
                    MType::Slice { elem, .. } => match elem.as_ref() {
                        MType::F32 => TestArg::SliceF32(
                            (0..arr_len)
                                .map(|_| (((sm64(&mut seed) % 200) as f32) - 100.0) * 0.1)
                                .collect(),
                        ),
                        MType::F64 => TestArg::SliceF64(
                            (0..arr_len)
                                .map(|_| (((sm64(&mut seed) % 200) as f64) - 100.0) * 0.1)
                                .collect(),
                        ),
                        MType::I32 => TestArg::SliceI32(
                            (0..arr_len)
                                .map(|_| ((sm64(&mut seed) % 100) as i32) - 50)
                                .collect(),
                        ),
                        MType::U32 => TestArg::SliceU32(
                            (0..arr_len)
                                .map(|_| (sm64(&mut seed) % 1000) as u32)
                                .collect(),
                        ),
                        _ => return None,
                    },
                    _ => return None,
                }
            };
            args.push(v);
        }
        vectors.push(args);
    }
    Some(vectors)
}

fn verify_migrated_equivalence(
    orig_path: &Path,
    orig_src: &str,
    migrated: &MigratedModule,
    phase_src: &str,
) -> Result<(usize, usize), String> {
    let tmp = tempfile::tempdir().map_err(|e| format!("tempdir: {e}"))?;
    let mut testable: Vec<(&MigratedFn, Vec<Vec<TestArg>>)> = Vec::new();
    for f in &migrated.fns {
        if let Some(vecs) = gen_test_vectors(f, 32) {
            testable.push((f, vecs));
        }
    }
    if testable.is_empty() {
        return Err("no differentially verifiable numeric functions found in migrated module".into());
    }

    // 1. Build & run Phase migrated driver
    let mut ph_driver = String::from(phase_src);
    ph_driver.push_str("\npub fn main() {\n  region diff_r {\n");
    for (fi, (f, vecs)) in testable.iter().enumerate() {
        for (vi, args) in vecs.iter().enumerate() {
            let mut call_args = Vec::new();
            for (ai, arg) in args.iter().enumerate() {
                match arg {
                    TestArg::I32(x) => call_args.push(format!("{x}i32")),
                    TestArg::U32(x) => call_args.push(format!("{x}u32")),
                    TestArg::I64(x) => call_args.push(format!("{x}i64")),
                    TestArg::U64(x) => call_args.push(format!("{x}u64")),
                    TestArg::Usize(x) => call_args.push(format!("{x}usize")),
                    TestArg::F32(x) => call_args.push(format!("{x:.6}f32")),
                    TestArg::F64(x) => call_args.push(format!("{x:.12}")),
                    TestArg::SliceF32(vs) => {
                        let nm = format!("s_{fi}_{vi}_{ai}");
                        writeln!(ph_driver, "    let mut {nm} = alloc<f32>({}) in diff_r", vs.len()).unwrap();
                        for (k, v) in vs.iter().enumerate() {
                            writeln!(ph_driver, "    {nm}[{k}] = {v:.6}f32").unwrap();
                        }
                        call_args.push(nm);
                    }
                    TestArg::SliceF64(vs) => {
                        let nm = format!("s_{fi}_{vi}_{ai}");
                        writeln!(ph_driver, "    let mut {nm} = alloc<f64>({}) in diff_r", vs.len()).unwrap();
                        for (k, v) in vs.iter().enumerate() {
                            writeln!(ph_driver, "    {nm}[{k}] = {v:.12}").unwrap();
                        }
                        call_args.push(nm);
                    }
                    TestArg::SliceI32(vs) => {
                        let nm = format!("s_{fi}_{vi}_{ai}");
                        writeln!(ph_driver, "    let mut {nm} = alloc<i32>({}) in diff_r", vs.len()).unwrap();
                        for (k, v) in vs.iter().enumerate() {
                            writeln!(ph_driver, "    {nm}[{k}] = {v}i32").unwrap();
                        }
                        call_args.push(nm);
                    }
                    TestArg::SliceU32(vs) => {
                        let nm = format!("s_{fi}_{vi}_{ai}");
                        writeln!(ph_driver, "    let mut {nm} = alloc<u32>({}) in diff_r", vs.len()).unwrap();
                        for (k, v) in vs.iter().enumerate() {
                            writeln!(ph_driver, "    {nm}[{k}] = {v}u32").unwrap();
                        }
                        call_args.push(nm);
                    }
                }
            }
            let rvar = format!("res_{fi}_{vi}");
            writeln!(
                ph_driver,
                "    let {rvar}: {} = {}({})",
                f.ret.to_phase(),
                f.name,
                call_args.join(", ")
            )
            .unwrap();
            match &f.ret {
                MType::F32 => writeln!(ph_driver, "    print_f64({rvar} as f64)").unwrap(),
                MType::F64 => writeln!(ph_driver, "    print_f64({rvar})").unwrap(),
                _ => writeln!(ph_driver, "    print_i64({rvar} as i64)").unwrap(),
            }
        }
    }
    ph_driver.push_str("  }\n}\n");

    let toks = tokenize(0, &ph_driver).map_err(|e| format!("phase diff lex: {e}"))?;
    let prog = parse_as_written(&toks).map_err(|ds| format!("phase diff parse: {ds:?}"))?;
    let hir = check_program(&prog).map_err(|ds| {
        format!(
            "phase diff hir: {}",
            ds.iter()
                .map(|d| format!("{}: {}", d.code, d.message))
                .collect::<Vec<_>>()
                .join("; ")
        )
    })?;
    let ir = emit_llvm_ir_with_options(&prog, &hir, Target::host(), "migrated_diff.ph", false, 2)
        .map_err(|e| format!("phase diff codegen: {e}"))?;
    let ph_bin = tmp.path().join("migrated_phase_bin");
    let opts = CompileOptions {
        target: Target::host(),
        opt_level: 2,
        sanitize: false,
        emit_obj: false,
        runtime_c_path: None,
        extra_c_sources: Vec::new(),
    };
    crate::rt_cache::compile_executable(&ir, &opts, &ph_bin).map_err(|e| format!("phase diff link: {e}"))?;
    let ph_out = Command::new(&ph_bin)
        .output()
        .map_err(|e| format!("exec migrated phase: {e}"))?;
    if !ph_out.status.success() {
        return Err(format!(
            "migrated phase binary failed: {}",
            String::from_utf8_lossy(&ph_out.stderr)
        ));
    }
    let ph_lines: Vec<String> = String::from_utf8_lossy(&ph_out.stdout)
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();

    // Helper to strip an existing `main(...) { ... }` definition from original C/C++/Rust source
    // so the verification harness can supply its own `main`.
    let strip_orig_main_braced = |src: &str, lang: SrcLang| -> String {
        let mut out = src.to_string();
        let mut search = 0usize;
        while let Some(rel) = out[search..].find("main") {
            let mpos = search + rel;
            let before_ok = mpos == 0
                || !(out.as_bytes()[mpos - 1].is_ascii_alphanumeric()
                    || out.as_bytes()[mpos - 1] == b'_');
            let after_m = &out[mpos + 4..];
            let after_ok = after_m.trim_start().starts_with('(');
            if before_ok && after_ok {
                let lp = mpos + 4 + (after_m.len() - after_m.trim_start().len());
                if let Some(rp) = find_matching_delim(&out, lp, '(', ')') {
                    let after_rp = &out[rp + 1..];
                    let trimmed = after_rp.trim_start();
                    // Allow optional Rust `-> ...` before `{`
                    let brace_rel = trimmed.find('{');
                    let semi_rel = trimmed.find(';');
                    if let Some(br) = brace_rel {
                        if semi_rel.is_none() || br < semi_rel.unwrap() {
                            let lb = rp + 1 + (after_rp.len() - trimmed.len()) + br;
                            if let Some(rb) = find_matching_delim(&out, lb, '{', '}') {
                                // Walk back to start of line containing `main`
                                let line_start = out[..mpos].rfind('\n').map(|p| p + 1).unwrap_or(0);
                                let _ = lang;
                                out.replace_range(line_start..=rb, "");
                                search = line_start;
                                continue;
                            }
                        }
                    }
                }
            }
            search = mpos + 4;
        }
        out
    };

    // 2. Build & run ORIGINAL language driver!
    let orig_lines = match migrated.lang {
        SrcLang::C | SrcLang::Cpp => {
            let mut drv = String::new();
            drv.push_str("#include <stdio.h>\n#include <stdint.h>\n#include <stddef.h>\n#include <math.h>\n");
            if migrated.lang == SrcLang::Cpp {
                drv.push_str("#include <vector>\n");
            }
            drv.push_str(&strip_orig_main_braced(orig_src, migrated.lang));
            drv.push_str("\nint main(void) {\n");
            for (fi, (f, vecs)) in testable.iter().enumerate() {
                for (vi, args) in vecs.iter().enumerate() {
                    let mut cargs = Vec::new();
                    for (ai, arg) in args.iter().enumerate() {
                        let is_cpp_vec =
                            migrated.lang == SrcLang::Cpp && f.cpp_vec_params.contains(&ai);
                        match arg {
                            TestArg::I32(x) => cargs.push(format!("(int32_t){x}")),
                            TestArg::U32(x) => cargs.push(format!("(uint32_t){x}u")),
                            TestArg::I64(x) => cargs.push(format!("(int64_t){x}LL")),
                            TestArg::U64(x) => cargs.push(format!("(uint64_t){x}ULL")),
                            TestArg::Usize(x) => cargs.push(format!("(size_t){x}u")),
                            TestArg::F32(x) => cargs.push(format!("(float){x:.6}f")),
                            TestArg::F64(x) => cargs.push(format!("(double){x:.12}")),
                            TestArg::SliceF32(vs) => {
                                let nm = format!("a_{fi}_{vi}_{ai}");
                                let elems: Vec<String> = vs.iter().map(|v| format!("{v:.6}f")).collect();
                                if is_cpp_vec {
                                    writeln!(drv, "  std::vector<float> {nm} = {{ {} }};", elems.join(", ")).unwrap();
                                } else {
                                    writeln!(drv, "  float {nm}[] = {{ {} }};", elems.join(", ")).unwrap();
                                }
                                cargs.push(nm);
                            }
                            TestArg::SliceF64(vs) => {
                                let nm = format!("a_{fi}_{vi}_{ai}");
                                let elems: Vec<String> = vs.iter().map(|v| format!("{v:.12}")).collect();
                                if is_cpp_vec {
                                    writeln!(drv, "  std::vector<double> {nm} = {{ {} }};", elems.join(", ")).unwrap();
                                } else {
                                    writeln!(drv, "  double {nm}[] = {{ {} }};", elems.join(", ")).unwrap();
                                }
                                cargs.push(nm);
                            }
                            TestArg::SliceI32(vs) => {
                                let nm = format!("a_{fi}_{vi}_{ai}");
                                let elems: Vec<String> = vs.iter().map(|v| v.to_string()).collect();
                                if is_cpp_vec {
                                    writeln!(drv, "  std::vector<int32_t> {nm} = {{ {} }};", elems.join(", ")).unwrap();
                                } else {
                                    writeln!(drv, "  int32_t {nm}[] = {{ {} }};", elems.join(", ")).unwrap();
                                }
                                cargs.push(nm);
                            }
                            TestArg::SliceU32(vs) => {
                                let nm = format!("a_{fi}_{vi}_{ai}");
                                let elems: Vec<String> = vs.iter().map(|v| format!("{v}u")).collect();
                                if is_cpp_vec {
                                    writeln!(drv, "  std::vector<uint32_t> {nm} = {{ {} }};", elems.join(", ")).unwrap();
                                } else {
                                    writeln!(drv, "  uint32_t {nm}[] = {{ {} }};", elems.join(", ")).unwrap();
                                }
                                cargs.push(nm);
                            }
                        }
                    }
                    if f.ret.is_float() {
                        writeln!(drv, "  printf(\"%.12g\\n\", (double){}({}));", f.name, cargs.join(", ")).unwrap();
                    } else {
                        writeln!(drv, "  printf(\"%lld\\n\", (long long)(int64_t){}({}));", f.name, cargs.join(", ")).unwrap();
                    }
                }
            }
            drv.push_str("  return 0;\n}\n");
            let is_cpp = migrated.lang == SrcLang::Cpp;
            let src_file = tmp.path().join(if is_cpp { "orig.cpp" } else { "orig.c" });
            let bin_file = tmp.path().join("orig_c_bin");
            fs::write(&src_file, &drv).map_err(|e| format!("write orig c: {e}"))?;
            let mut cmd = Command::new(if is_cpp { "clang++" } else { "clang" });
            if is_cpp {
                cmd.arg("-std=c++20");
            }
            let st = cmd
                .args([
                    "-O2",
                    if cfg!(target_arch = "aarch64") { "-mcpu=native" } else { "-march=native" },
                    src_file.to_str().unwrap(),
                    "-o",
                    bin_file.to_str().unwrap(),
                    "-lm",
                ])
                .output()
                .map_err(|e| format!("compile orig C/C++: {e}"))?;
            if !st.status.success() {
                return Err(format!(
                    "compile orig C/C++ failed: {}",
                    String::from_utf8_lossy(&st.stderr)
                ));
            }
            let out = Command::new(&bin_file)
                .output()
                .map_err(|e| format!("run orig C/C++: {e}"))?;
            if !out.status.success() {
                return Err(format!(
                    "run orig C/C++ failed: {}",
                    String::from_utf8_lossy(&out.stderr)
                ));
            }
            String::from_utf8_lossy(&out.stdout)
                .lines()
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty())
                .collect::<Vec<_>>()
        }
        SrcLang::Rust => {
            let mut drv = strip_orig_main_braced(orig_src, SrcLang::Rust);
            drv.push_str("\nfn main() {\n");
            for (fi, (f, vecs)) in testable.iter().enumerate() {
                for (vi, args) in vecs.iter().enumerate() {
                    let mut rargs = Vec::new();
                    for (ai, arg) in args.iter().enumerate() {
                        match arg {
                            TestArg::I32(x) => rargs.push(format!("{x}i32")),
                            TestArg::U32(x) => rargs.push(format!("{x}u32")),
                            TestArg::I64(x) => rargs.push(format!("{x}i64")),
                            TestArg::U64(x) => rargs.push(format!("{x}u64")),
                            TestArg::Usize(x) => rargs.push(format!("{x}usize")),
                            TestArg::F32(x) => rargs.push(format!("{x:.6}f32")),
                            TestArg::F64(x) => rargs.push(format!("{x:.12}f64")),
                            TestArg::SliceF32(vs) => {
                                let nm = format!("a_{fi}_{vi}_{ai}");
                                let es: Vec<String> = vs.iter().map(|v| format!("{v:.6}f32")).collect();
                                writeln!(drv, "  let {nm} = [{}];", es.join(", ")).unwrap();
                                rargs.push(format!("&{nm}"));
                            }
                            TestArg::SliceF64(vs) => {
                                let nm = format!("a_{fi}_{vi}_{ai}");
                                let es: Vec<String> = vs.iter().map(|v| format!("{v:.12}f64")).collect();
                                writeln!(drv, "  let {nm} = [{}];", es.join(", ")).unwrap();
                                rargs.push(format!("&{nm}"));
                            }
                            TestArg::SliceI32(vs) => {
                                let nm = format!("a_{fi}_{vi}_{ai}");
                                let es: Vec<String> = vs.iter().map(|v| format!("{v}i32")).collect();
                                writeln!(drv, "  let {nm} = [{}];", es.join(", ")).unwrap();
                                rargs.push(format!("&{nm}"));
                            }
                            TestArg::SliceU32(vs) => {
                                let nm = format!("a_{fi}_{vi}_{ai}");
                                let es: Vec<String> = vs.iter().map(|v| format!("{v}u32")).collect();
                                writeln!(drv, "  let {nm} = [{}];", es.join(", ")).unwrap();
                                rargs.push(format!("&{nm}"));
                            }
                        }
                    }
                    if f.ret.is_float() {
                        writeln!(drv, "  println!(\"{{:.12}}\", {}({}) as f64);", f.name, rargs.join(", ")).unwrap();
                    } else {
                        writeln!(drv, "  println!(\"{{}}\", {}({}) as i64);", f.name, rargs.join(", ")).unwrap();
                    }
                }
            }
            drv.push_str("}\n");
            let rs_file = tmp.path().join("orig.rs");
            let bin_file = tmp.path().join("orig_rs_bin");
            fs::write(&rs_file, &drv).map_err(|e| format!("write orig.rs: {e}"))?;
            let st = Command::new("rustc")
                .args(["-O", rs_file.to_str().unwrap(), "-o", bin_file.to_str().unwrap()])
                .output()
                .map_err(|e| format!("compile orig rust: {e}"))?;
            if !st.status.success() {
                return Err(format!(
                    "compile orig rust failed: {}",
                    String::from_utf8_lossy(&st.stderr)
                ));
            }
            let out = Command::new(&bin_file)
                .output()
                .map_err(|e| format!("run orig rust: {e}"))?;
            if !out.status.success() {
                return Err(format!(
                    "run orig rust failed: {}",
                    String::from_utf8_lossy(&out.stderr)
                ));
            }
            String::from_utf8_lossy(&out.stdout)
                .lines()
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty())
                .collect::<Vec<_>>()
        }
        SrcLang::Go | SrcLang::Js => {
            return Err(format!(
                "--verify-equiv is not yet supported for {}",
                migrated.lang.name()
            ));
        }
        SrcLang::Python => {
            let mut drv = String::from("import math\n");
            drv.push_str(orig_src);
            drv.push('\n');
            for (f, vecs) in &testable {
                for args in vecs {
                    let mut pargs = Vec::new();
                    for arg in args {
                        match arg {
                            TestArg::I32(x) => pargs.push(x.to_string()),
                            TestArg::U32(x) => pargs.push(x.to_string()),
                            TestArg::I64(x) => pargs.push(x.to_string()),
                            TestArg::U64(x) => pargs.push(x.to_string()),
                            TestArg::Usize(x) => pargs.push(x.to_string()),
                            TestArg::F32(x) => pargs.push(format!("{x:.6}")),
                            TestArg::F64(x) => pargs.push(format!("{x:.12}")),
                            TestArg::SliceF32(vs) => {
                                let es: Vec<String> = vs.iter().map(|v| format!("{v:.6}")).collect();
                                pargs.push(format!("[{}]", es.join(", ")));
                            }
                            TestArg::SliceF64(vs) => {
                                let es: Vec<String> = vs.iter().map(|v| format!("{v:.12}")).collect();
                                pargs.push(format!("[{}]", es.join(", ")));
                            }
                            TestArg::SliceI32(vs) => {
                                let es: Vec<String> = vs.iter().map(|v| v.to_string()).collect();
                                pargs.push(format!("[{}]", es.join(", ")));
                            }
                            TestArg::SliceU32(vs) => {
                                let es: Vec<String> = vs.iter().map(|v| v.to_string()).collect();
                                pargs.push(format!("[{}]", es.join(", ")));
                            }
                        }
                    }
                    writeln!(drv, "print({}({}))", f.name, pargs.join(", ")).unwrap();
                }
            }
            let py_file = tmp.path().join("orig_diff.py");
            fs::write(&py_file, &drv).map_err(|e| format!("write orig.py: {e}"))?;
            let out = Command::new("python3")
                .arg(&py_file)
                .output()
                .map_err(|e| format!("run python3: {e}"))?;
            if !out.status.success() {
                return Err(format!(
                    "run python3 failed on {}: {}",
                    orig_path.display(),
                    String::from_utf8_lossy(&out.stderr)
                ));
            }
            String::from_utf8_lossy(&out.stdout)
                .lines()
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty())
                .collect::<Vec<_>>()
        }
    };

    if ph_lines.len() != orig_lines.len() {
        return Err(format!(
            "differential output count mismatch: phase={} vs orig={}",
            ph_lines.len(),
            orig_lines.len()
        ));
    }

    let mut line_idx = 0usize;
    let mut total_checks = 0usize;
    for (f, vecs) in &testable {
        for (vi, _) in vecs.iter().enumerate() {
            let p_s = &ph_lines[line_idx];
            let o_s = &orig_lines[line_idx];
            line_idx += 1;
            total_checks += 1;
            if f.ret.is_float() {
                let pv: f64 = p_s
                    .parse()
                    .map_err(|_| format!("non-numeric phase float `{p_s}`"))?;
                let ov: f64 = o_s
                    .parse()
                    .map_err(|_| format!("non-numeric orig float `{o_s}`"))?;
                if !pv.is_finite() || !ov.is_finite() {
                    return Err(format!(
                        "non-finite float output in {} vector #{vi}: phase={p_s} orig={o_s}",
                        f.name
                    ));
                }
                let tol = if f.ret == MType::F32 { 1e-4 } else { 1e-7 };
                let diff = (pv - ov).abs();
                let denom = ov.abs().max(1.0);
                if diff / denom > tol {
                    return Err(format!(
                        "float mismatch in {} vector #{vi}: phase={pv} vs orig={ov} (rel={:.3e} > {tol:.1e})",
                        f.name,
                        diff / denom
                    ));
                }
            } else {
                let pv: i64 = p_s
                    .parse()
                    .map_err(|_| format!("non-integer phase output `{p_s}`"))?;
                let ov: i64 = o_s
                    .parse()
                    .map_err(|_| format!("non-integer orig output `{o_s}`"))?;
                if pv != ov {
                    return Err(format!(
                        "bit mismatch in {} vector #{vi}: phase={pv} vs orig={ov}",
                        f.name
                    ));
                }
            }
        }
    }

    Ok((testable.len(), total_checks))
}

fn is_executable_file(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path)
            .map(|m| m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn find_pure_converter(env_var: &str, bin_names: &[&str]) -> Option<PathBuf> {
    if let Some(val) = std::env::var_os(env_var) {
        if val.is_empty() {
            return None;
        }
        let p = PathBuf::from(val);
        return is_executable_file(&p).then_some(p);
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            for name in bin_names {
                let cand = dir.join(name);
                if is_executable_file(&cand) {
                    return Some(cand);
                }
            }
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        let local_bin = PathBuf::from(home).join(".local").join("bin");
        for name in bin_names {
            let cand = local_bin.join(name);
            if is_executable_file(&cand) {
                return Some(cand);
            }
        }
    }
    None
}

fn is_converter_prelude_item(name: &str) -> bool {
    matches!(
        name,
        "PyList"
            | "py_list_push"
            | "py_list_pop"
            | "py_list_insert"
            | "py_max2_f64"
            | "py_min2_f64"
            | "py_max3_f64"
            | "py_min3_f64"
            | "py_mod1_f64"
            | "py_has_byte"
            | "py_strip_into"
            | "py_lower_into"
            | "py_upper_into"
            | "py_strip_lower_into"
            | "py_strip_upper_into"
    )
}

fn looks_like_real_phase_module(src: &str) -> bool {
    for line in src.lines() {
        let t = line.trim_start();
        if t.is_empty() || t.starts_with("//") {
            continue;
        }
        let rest = t
            .strip_prefix("pub fn ")
            .or_else(|| t.strip_prefix("fn "))
            .or_else(|| t.strip_prefix("pub struct "))
            .or_else(|| t.strip_prefix("struct "))
            .or_else(|| t.strip_prefix("pub enum "))
            .or_else(|| t.strip_prefix("enum "));
        if let Some(after) = rest {
            let name_end = after
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(after.len());
            let name = &after[..name_end];
            if !name.is_empty() && !is_converter_prelude_item(name) {
                return true;
            }
        }
    }
    false
}

fn count_phase_items(prog: &phase_ast::Program) -> (usize, usize, usize) {
    let mut structs = 0usize;
    let mut fns = 0usize;
    let mut enums = 0usize;
    for item in &prog.items {
        match item.body {
            ItemBody::Struct(_) | ItemBody::SoaTable(_) => structs += 1,
            ItemBody::Fn(_) => fns += 1,
            ItemBody::Enum(_) => enums += 1,
            _ => {}
        }
    }
    (structs, fns, enums)
}

fn run_stdin_converter(bin: &Path, orig_src: &str) -> Result<String, String> {
    let mut child = Command::new(bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to launch `{}`: {e}", bin.display()))?;
    let mut write_err: Option<String> = None;
    let stdin_writer = child.stdin.take().map(|mut stdin| {
        let data = orig_src.as_bytes().to_vec();
        std::thread::spawn(move || stdin.write_all(&data))
    });
    let output = child
        .wait_with_output()
        .map_err(|e| format!("failed waiting for `{}`: {e}", bin.display()))?;
    if let Some(handle) = stdin_writer {
        match handle.join() {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                if !output.status.success() {
                    write_err = Some(e.to_string());
                } else {
                    return Err(format!(
                        "failed writing stdin to `{}`: {e}",
                        bin.display()
                    ));
                }
            }
            Err(_) => {
                return Err(format!("stdin writer panicked for `{}`", bin.display()));
            }
        }
    }
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let detail = if stderr.trim().is_empty() {
            write_err.unwrap_or_else(|| format!("exit status {}", output.status))
        } else {
            stderr.trim().to_string()
        };
        return Err(format!("`{}` failed: {detail}", bin.display()));
    }
    String::from_utf8(output.stdout)
        .map_err(|e| format!("`{}` emitted non-UTF-8 output: {e}", bin.display()))
}

fn try_run_pure_converter(
    lang: SrcLang,
    input: &Path,
    orig_src: &str,
) -> Option<Result<(String, String), String>> {
    let (env_var, bin_names, mode_file_out) = match lang {
        SrcLang::C => (
            "PHASE_C_CONVERT",
            &["phase_c_convert", "phase-c-convert"][..],
            true,
        ),
        SrcLang::Go => (
            "PHASE_GO_CONVERT",
            &["phase_go_convert", "phase-go-convert"][..],
            false,
        ),
        SrcLang::Js => (
            "PHASE_JS_CONVERT",
            &["phase_js_convert", "phase-js-convert"][..],
            false,
        ),
        SrcLang::Python => (
            "PHASE_PY_CONVERT",
            &["phase_py_convert", "phase-py-convert"][..],
            false,
        ),
        SrcLang::Rust => (
            "PHASE_RS_CONVERT",
            &["phase_rs_convert", "phase-rs-convert"][..],
            false,
        ),
        SrcLang::Cpp => {
            if !orig_src.contains("priority_queue<") {
                return None;
            }
            (
                "PHASE_C_CONVERT",
                &["phase_c_convert", "phase-c-convert"][..],
                true,
            )
        }
    };
    let bin = find_pure_converter(env_var, bin_names)?;
    let conv_label = bin
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(env_var)
        .to_string();
    let emitted = if mode_file_out {
        let tmp = match tempfile::Builder::new().suffix(".ph").tempfile() {
            Ok(t) => t,
            Err(e) => return Some(Err(format!("failed to create temp output file: {e}"))),
        };
        let tmp_path = tmp.path().to_path_buf();
        let output = match Command::new(&bin).arg(input).arg(&tmp_path).output() {
            Ok(o) => o,
            Err(e) => {
                return Some(Err(format!(
                    "failed to launch `{}`: {e}",
                    bin.display()
                )));
            }
        };
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let detail = if stderr.trim().is_empty() {
                format!("exit status {}", output.status)
            } else {
                stderr.trim().to_string()
            };
            return Some(Err(format!("`{}` failed: {detail}", bin.display())));
        }
        match fs::read_to_string(&tmp_path) {
            Ok(s) => s,
            Err(e) => {
                return Some(Err(format!(
                    "failed reading output of `{}`: {e}",
                    bin.display()
                )));
            }
        }
    } else {
        match run_stdin_converter(&bin, orig_src) {
            Ok(s) => s,
            Err(e) => return Some(Err(e)),
        }
    };
    if !looks_like_real_phase_module(&emitted) {
        return Some(Err(format!(
            "`{conv_label}` produced empty or stub-only output (no fn/struct/enum declarations)"
        )));
    }
    Some(Ok((conv_label, emitted)))
}

fn collect_missing_local_c_siblings(input: &Path, orig_src: &str) -> Vec<PathBuf> {
    let Some(base_dir) = input.parent() else {
        return Vec::new();
    };
    let self_canon = input.canonicalize().ok();
    let self_stem = input.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for line in orig_src.lines() {
        let t = line.trim();
        let Some(rest) = t.strip_prefix("#include") else {
            continue;
        };
        let Some(inc_name) = rest.trim().strip_prefix('"').and_then(|r| r.split('"').next()) else {
            continue;
        };
        let inc_path = Path::new(inc_name);
        if inc_path.extension().and_then(|s| s.to_str()) != Some("h") {
            continue;
        }
        let Some(stem) = inc_path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if stem == self_stem {
            continue;
        }
        let sibling_c = base_dir.join(inc_path.with_extension("c"));
        if !sibling_c.is_file() {
            continue;
        }
        let sib_canon = sibling_c.canonicalize().unwrap_or_else(|_| sibling_c.clone());
        if self_canon.as_ref() == Some(&sib_canon) {
            continue;
        }
        if seen.insert(sib_canon) {
            out.push(sibling_c);
        }
    }
    out
}

fn phase_item_name(item: &phase_ast::Item) -> Option<String> {
    match &item.body {
        ItemBody::Struct(s) => Some(s.name.clone()),
        ItemBody::SoaTable(s) => Some(s.name.clone()),
        ItemBody::Enum(e) => Some(e.name.clone()),
        ItemBody::Fn(f) => Some(f.sig.name.clone()),
        _ => None,
    }
}

fn try_merge_c_siblings_for_pure_converter(
    input: &Path,
    orig_src: &str,
    raw_phase: &str,
) -> Option<String> {
    let siblings = collect_missing_local_c_siblings(input, orig_src);
    if siblings.is_empty() {
        return None;
    }
    let prim_toks = tokenize(0, raw_phase).ok()?;
    let prim_prog = parse_as_written(&prim_toks).ok()?;
    let mut defined: BTreeSet<String> = prim_prog
        .items
        .iter()
        .filter_map(phase_item_name)
        .collect();
    let mut merged = raw_phase.trim_end().to_string();
    let mut added_any = false;
    for sib in siblings {
        let sib_src = fs::read_to_string(&sib).ok()?;
        let (_, sib_phase) = try_run_pure_converter(SrcLang::C, &sib, &sib_src)?.ok()?;
        let sib_toks = tokenize(0, &sib_phase).ok()?;
        let sib_prog = parse_as_written(&sib_toks).ok()?;
        let mut chunks = Vec::new();
        for item in &sib_prog.items {
            let Some(name) = phase_item_name(item) else {
                continue;
            };
            if !defined.insert(name) {
                continue;
            }
            let s = item.span.start as usize;
            let e = item.span.end as usize;
            if s < e && e <= sib_phase.len() && sib_phase.is_char_boundary(s) && sib_phase.is_char_boundary(e) {
                chunks.push(&sib_phase[s..e]);
            }
        }
        if !chunks.is_empty() {
            let label = sib
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("sibling.c");
            let _ = write!(merged, "\n\n// Sibling C implementation from {label}\n");
            for chunk in chunks {
                merged.push_str(chunk);
                merged.push('\n');
            }
            added_any = true;
        }
    }
    added_any.then_some(merged)
}

fn verify_and_optionally_format(
    raw_phase: &str,
    allow_raw_fallback: bool,
) -> Result<(String, phase_ast::Program, phase_hir::TypedHir), String> {
    let toks = tokenize(0, raw_phase)
        .map_err(|e| format!("migrated Phase lex error: {e}\n--- emitted ---\n{raw_phase}"))?;
    let prog = parse_as_written(&toks)
        .map_err(|ds| format!("migrated Phase parse error: {ds:?}\n--- emitted ---\n{raw_phase}"))?;
    let (n_structs, n_fns, n_enums) = count_phase_items(&prog);
    if allow_raw_fallback && n_structs == 0 && n_fns == 0 && n_enums == 0 {
        return Err("migrated Phase module contains no fn/struct/enum declarations".to_string());
    }
    let has_use = raw_phase.lines().any(|l| l.trim_start().starts_with("use "));
    let raw_hir = match check_program(&prog) {
        Ok(h) => h,
        Err(ds) => {
            if has_use {
                let resolved = crate::std_loader::resolve_std_source(None, raw_phase)?;
                let rtoks = tokenize(0, &resolved)
                    .map_err(|e| format!("migrated Phase lex error: {e}"))?;
                let rprog = parse_as_written(&rtoks)
                    .map_err(|rds| format!("migrated Phase parse error: {rds:?}"))?;
                let rhir = check_program(&rprog).map_err(|rds| {
                    let mut msg = String::new();
                    for d in &rds {
                        let _ = writeln!(msg, "error[{}]: {}", d.code, d.message);
                    }
                    let _ = write!(msg, "--- emitted ---\n{raw_phase}");
                    msg
                })?;
                return Ok((raw_phase.to_string(), rprog, rhir));
            }
            let mut resolved_ok = None;
            if let Ok(resolved_src) = crate::std_loader::resolve_std_source(None, raw_phase) {
                if let Ok(rtoks) = tokenize(0, &resolved_src) {
                    if let Ok(rprog) = parse_as_written(&rtoks) {
                        if let Ok(rhir) = check_program(&rprog) {
                            resolved_ok = Some(rhir);
                        }
                    }
                }
            }
            if let Some(rhir) = resolved_ok {
                return Ok((raw_phase.to_string(), prog, rhir));
            }
            let mut msg = String::new();
            for d in &ds {
                let _ = writeln!(msg, "error[{}]: {}", d.code, d.message);
            }
            let _ = write!(msg, "--- emitted ---\n{raw_phase}");
            return Err(msg);
        }
    };

    let formatted_phase = phase_agent::format_program(&prog);
    let fmt_ok = tokenize(0, &formatted_phase).ok().and_then(|ft| {
        let fp = parse_as_written(&ft).ok()?;
        let fh = check_program(&fp).ok()?;
        Some((formatted_phase.clone(), fp, fh))
    });
    if let Some(res) = fmt_ok {
        return Ok(res);
    }
    if allow_raw_fallback {
        return Ok((raw_phase.to_string(), prog, raw_hir));
    }
    let fmt_toks = tokenize(0, &formatted_phase).map_err(|e| {
        format!("formatted migrated Phase lex error: {e}\n--- formatted ---\n{formatted_phase}")
    })?;
    let fmt_prog = parse_as_written(&fmt_toks).map_err(|ds| {
        format!(
            "formatted migrated Phase parse error: {ds:?}\n--- formatted ---\n{formatted_phase}"
        )
    })?;
    let fmt_hir = match check_program(&fmt_prog) {
        Ok(h) => h,
        Err(ds) => {
            let mut msg = String::new();
            for d in &ds {
                let _ = writeln!(msg, "error[{}]: {}", d.code, d.message);
            }
            let _ = write!(msg, "--- formatted ---\n{formatted_phase}");
            return Err(msg);
        }
    };
    Ok((formatted_phase, fmt_prog, fmt_hir))
}

fn write_migrated_outputs(
    input: &Path,
    out: Option<&Path>,
    lossless: bool,
    orig_name: &str,
    phase_src: &str,
    prog: &phase_ast::Program,
    hir: &phase_hir::TypedHir,
    n_structs: usize,
    n_fns: usize,
    via_label: Option<&str>,
) -> ExitCode {
    if let Some(dest) = out {
        if let Err(e) = fs::write(dest, phase_src) {
            eprintln!("error: failed to write `{}`: {e}", dest.display());
            return ExitCode::from(1);
        }
        if lossless {
            let phir_path = dest.with_extension("phir");
            let gir = ast_to_graph_with_hir(prog, Some(hir), orig_name);
            match encode_binary(&gir) {
                Ok(bytes) => {
                    if let Err(e) = fs::write(&phir_path, &bytes) {
                        eprintln!("error: failed to write `{}`: {e}", phir_path.display());
                        return ExitCode::from(1);
                    }
                    println!(
                        "Wrote lossless canonical PHIR metadata: {} ({} bytes)",
                        phir_path.display(),
                        bytes.len()
                    );
                }
                Err(e) => {
                    eprintln!("error: failed to encode PHIR: {e}");
                    return ExitCode::from(1);
                }
            }
        }
        if let Some(via) = via_label {
            println!(
                "Migrated {} -> {} via {via} ({n_structs} struct(s), {n_fns} fn(s), HIR verified OK)",
                input.display(),
                dest.display()
            );
        } else {
            println!(
                "Migrated {} -> {} ({n_structs} struct(s), {n_fns} fn(s), HIR verified OK)",
                input.display(),
                dest.display()
            );
        }
    } else {
        print!("{phase_src}");
    }
    ExitCode::SUCCESS
}

pub fn cmd_migrate(
    input: &Path,
    out: Option<&Path>,
    lossless: bool,
    verify_equiv: bool,
) -> ExitCode {
    let lang = match SrcLang::from_path(input) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };
    let orig_src = match fs::read_to_string(input) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: failed to read `{}`: {e}", input.display());
            return ExitCode::from(1);
        }
    };
    let orig_name = input
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("input");

    // Prefer pure-Phase converters for C, Python, and Rust (when not running built-in --verify-equiv), Go, and JS.
    let use_pure_first = matches!(lang, SrcLang::Go | SrcLang::Js)
        || (matches!(
            lang,
            SrcLang::C | SrcLang::Cpp | SrcLang::Python | SrcLang::Rust
        ) && !verify_equiv);
    if use_pure_first {
        match try_run_pure_converter(lang, input, &orig_src) {
            Some(Ok((conv_label, raw_phase))) => {
                match verify_and_optionally_format(&raw_phase, true) {
                    Ok((final_phase, prog, hir)) => {
                        if verify_equiv {
                            eprintln!(
                                "error: --verify-equiv is not yet supported for pure-Phase converter `{conv_label}`"
                            );
                            return ExitCode::from(1);
                        }
                        let (n_structs, n_fns, _) = count_phase_items(&prog);
                        return write_migrated_outputs(
                            input,
                            out,
                            lossless,
                            orig_name,
                            &final_phase,
                            &prog,
                            &hir,
                            n_structs,
                            n_fns,
                            Some(&conv_label),
                        );
                    }
                    Err(e) => {
                        if lang == SrcLang::C {
                            if let Some(merged) = try_merge_c_siblings_for_pure_converter(input, &orig_src, &raw_phase) {
                                if let Ok((final_phase, prog, hir)) = verify_and_optionally_format(&merged, true) {
                                    if verify_equiv {
                                        eprintln!(
                                            "error: --verify-equiv is not yet supported for pure-Phase converter `{conv_label}`"
                                        );
                                        return ExitCode::from(1);
                                    }
                                    let (n_structs, n_fns, _) = count_phase_items(&prog);
                                    return write_migrated_outputs(
                                        input,
                                        out,
                                        lossless,
                                        orig_name,
                                        &final_phase,
                                        &prog,
                                        &hir,
                                        n_structs,
                                        n_fns,
                                        Some(&conv_label),
                                    );
                                }
                            }
                        }
                        if matches!(lang, SrcLang::Go | SrcLang::Js) {
                            eprintln!("error: {conv_label} output failed verification: {e}");
                            return ExitCode::from(1);
                        }
                        eprintln!(
                            "note: {conv_label} output failed verification ({e}), trying built-in {} migrator",
                            lang.name()
                        );
                    }
                }
            }
            Some(Err(e)) => {
                if matches!(lang, SrcLang::Go | SrcLang::Js) {
                    eprintln!("error: migration failed: {e}");
                    return ExitCode::from(1);
                }
                eprintln!("note: {e}; trying built-in {} migrator", lang.name());
            }
            None => {
                if matches!(lang, SrcLang::Go | SrcLang::Js) {
                    let (env_var, bin_name) = match lang {
                        SrcLang::Go => ("PHASE_GO_CONVERT", "phase_go_convert"),
                        SrcLang::Js => ("PHASE_JS_CONVERT", "phase_js_convert"),
                        _ => ("", ""),
                    };
                    eprintln!(
                        "error: no pure-Phase {} converter found (set {env_var} or install {bin_name} next to phasec or in ~/.local/bin)",
                        lang.name()
                    );
                    return ExitCode::from(1);
                }
            }
        }
    }

    let migrated = match lang {
        SrcLang::C | SrcLang::Cpp => {
            let expanded = inline_local_c_includes(&orig_src, input.parent());
            parse_c_or_cpp_module(&expanded, lang)
        }
        SrcLang::Rust => parse_rust_module(&orig_src),
        SrcLang::Python => parse_python_module(&orig_src),
        SrcLang::Go | SrcLang::Js => Err(format!(
            "pure-Phase {} converter is required",
            lang.name()
        )),
    };
    let migrated = match migrated {
        Ok(m) => m,
        Err(e) => {
            eprintln!("error: migration failed: {e}");
            return ExitCode::from(1);
        }
    };

    let raw_phase = emit_phase_from_migrated(&migrated, orig_name);
    let (formatted_phase, fmt_prog, hir) = match verify_and_optionally_format(&raw_phase, false) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };
    let rc = write_migrated_outputs(
        input,
        out,
        lossless,
        orig_name,
        &formatted_phase,
        &fmt_prog,
        &hir,
        migrated.structs.len(),
        migrated.fns.len(),
        None,
    );
    if rc != ExitCode::SUCCESS {
        return rc;
    }

    if verify_equiv {
        match verify_migrated_equivalence(input, &orig_src, &migrated, &formatted_phase) {
            Ok((n_fns, n_vecs)) => {
                println!(
                    "EQUIV VERIFIED ({}): {n_fns} fn(s), {n_vecs}/{n_vecs} differential vectors matched (0 mismatches)",
                    lang.name()
                );
            }
            Err(e) => {
                eprintln!("error: --verify-equiv FAILED: {e}");
                return ExitCode::from(1);
            }
        }
    }

    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpp_portable_if_macros_and_fallthrough_switch() {
        let src = r#"
#if defined(_MSC_VER)
#define BIG_CONSTANT(x) (x)
#else
#define FORCE_INLINE
#define ROTL32(x,y) rotl32(x,y)
#define BIG_CONSTANT(x) (x##LLU)
#endif
FORCE_INLINE uint32_t rotl32(uint32_t x, int8_t r) { return (x << r) | (x >> (32 - r)); }
uint32_t tail_mix(const void* key, int len) {
  const uint8_t* data = (const uint8_t*)key;
  uint32_t h = 0;
  switch (len & 3) {
  case 3: h ^= data[2] << 16;
  case 2: h ^= data[1] << 8;
  case 1: h ^= data[0]; h *= 0x5bd1e995;
  };
  return ROTL32(h, 13);
}
"#;
        let m = parse_c_or_cpp_module(src, SrcLang::Cpp).expect("cpp parses");
        let out = emit_phase_from_migrated(&m, "hash.cpp");
        assert!(out.contains("key: &[u8]"), "expected void*->&[u8]:\n{out}");
        assert!(out.contains("__mig_sw_fall_"), "expected fallthrough flag:\n{out}");
        assert!(out.contains("rotl32(h, 13i8)"), "expected tab #define macro expansion:\n{out}");
        assert!(out.contains("wrapping_mul"), "expected wrapping mul:\n{out}");
    }

    #[test]
    fn cpp_one_arg_getblock_cursor_offsets_and_nontrivial_guard() {
        let portable_src = r#"
static inline uint32_t getblock(const uint32_t * p) {
  const uint8_t *c = (const uint8_t *)p;
  return (uint32_t)c[0] | (uint32_t)c[1] << 8 | (uint32_t)c[2] << 16 | (uint32_t)c[3] << 24;
}
static inline uint64_t getblock(const uint64_t * p) {
  const uint8_t *c = (const uint8_t *)p;
  return (uint64_t)c[0] | (uint64_t)c[1] << 8 | (uint64_t)c[2] << 16 | (uint64_t)c[3] << 24 |
         (uint64_t)c[4] << 32 | (uint64_t)c[5] << 40 | (uint64_t)c[6] << 48 | (uint64_t)c[7] << 56;
}
uint64_t scan_blocks(const void * key, int len) {
  uint64_t acc = 0;
  const uint64_t * data = (const uint64_t *)key;
  const uint64_t * end = data + (len / 8);
  while (data != end) {
    uint64_t k = getblock(data++);
    acc ^= k;
  }
  return acc;
}
"#;
        let m = parse_c_or_cpp_module(portable_src, SrcLang::Cpp).expect("portable 1-arg parses");
        assert!(m.needs_c_le_helpers, "portable 1-arg getblock should use LE helpers");
        let out = emit_phase_from_migrated(&m, "scan.cpp");
        assert!(out.contains("__mig_off_data != __mig_off_end"), "{out}");
        assert!(out.contains("__mig_rd_u64_le(key, __mig_off_data)"), "{out}");
        assert!(out.contains("__mig_off_data += 8usize"), "{out}");

        // Non-trivial 1-arg getblock must NOT be dropped.
        let nt_src = r#"
uint32_t getblock(const uint32_t * p) { return *p ^ 0x55aa55aau; }
uint64_t getblock(const uint64_t * p) { return *p ^ 0x11223344u; }
uint32_t use_nt(const uint32_t * p) { return getblock(p); }
"#;
        let m_nt = parse_c_or_cpp_module(nt_src, SrcLang::Cpp).expect("nontrivial 1-arg parses");
        assert!(!m_nt.needs_c_le_helpers, "non-trivial 1-arg getblock must stay preserved");
        let out_nt = emit_phase_from_migrated(&m_nt, "nt.cpp");
        assert!(out_nt.contains("0x55aa55aa"), "{out_nt}");
        assert!(out_nt.contains("pub fn getblock_u32"), "{out_nt}");
        assert!(out_nt.contains("pub fn getblock_u64"), "{out_nt}");
    }

    #[test]
    fn c_cursor_cmp_relational_and_word_boundary() {
        let src = r#"
#include <stdint.h>
uint32_t djb2_hash(const void* key, int len) {
    const uint8_t* p = (const uint8_t*)key;
    const uint8_t* end = p + len;
    uint32_t h = 5381u;
    while (p < end) {
        h = ((h << 5) + h) + (uint32_t)(*p++);
    }
    return h;
}
"#;
        let m = parse_c_or_cpp_module(src, SrcLang::Cpp).expect("djb2 parses");
        let out = emit_phase_from_migrated(&m, "djb2.cpp");
        assert!(out.contains("__mig_off_p < __mig_off_end"), "{out}");
        assert!(out.contains("key[__mig_off_p]"), "{out}");
        assert!(out.contains("__mig_off_p += 1usize"), "{out}");

        // Word-boundary check: short cursor name `p` must not match inside `tmp < end` or `p < end_idx`.
        let mut aliases = BTreeMap::new();
        aliases.insert(
            "p".to_string(),
            SliceAlias {
                root: "key".to_string(),
                init_off: "__mig_off_p".to_string(),
                elem: MType::U8,
                is_cursor: true,
                stride: 1,
                from_param: false,
            },
        );
        aliases.insert(
            "end".to_string(),
            SliceAlias {
                root: "key".to_string(),
                init_off: "__mig_off_end".to_string(),
                elem: MType::U8,
                is_cursor: true,
                stride: 1,
                from_param: false,
            },
        );
        assert_eq!(rewrite_c_cursor_cmp("while p < end {", &aliases), "while __mig_off_p < __mig_off_end {");
        assert_eq!(rewrite_c_cursor_cmp("while p<=end {", &aliases), "while __mig_off_p <= __mig_off_end {");
        assert_eq!(rewrite_c_cursor_cmp("while tmp < end {", &aliases), "while tmp < end {");
        assert_eq!(rewrite_c_cursor_cmp("while p < end_idx {", &aliases), "while p < end_idx {");
        assert_eq!(rewrite_c_cursor_cmp("while end > p {", &aliases), "while __mig_off_end > __mig_off_p {");
    }

    #[test]
    fn c_unsigned_modular_wrap_expr() {
        assert_eq!(
            wrap_c_unsigned_expr("(h << 5) + h + key[__mig_off_p] as u32", "u32"),
            "wrapping_add(wrapping_add((h << 5), h), key[__mig_off_p] as u32)"
        );
        assert_eq!(
            wrap_c_unsigned_expr("-(crc & 1u32)", "u32"),
            "wrapping_sub(0u32, (crc & 1u32))"
        );
        assert_eq!(
            wrap_c_unsigned_expr("h ^ t * 0x85ebca6bu32", "u32"),
            "h ^ wrapping_mul(t, 0x85ebca6bu32)"
        );
        assert_eq!(
            wrap_c_unsigned_expr("key[i as usize] as u32 + (h << 6) + (h << 16) - h", "u32"),
            "wrapping_sub(wrapping_add(wrapping_add(key[i as usize] as u32, (h << 6)), (h << 16)), h)"
        );
        // Must not disturb slice-index arithmetic inside brackets.
        assert_eq!(
            wrap_c_unsigned_expr("key[(i * 4 + 1) as usize] as u32", "u32"),
            "key[(i * 4 + 1) as usize] as u32"
        );
    }

    #[test]
    fn c_ptr_sub_cursor_and_offset_cmp() {
        let src = r#"
#include <stdint.h>
uint32_t sum_tail(const void* key, int len) {
    const uint8_t* p = (const uint8_t*)key;
    const uint8_t* end = p + len;
    uint32_t acc = 0u;
    if (len >= 16) {
        const uint8_t* limit = end - 16;
        while (p <= limit) {
            acc += (uint32_t)(*p++);
        }
    }
    while (p + 4 <= end) {
        acc += (uint32_t)p[0];
        p += 4;
    }
    return acc;
}
"#;
        let m = parse_c_or_cpp_module(src, SrcLang::Cpp).expect("sum_tail parses");
        let out = emit_phase_from_migrated(&m, "sum_tail.cpp");
        assert!(out.contains("let mut __mig_off_limit: usize = __mig_off_end - ((16) as usize)"), "{out}");
        assert!(out.contains("__mig_off_p <= __mig_off_limit"), "{out}");
        assert!(out.contains("__mig_off_p + ((4) as usize) <= __mig_off_end"), "{out}");
    }

    #[test]
    fn cpp_class_lowering_with_ref_cursor_and_bool_parens() {
        let src = r#"
class ByteAcc {
public:
  void Reset(uint32_t seed = 0) {
    m_acc = seed;
    m_cnt = 0;
  }
  void Feed(const unsigned char * data, int len) {
    Step(data, len);
  }
private:
  static const uint32_t MIX = 0x9e3779b1u;
  void Step(const unsigned char * & data, int & len) {
    while (len && ((len < 4) || m_cnt)) {
      m_acc |= *data++ << (m_cnt * 8);
      m_cnt++;
      len--;
    }
  }
  uint32_t m_acc;
  uint32_t m_cnt;
};
"#;
        let m = parse_c_or_cpp_module(src, SrcLang::Cpp).expect("cpp class parses");
        let out = emit_phase_from_migrated(&m, "acc.cpp");
        assert!(out.contains("pub copy struct ByteAcc"), "{out}");
        assert!(out.contains("pub fn ByteAcc_Reset(self: &mut ByteAcc, seed: u32)"), "{out}");
        assert!(out.contains("pub fn ByteAcc_Step(self: &mut ByteAcc, data: &[u8], __mig_in_off_data: usize, len: i32) -> (usize, i32)"), "{out}");
        assert!(out.contains("let (__mig_ref_0, __mig_ref_1) = ByteAcc_Step(self, data, __mig_off_data, len)"), "{out}");
        assert!(out.contains("(len != 0) && ((len < 4) || (self.m_cnt != 0))"), "{out}");
        assert!(!out.contains("__mig_off_data + ((__mig_off_data)"), "double offset bug:\n{out}");
        assert!(out.contains("data[__mig_off_data]"), "{out}");
        assert!(out.contains("__mig_off_data += 1usize"), "{out}");
    }

    #[test]
    fn cpp_switch_cond_return_falls_through_and_nontrivial_getblock_kept() {
        let sw_src = r#"
uint32_t sw_test(int x, int flag) {
  uint32_t h = 0;
  switch (x) {
  case 3: h += 100;
  case 2: if (flag) return 999;
  case 1: h += 1;
  };
  return h;
}
"#;
        let m1 = parse_c_or_cpp_module(sw_src, SrcLang::Cpp).expect("sw parses");
        let out1 = emit_phase_from_migrated(&m1, "sw.cpp");
        assert!(out1.contains("__mig_sw_fall_"), "{out1}");
        assert!(
            !out1.contains("= false\n  }\n  if __mig_sw_fall_"),
            "conditional return must not clear fallthrough flag:\n{out1}"
        );
        let gb_src = r#"
uint32_t getblock(const uint32_t* p, int i) { return p[i] ^ 0xdeadbeefu; }
uint64_t getblock(const uint64_t* p, int i) { return p[i] ^ 0x1234u; }
uint32_t caller(const void* key) {
  const uint8_t* data = (const uint8_t*)key;
  const uint32_t* b = (const uint32_t*)data;
  return getblock(b, 0);
}
"#;
        let m2 = parse_c_or_cpp_module(gb_src, SrcLang::Cpp).expect("gb parses");
        assert!(!m2.needs_c_le_helpers, "non-trivial getblock must not become LE helper");
        let out2 = emit_phase_from_migrated(&m2, "gb.cpp");
        assert!(out2.contains("0xdeadbeef"), "getblock body must be preserved:\n{out2}");
        assert!(out2.contains("pub fn getblock_u32"), "{out2}");
        assert!(out2.contains("pub fn getblock_u64"), "{out2}");
    }

    #[test]
    fn cpp_overload_mangling_and_safe_le_slice_ops() {
        let src = r#"
uint32_t getblock(const uint32_t* p, int i) { return p[i]; }
uint64_t getblock(const uint64_t* p, int i) { return p[i]; }
uint32_t fmix(uint32_t h) { h ^= h >> 16; return h; }
uint64_t fmix(uint64_t k) { k ^= k >> 33; return k; }
void mix_out(const void* key, int len, void* out) {
  const uint8_t* data = (const uint8_t*)key;
  const uint32_t* blocks = (const uint32_t*)(data + len);
  uint32_t a = fmix(getblock(blocks, -1));
  uint64_t b = fmix(uint64_t(a));
  *(uint32_t*)out = a;
  ((uint64_t*)out)[1] = b;
}
"#;
        let m = parse_c_or_cpp_module(src, SrcLang::Cpp).expect("cpp overloads parse");
        assert!(m.needs_c_le_helpers);
        let out = emit_phase_from_migrated(&m, "ov.cpp");
        assert!(out.contains("pub fn fmix_u32"), "{out}");
        assert!(out.contains("pub fn fmix_u64"), "{out}");
        assert!(out.contains("__mig_rd_u32_le("), "{out}");
        assert!(out.contains("__mig_wr_u32_le("), "{out}");
        assert!(out.contains("__mig_wr_u64_le("), "{out}");
    }

    #[test]
    fn rust_match_lowering_handles_multibyte_utf8() {
        let body = "let label = \"caf\u{00e9}\";\n// caf\u{00e9}\nlet x = match n {\n  0 => 1,\n  _ => 2,\n};";
        let out = lower_rust_match_exprs(body, &MType::I64);
        assert!(out.contains("let mut x"), "expected lowered match, got: {out}");
    }

    #[test]
    fn python_hoists_branch_locals_mut_params_and_float_tuples() {
        let src = "\
ONE_THIRD = 1.0/3.0
def mix(r, g, b):
    hi = max(r, g, b)
    lo = min(r, g, b)
    if lo == hi:
        return 0.0, hi, 0.0
    if r == hi:
        h = (g - b) % 1.0
    else:
        h = ONE_THIRD
    r = h
    return r, hi, lo
";
        let m = parse_python_module(src).expect("python module parses");
        assert_eq!(m.py_consts.len(), 1);
        assert!(m.needs_py_ffloormod);
        assert!(m.needs_py_fminmax);
        let f = &m.fns[0];
        assert_eq!(f.ret, MType::Tuple(vec![MType::F64, MType::F64, MType::F64]));
        let body = f.body_lines.join("\n");
        assert!(body.contains("let mut r: f64 = r"), "expected mut param shadow:\n{body}");
        assert!(body.contains("let mut h: f64 = 0.0"), "expected hoisted branch local:\n{body}");
        assert!(body.contains("return (0.0, hi, 0.0)"), "expected parenthesized tuple:\n{body}");
    }

    #[test]
    fn rust_type_parses_narrow_ints_and_byte_slices() {
        let known = BTreeSet::new();
        assert_eq!(parse_rust_type("&[u8]", &known).unwrap().to_phase(), "&[u8]");
        assert_eq!(
            parse_rust_type("&mut [u16]", &known).unwrap().to_phase(),
            "&mut [u16]"
        );
        assert_eq!(parse_rust_type("i8", &known).unwrap().to_phase(), "i8");
        assert_eq!(parse_rust_type("u8", &known).unwrap().to_phase(), "u8");
        assert_eq!(parse_rust_type("i16", &known).unwrap().to_phase(), "i16");
        assert_eq!(parse_rust_type("u16", &known).unwrap().to_phase(), "u16");
    }

    #[test]
    fn rust_stmt_lowers_ref_for_loop_and_bitwise_assign() {
        assert_eq!(
            lower_rust_stmt("for &b in data {"),
            "for __mig_i in 0..data.len {\n  let b = data[__mig_i]"
        );
        assert_eq!(
            lower_rust_stmt("for &mut x in buf {"),
            "for __mig_i in 0..buf.len {\n  let x = buf[__mig_i]"
        );
        assert_eq!(
            lower_rust_stmt("for i in 0..n {"),
            "for i in 0..n {"
        );
        assert_eq!(
            lower_rust_stmt("hash ^= b as u64"),
            "hash = hash ^ (b as u64)"
        );
        assert_eq!(
            lower_rust_stmt("acc <<= shift + 1"),
            "acc = acc << (shift + 1)"
        );
        assert_eq!(lower_rust_stmt("mask &= 0xff"), "mask = mask & (0xff)");
    }

    #[test]
    fn rust_array_type_and_repeat_literal_lower_cleanly() {
        let known = BTreeSet::new();
        let ty = parse_rust_type("[i32; 8]", &known).expect("array type parses");
        assert_eq!(ty.to_phase(), "[i32; 8]");
        assert_eq!(
            expand_rust_repeat_array("[0; 4]", Some(&MType::I32)),
            "[0i32, 0i32, 0i32, 0i32]"
        );
    }

    #[test]
    fn rust_impl_block_and_struct_literal_lower_cleanly() {
        let src = r#"pub struct Counter {
    pub vals: [i32; 4],
    pub n: usize,
}
impl Counter {
    pub fn new() -> Counter {
        Counter { vals: [0; 4], n: 0 }
    }
    pub fn add(&mut self, x: i32) {
        self.vals[self.n] = x;
        self.n += 1;
    }
}
pub fn run_counter(v: i32) -> usize {
    let mut c = Counter::new();
    c.add(v);
    c.n
}
"#;
        let m = parse_rust_module(src).expect("rust impl module parses");
        let out = emit_phase_from_migrated(&m, "test.rs");
        assert!(out.contains("pub vals: [i32; 4]"), "{out}");
        assert!(out.contains("pub fn Counter_new() -> Counter"), "{out}");
        assert!(out.contains("Counter([0i32, 0i32, 0i32, 0i32], 0)"), "{out}");
        assert!(out.contains("pub fn Counter_add(self_ref: &mut Counter, x: i32)"), "{out}");
        assert!(out.contains("let mut c = Counter_new()"), "{out}");
        assert!(out.contains("Counter_add(&mut c, v)"), "{out}");
    }

    #[test]
    fn rust_tuple_let_destructuring_lowers_cleanly() {
        let src = r#"pub fn fib_tuple(n: i64) -> i64 {
    let (mut a, mut b) = (0i64, 1i64);
    for _ in 0..n {
        let (na, nb) = (b, a + b);
        a = na;
        b = nb;
    }
    a
}
"#;
        let m = parse_rust_module(src).expect("rust tuple let module parses");
        let out = emit_phase_from_migrated(&m, "tuple.rs");
        assert!(out.contains("let __mig_t_0 = 0i64"), "{out}");
        assert!(out.contains("let __mig_t_1 = 1i64"), "{out}");
        assert!(out.contains("let mut a = __mig_t_0"), "{out}");
        assert!(out.contains("let mut b = __mig_t_1"), "{out}");
        assert!(out.contains("for __mig_unused_i in 0..n"), "{out}");
        assert!(out.contains("let na = __mig_t_0"), "{out}");
        assert!(out.contains("let nb = __mig_t_1"), "{out}");
    }

    #[test]
    fn rust_range_rev_and_step_by_loops() {
        let src = r#"pub fn sum_chunks(xs: &[i64]) -> i64 {
    let mut acc: i64 = 0;
    for i in (0..xs.len()).step_by(2) {
        acc += xs[i];
    }
    acc
}
pub fn rev_sum_rs(xs: &[i64]) -> i64 {
    let mut acc: i64 = 0;
    for i in (0..xs.len()).rev() {
        acc += xs[i];
    }
    acc
}
pub fn incl_rev(n: usize) -> usize {
    let mut acc: usize = 0;
    for i in (0..=n).rev() {
        acc += i;
    }
    acc
}
"#;
        let m = parse_rust_module(src).expect("rust rev/step_by module parses");
        let out = emit_phase_from_migrated(&m, "ranges.rs");
        assert!(out.contains("let mut i: usize = 0usize"), "{out}");
        assert!(out.contains("while i < xs.len"), "{out}");
        assert!(out.contains("i += 2usize"), "{out}");
        assert!(out.contains("let mut i: usize = xs.len"), "{out}");
        assert!(out.contains("while i > 0usize"), "{out}");
        assert!(out.contains("i -= 1usize"), "{out}");
        assert!(out.contains("let mut i: usize = (n) + 1usize"), "{out}");
    }

    #[test]
    fn rust_for_iter_enumerate_and_wildcard_range() {
        let src = r#"pub fn weighted_sum(xs: &[i64]) -> i64 {
    let mut acc: i64 = 0;
    for (i, &x) in xs.iter().enumerate() {
        acc += (i as i64) * x;
    }
    acc
}

pub fn count_steps(n: i64) -> i64 {
    let mut c: i64 = 0;
    for _ in 0..n {
        c += 1;
    }
    c
}
"#;
        let m = parse_rust_module(src).expect("rust enumerate module parses");
        let out = emit_phase_from_migrated(&m, "enum.rs");
        assert!(out.contains("for i in 0usize..xs.len"), "{out}");
        assert!(out.contains("let x = xs[i]"), "{out}");
        assert!(out.contains("for __mig_unused_i in 0..n"), "{out}");
    }

    #[test]
    fn rust_match_or_range_byte_and_let_binding() {
        let src = r#"pub fn classify_code(code: i64) -> i64 {
    match code {
        0 => 10,
        1 | 2 => 20,
        10..=19 => 30,
        _ => -1,
    }
}

pub fn step_score(tag: u8, x: i64) -> i64 {
    let mult = match tag {
        b'a' | b'e' => 3,
        b'0' => 2,
        _ => 1,
    };
    x * mult
}
"#;
        let m = parse_rust_module(src).expect("rust match module parses");
        let out = emit_phase_from_migrated(&m, "match.rs");
        assert!(out.contains("let __mig_m_0 = code"), "{out}");
        assert!(out.contains("(__mig_m_0 == 1) || (__mig_m_0 == 2)"), "{out}");
        assert!(out.contains("__mig_m_0 >= 10 && __mig_m_0 <= 19"), "{out}");
        assert!(out.contains("('a' as u8)"), "{out}");
        assert!(out.contains("('e' as u8)"), "{out}");
        assert!(out.contains("let mut mult: i64 = 0i64"), "{out}");
    }

    #[test]
    fn rust_iterator_chains_lower_to_index_loops() {
        let src = r#"pub fn sum_sq(xs: &[i64]) -> i64 {
    xs.iter().map(|&x| x * x).sum()
}
pub fn count_pos(xs: &[i32]) -> usize {
    xs.iter().filter(|&&x| x > 0).count()
}
pub fn dot_zip(a: &[f64], b: &[f64]) -> f64 {
    a.iter().zip(b.iter()).map(|(x, y)| x * y).sum()
}
pub fn plain_sum(xs: &[i32]) -> i32 {
    xs.iter().sum()
}
"#;
        let m = parse_rust_module(src).expect("rust iter module parses");
        let out = emit_phase_from_migrated(&m, "iters.rs");
        assert!(out.contains("let mut __mig_acc: i64 = 0i64"), "{out}");
        assert!(out.contains("__mig_acc += x * x"), "{out}");
        assert!(out.contains("let mut __mig_cnt: usize = 0usize"), "{out}");
        assert!(out.contains("if x > 0"), "{out}");
        assert!(out.contains("let __mig_n: usize = if a.len < b.len"), "{out}");
        assert!(out.contains("__mig_acc += xs[__mig_i]"), "{out}");
    }

    #[test]
    fn rust_module_preserves_byte_slice_param_and_lowers_loop() {
        let rs = r#"
pub fn hash_bytes(data: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325u64;
    for &b in data {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3u64);
    }
    h
}
"#;
        let m = parse_rust_module(rs).expect("parse_rust_module should succeed");
        assert_eq!(m.fns.len(), 1);
        assert_eq!(m.fns[0].params.len(), 1);
        assert_eq!(m.fns[0].params[0].0, "data");
        assert_eq!(m.fns[0].params[0].1.to_phase(), "&[u8]");
        let joined = m.fns[0].body_lines.join("\n");
        assert!(joined.contains("for __mig_i in 0..data.len {\n  let b = data[__mig_i]"), "got:\n{joined}");
        assert!(joined.contains("h = h ^ (b as u64)"), "got:\n{joined}");
        assert!(joined.contains("wrapping_mul(h, 0x100000001b3u64)"), "got:\n{joined}");
    }

    #[test]
    fn c_type_parses_narrow_ints() {
        let known = BTreeSet::new();
        assert_eq!(
            parse_c_type("const uint8_t *", &known).unwrap().to_phase(),
            "&[u8]"
        );
        assert_eq!(
            parse_c_type("int16_t", &known).unwrap().to_phase(),
            "i16"
        );
    }

    #[test]
    fn c_bool_cond_lowers_negation_and_int_truthiness() {
        let mut vt = BTreeMap::new();
        vt.insert("ok".to_string(), MType::Bool);
        vt.insert("flag".to_string(), MType::I32);
        assert_eq!(
            translate_c_expr("!check_valid(data, len)", &vt, Some(&MType::Bool)),
            "(check_valid(data, len) == 0)"
        );
        assert_eq!(
            translate_c_expr("flag", &vt, Some(&MType::Bool)),
            "(flag != 0)"
        );
        assert_eq!(
            translate_c_expr("flag && x < 10", &vt, Some(&MType::Bool)),
            "(flag != 0) && x < 10"
        );
        assert_eq!(
            translate_c_expr("ok", &vt, Some(&MType::Bool)),
            "ok"
        );
        assert_eq!(
            translate_c_expr("!ok", &vt, Some(&MType::Bool)),
            "!(ok)"
        );
        assert_eq!(
            translate_c_expr("(b & 0xC0u) != 0x80u", &vt, Some(&MType::Bool)),
            "(b & 0xC0u32) != 0x80u32"
        );
        assert_eq!(
            translate_c_expr("x << 1", &vt, Some(&MType::Bool)),
            "(x << 1 != 0)"
        );
    }

    #[test]
    fn c_compound_literal_reorders_and_zero_fills() {
        let src = r#"
typedef struct {
    int64_t x;
    int64_t y;
    int64_t z;
} Box3;

Box3 make_box(int64_t x, int64_t y, int64_t z) {
    return (Box3){ .z = z, .x = x, .y = y };
}

int64_t sum_box(int64_t x, int64_t y) {
    Box3 b = (Box3){ x, y };
    return b.x * 10 + b.y + b.z * 100;
}
"#;
        let m = parse_c_or_cpp_module(src, SrcLang::C).expect("c compound literal parses");
        let out = emit_phase_from_migrated(&m, "compound.c");
        assert!(out.contains("return Box3(x, y, z)"), "{out}");
        assert!(out.contains("let mut b: Box3 = Box3(x, y, 0i64)"), "{out}");
    }

    #[test]
    fn c_out_of_order_and_partial_designated_init() {
        let src = r#"
typedef struct {
    int64_t x;
    int64_t y;
    int64_t z;
} Box3;

int64_t weighted_box(int64_t x, int64_t y, int64_t z) {
    Box3 b = { .z = z, .x = x, .y = y };
    Box3 p = { .y = 10 };
    return b.x + b.y + b.z + p.x + p.y + p.z;
}
"#;
        let m = parse_c_or_cpp_module(src, SrcLang::C).expect("c designated init parses");
        let out = emit_phase_from_migrated(&m, "box3.c");
        assert!(out.contains("let mut b: Box3 = Box3(x, y, z)"), "{out}");
        assert!(out.contains("let mut p: Box3 = Box3(0i64, 10i64, 0i64)"), "{out}");
    }

    #[test]
    fn c_struct_brace_init_lowers_to_ctor() {
        let src = r#"
typedef struct {
    int64_t x;
    int64_t y;
} Vec2;

int64_t dot_origin(int64_t x, int64_t y, int64_t dx, int64_t dy) {
    Vec2 a = { x, y };
    Vec2 b = { .x = dx, .y = dy };
    return a.x * b.x + a.y * b.y;
}
"#;
        let m = parse_c_or_cpp_module(src, SrcLang::C).expect("c struct brace init parses");
        let out = emit_phase_from_migrated(&m, "vec2.c");
        assert!(out.contains("let mut a: Vec2 = Vec2(x, y)"), "{out}");
        assert!(out.contains("let mut b: Vec2 = Vec2(dx, dy)"), "{out}");
    }

    #[test]
    fn c_multi_vardecl_lowers_to_separate_lets() {
        let src = r#"
int64_t fib_c(int64_t n) {
    int64_t a = 0, b = 1, tmp;
    for (int64_t i = 0; i < n; i++) {
        tmp = a + b;
        a = b;
        b = tmp;
    }
    return a;
}
"#;
        let m = parse_c_or_cpp_module(src, SrcLang::C).expect("c multi vardecl parses");
        let out = emit_phase_from_migrated(&m, "multi.c");
        assert!(out.contains("let mut a: i64 = 0i64"), "{out}");
        assert!(out.contains("let mut b: i64 = 1i64"), "{out}");
        assert!(out.contains("let mut tmp: i64 = 0i64"), "{out}");
    }

    #[test]
    fn c_fixed_stack_array_decl_lowers_cleanly() {
        let vt = BTreeMap::new();
        let known = BTreeSet::new();
        let (n1, t1, l1) = try_translate_c_vardecl("int64_t stack_lo[4]", &vt, &known, "  ").unwrap();
        assert_eq!(n1, "stack_lo");
        assert_eq!(t1, MType::Slice { is_mut: true, elem: Box::new(MType::I64) });
        assert_eq!(l1, "  let mut stack_lo: [i64; 4] = [0i64, 0i64, 0i64, 0i64]");

        let (n2, _, l2) = try_translate_c_vardecl("uint32_t tbl[4] = { 1u, 2u }", &vt, &known, "").unwrap();
        assert_eq!(n2, "tbl");
        assert_eq!(l2, "let mut tbl: [u32; 4] = [1u32, 2u32, 0u32, 0u32]");

        assert!(try_translate_c_vardecl("arr[0] = 5", &vt, &known, "").is_none());
        assert!(try_translate_c_vardecl("int64_t big[99999]", &vt, &known, "").is_none());
    }

    #[test]
    fn python_inline_if_else_suite_expands() {
        let src = r#"def choose(a, x, lo, hi):
    while lo < hi:
        mid = (lo + hi) // 2
        if x < a[mid]: lo = mid
        elif x == a[mid]: return mid
        else: hi = mid
    return lo
"#;
        let m = parse_python_module(src).expect("python module parses");
        let out = emit_phase_from_migrated(&m, "inline_suite.py");
        assert!(out.contains("if (x < a[mid as usize])") || out.contains("if x < a[mid as usize]"), "missing if header:
{out}");
        assert!(out.contains("} else if (x == a[mid as usize])") || out.contains("} else if x == a[mid as usize]"), "missing elif header:
{out}");
        assert!(out.contains("} else {"), "missing else header:
{out}");
        assert!(!out.contains("let mut if "), "inline if leaked as local:
{out}");
        assert!(!out.contains("let mut else:"), "inline else leaked as local:
{out}");
        assert!(split_py_inline_suite(r#"if a[:1] == "a:b":"#).is_none());
    }

    #[test]
    fn python_single_quoted_strings_to_phase_strings() {
        assert_eq!(normalize_py_single_quoted_strings("'ISO-8859-1'"), "\"ISO-8859-1\"");
        assert_eq!(normalize_py_single_quoted_strings("''"), "\"\"");
        assert_eq!(normalize_py_single_quoted_strings("'x'"), "'x'");
        assert_eq!(normalize_py_single_quoted_strings("'\\n'"), "'\\n'");
        assert_eq!(normalize_py_single_quoted_strings("b'abc'"), "b'abc'");
    }

    #[test]
    fn python_raw_strings_escape_backslashes_for_phase() {
        assert_eq!(normalize_py_single_quoted_strings(r"r'\-'"), r#""\\-""#);
        assert_eq!(normalize_py_single_quoted_strings(r"r'\\'"), r#""\\\\""#);
        assert_eq!(normalize_py_single_quoted_strings(r"r'\\\1'"), r#""\\\\\\1""#);
        assert_eq!(normalize_py_single_quoted_strings(r#"R"a\nb""#), r#""a\\nb""#);
        assert_eq!(normalize_py_single_quoted_strings(r"r'x'"), r#""x""#);
        assert_eq!(normalize_py_single_quoted_strings(r"foo'ab'"), r#"foo"ab""#);
    }

    #[test]
    fn python_docstrings_quotes_and_str_bytes_lower_cleanly() {
        let src = r#"def count_punct(text: str) -> int:
    """Count '-' and ':' bytes -> summary int."""
    i = 0
    n = len(text)
    total = 0
    while i < n:
        ch = text[i]
        if ch == '-' or ch == ':' or ch == '"':
            total += 1
        i += 1
    return total
"#;
        let m = parse_python_module(src).expect("python module parses");
        let out = emit_phase_from_migrated(&m, "test.py");
        assert!(out.contains("pub fn count_punct(text: &[u8]) -> i64"), "{out}");
        assert!(!out.contains("Count '-'"), "docstring leaked: {out}");
        assert!(out.contains("let mut n: i64 = (text.len as i64)"), "{out}");
        assert!(out.contains("('-' as u8)"), "{out}");
        assert!(out.contains("(':' as u8)"), "{out}");
        assert!(out.contains("('\"' as u8)") || out.contains("('\"' as u8)"), "{out}");
    }

    #[test]
    fn python_min_max_genexpr_with_optional_filter() {
        let src = r#"def min_val(xs: list[int]) -> int:
    return min(x for x in xs)

def max_val(xs: list[int]) -> int:
    best = max(x * x for x in xs)
    return best

def min_pos(xs: list[int]) -> int:
    return min(x for x in xs if x > 0)

def max_even(xs: list[int]) -> int:
    best = max(x for x in xs if x % 2 == 0)
    return best
"#;
        let m = parse_python_module(src).expect("python min/max genexpr parses");
        let out = emit_phase_from_migrated(&m, "minmax.py");
        assert!(out.contains("let mut __mig_has: bool = false"), "{out}");
        assert!(out.contains("if !__mig_has || __mig_val < __mig_sum"), "{out}");
        assert!(out.contains("if !__mig_has || __mig_val > best"), "{out}");
        assert!(out.contains("if (x > 0)"), "{out}");
        assert!(out.contains("__py_floormod(x, 2) == 0"), "{out}");
    }

    #[test]
    fn python_any_all_genexpr_with_optional_filter() {
        let src = r#"def has_neg(xs: list[int]) -> bool:
    return any(x < 0 for x in xs)

def all_pos(xs: list[int]) -> bool:
    ok = all(x > 0 for x in xs)
    return ok

def any_even_pos(xs: list[int]) -> bool:
    return any(x % 2 == 0 for x in xs if x > 0)

def all_even_pos(xs: list[int]) -> bool:
    res = all(x % 2 == 0 for x in xs if x > 0)
    return res
"#;
        let m = parse_python_module(src).expect("python any/all genexpr parses");
        let out = emit_phase_from_migrated(&m, "anyall.py");
        assert!(out.contains("let mut __mig_pred: bool = false"), "{out}");
        assert!(out.contains("let mut ok: bool = true"), "{out}");
        assert!(out.contains("if !((x > 0))"), "{out}");
        assert!(out.contains("if (x > 0)"), "{out}");
        assert!(out.contains("let mut res: bool = true"), "{out}");
        assert!(out.contains("break"), "{out}");
    }

    #[test]
    fn python_sum_genexpr_with_optional_filter() {
        let src = r#"def sum_squares(xs: list[int]) -> int:
    return sum(x * x for x in xs)

def count_pos(xs: list[int]) -> int:
    total = sum(1 for x in xs if x > 0)
    return total
"#;
        let m = parse_python_module(src).expect("python sum genexpr parses");
        let out = emit_phase_from_migrated(&m, "gen.py");
        assert!(out.contains("let mut __mig_sum: i64 = 0i64"), "{out}");
        assert!(out.contains("for __mig_i in 0usize..xs.len"), "{out}");
        assert!(out.contains("__mig_sum += (x * x)"), "{out}");
        assert!(out.contains("let mut total: i64 = 0i64"), "{out}");
        assert!(out.contains("if (x > 0)"), "{out}");
        assert!(out.contains("total += 1"), "{out}");
    }

    #[test]
    fn python_zip_loop_with_min_len_and_wildcards() {
        let src = r#"def dot_product(xs: list[int], ys: list[int]) -> int:
    acc = 0
    for x, y in zip(xs, ys):
        acc += x * y
    return acc

def sum_first_of_three(a: list[int], b: list[int], c: list[int]) -> int:
    acc = 0
    for x, _, z in zip(a, b, c):
        acc += x + z
    return acc
"#;
        let m = parse_python_module(src).expect("python zip module parses");
        let out = emit_phase_from_migrated(&m, "zip.py");
        assert!(out.contains("let mut __mig_zn: usize = xs.len"), "{out}");
        assert!(out.contains("if ys.len < __mig_zn"), "{out}");
        assert!(out.contains("for __mig_i in 0usize..__mig_zn"), "{out}");
        assert!(out.contains("let x = xs[__mig_i]"), "{out}");
        assert!(out.contains("let y = ys[__mig_i]"), "{out}");
        assert!(out.contains("let z = c[__mig_i]"), "{out}");
    }

    #[test]
    fn python_enumerate_with_optional_start_and_wildcards() {
        let src = r#"def weighted_sum(xs: list[int]) -> int:
    total = 0
    for i, x in enumerate(xs):
        total += i * x
    return total

def first_above(xs: list[int], threshold: int) -> int:
    for idx, val in enumerate(xs, 1):
        if val > threshold:
            return idx
    return 0
"#;
        let m = parse_python_module(src).expect("python enumerate module parses");
        let out = emit_phase_from_migrated(&m, "enum.py");
        assert!(out.contains("for __mig_i in 0usize..xs.len"), "{out}");
        assert!(out.contains("let i: i64 = __mig_i as i64"), "{out}");
        assert!(out.contains("let idx: i64 = (__mig_i as i64) + (1)"), "{out}");
        assert!(out.contains("let val = xs[__mig_i]"), "{out}");
    }

    #[test]
    fn python_wildcard_range_list_iter_and_tuple_swap() {
        let src = r#"def fib_iter(n: int) -> int:
    a = 0
    b = 1
    for _ in range(n):
        a, b = b, a + b
    return a

def sum_list(xs: list[int]) -> int:
    acc = 0
    for x in xs:
        acc += x
    return acc
"#;
        let m = parse_python_module(src).expect("python algo module parses");
        let out = emit_phase_from_migrated(&m, "algo.py");
        assert!(out.contains("for __mig_unused_i in 0i64..n"), "{out}");
        assert!(out.contains("let __mig_tmp_0 = b"), "{out}");
        assert!(out.contains("let __mig_tmp_1 = (a + b)"), "{out}");
        assert!(out.contains("for __mig_i in 0usize..xs.len"), "{out}");
        assert!(out.contains("let x = xs[__mig_i]"), "{out}");
    }

    #[test]
    fn python_defaults_opt_none_callback_insert_raise_and_aliases() {
        let src = r#"
def find_hi(a, x, lo=0, hi=None, *, key=None):
    if lo < 0:
        raise ValueError('negative lo')
    if hi is None:
        hi = len(a)
    if key is None:
        while lo < hi:
            mid = (lo + hi) // 2
            if a[mid] < x:
                lo = mid + 1
            else:
                hi = mid
    else:
        while lo < hi:
            mid = (lo + hi) // 2
            if key(a[mid]) < x:
                lo = mid + 1
            else:
                hi = mid
    return lo

def put_hi(a, x, lo=0, hi=None, *, key=None):
    if key is None:
        lo = find_hi(a, x, lo, hi)
    else:
        lo = find_hi(a, key(x), lo, hi, key=key)
    a.insert(lo, x)

find_alias = find_hi
"#;
        let m = parse_python_module(src).expect("python defaults/opt/insert parses");
        let out = emit_phase_from_migrated(&m, "search_mod.py");
        assert!(out.contains("fn __py_id_i64(x: i64) -> i64"), "{out}");
        assert!(out.contains("pub fn find_hi(a: &[i64], x: i64, lo: i64, has_hi: bool, hi: i64, has_key: bool, key: fn(i64) -> i64) -> i64"), "{out}");
        assert!(out.contains("pub fn put_hi(a: &mut [i64], __mig_len_a: usize, x: i64, lo: i64, has_hi: bool, hi: i64, has_key: bool, key: fn(i64) -> i64) -> usize"), "{out}");
        assert!(out.contains("assert(false)"), "{out}");
        assert!(out.contains("assert(__mig_len_a < a.len)"), "{out}");
        assert!(out.contains("find_hi(&a[0..__mig_len_a], x, lo, has_hi, hi, false, __py_id_i64)"), "{out}");
        assert!(out.contains("a[mid as usize]"), "{out}");
        assert!(out.contains("pub fn find_alias("), "{out}");
    }

    #[test]
    fn rust_mut_value_param_shadowed_as_mut() {
        let src = r#"pub fn gcd(mut a: i64, mut b: i64) -> i64 {
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    a
}
"#;
        let m = parse_rust_module(src).expect("rust gcd parses");
        let out = emit_phase_from_migrated(&m, "gcd.rs");
        assert!(out.contains("let mut a: i64 = a"), "{out}");
        assert!(out.contains("let mut b: i64 = b"), "{out}");
    }

    #[test]
    fn python_gcd_truthiness_and_dynamic_heap_and_fail_closed() {
        let g_src = r#"def gcd(a, b):
    while b:
        a, b = b, a % b
    return a
"#;
        let mg = parse_python_module(g_src).expect("python gcd parses");
        let out_g = emit_phase_from_migrated(&mg, "gcd.py");
        assert!(out_g.contains("pub fn gcd(a: i64, b: i64) -> i64"), "{out_g}");
        assert!(out_g.contains("let mut a: i64 = a"), "{out_g}");
        assert!(out_g.contains("let mut b: i64 = b"), "{out_g}");
        assert!(out_g.contains("b != 0i64"), "{out_g}");

        let h_src = r#"
def push_val(heap, item):
    heap.append(item)
    sift(heap, 0, len(heap) - 1)

def pop_val(heap):
    lastelt = heap.pop()
    if heap:
        returnitem = heap[0]
        heap[0] = lastelt
        return returnitem
    return lastelt

def sift(heap, startpos, pos):
    'Single-quoted docstring'
    while pos > startpos:
        parentpos = (pos - 1) >> 1
        heap[pos] = heap[parentpos]
        pos = parentpos
"#;
        let mh = parse_python_module(h_src).expect("python dyn heap parses");
        let out_h = emit_phase_from_migrated(&mh, "heap.py");
        assert!(out_h.contains("assert(__mig_len_heap < heap.len)"), "{out_h}");
        assert!(out_h.contains("assert(__mig_len_heap > 0usize)"), "{out_h}");
        assert!(out_h.contains("(__mig_len_heap > 0usize)"), "{out_h}");
        assert!(out_h.contains("(__mig_len_heap as i64)"), "{out_h}");
        assert!(out_h.contains("&mut heap[0..__mig_len_heap]"), "{out_h}");
        assert!(out_h.contains("heap[parentpos as usize]"), "{out_h}");
        assert!(!out_h.contains("Single-quoted docstring"), "{out_h}");

        let y_src = "def gen(xs):\n    yield xs[0]\n";
        assert!(parse_python_module(y_src).is_err(), "yield must fail closed");
    }

    #[test]
    fn python_kway_merge_and_bounded_topk_lower_without_hardcoding() {
        let src = r#"
def custom_merge(*streams, by=None, desc=False):
    h = []
    if desc:
        _heapify = _heapify_max
        _heappop = _heappop_max
        _heapreplace = _heapreplace_max
    else:
        _heapify = heapify
        _heappop = heappop
        _heapreplace = heapreplace
    for order, it in enumerate(map(iter, streams)):
        try:
            next = it.__next__
            h.append([next(), order, next])
        except StopIteration:
            pass
    _heapify(h)
    while len(h) > 1:
        try:
            while True:
                value, order, next = s = h[0]
                yield value
                s[0] = next()
                _heapreplace(h, s)
        except StopIteration:
            _heappop(h)
    if h:
        value, order, next = h[0]
        yield value
        yield from next.__self__

def pick_low(k, items, by=None):
    if k == 1:
        it = iter(items)
        result = min(it, default=None, key=by)
        return [] if result is None else [result]
    try:
        size = len(items)
    except (TypeError, AttributeError):
        pass
    else:
        if k >= size:
            return sorted(items, key=by)[:k]
    it = iter(items)
    result = [(elem, i) for i, elem in zip(range(k), it)]
    _heapify_max(result)
    _heapreplace = _heapreplace_max
    for elem in it:
        _heapreplace(result, (elem, 0))
    return [elem for (elem, order) in result]

def pick_high(k, items, by=None):
    if k == 1:
        it = iter(items)
        result = max(it, default=None, key=by)
        return [] if result is None else [result]
    try:
        size = len(items)
    except (TypeError, AttributeError):
        pass
    else:
        if k >= size:
            return sorted(items, key=by, reverse=True)[:k]
    it = iter(items)
    result = [(elem, i) for i, elem in zip(range(0, -k, -1), it)]
    heapify(result)
    _heapreplace = heapreplace
    for elem in it:
        _heapreplace(result, (elem, 0))
    return [elem for (elem, order) in result]
"#;
        let m = parse_python_module(src).expect("generic merge/topk parse");
        let out = emit_phase_from_migrated(&m, "generic.py");
        assert!(out.contains("pub fn custom_merge("), "{out}");
        assert!(out.contains("has_by: bool, by: fn(i64) -> i64, desc: bool"), "{out}");
        assert!(out.contains("pub fn pick_low(k: i64, items: &[i64], has_by: bool, by: fn(i64) -> i64"), "{out}");
        assert!(out.contains("pub fn pick_high(k: i64, items: &[i64], has_by: bool, by: fn(i64) -> i64"), "{out}");
        assert!(out.contains("k < best_k"), "{out}");
        assert!(out.contains("k > best_k"), "{out}");

        // General try/except and yield must still fail closed.
        let bad_try = "def f(x):\n    try:\n        return x + 1\n    except ValueError:\n        return 0\n";
        assert!(parse_python_module(bad_try).is_err(), "general try/except must fail closed");
    }

    #[test]
    fn rust_option_chars_zip_filter_count_and_c_braceless_for() {
        let rsrc = r#"
pub fn str_diff_count(p: &str, q: &str) -> Option<usize> {
    if p.len() != q.len() { return None; }
    Some(p.chars().zip(q.chars()).filter(|(u, v)| u != v).count())
}
"#;
        let mr = parse_rust_module(rsrc).expect("rust option chars zip filter count");
        let out_r = emit_phase_from_migrated(&mr, "diff.rs");
        assert!(out_r.contains("pub copy enum Option_usize"), "{out_r}");
        assert!(out_r.contains("fn __mig_next_utf8("), "{out_r}");
        assert!(out_r.contains("pub fn str_diff_count(p: str, q: str) -> Option_usize"), "{out_r}");
        assert!(out_r.contains("return Option_usize::Some(__mig_cnt)"), "{out_r}");

        let csrc = r#"
uint32_t mix_bits(uint32_t x) {
    for (int k = 0; k < 8; k++) x = (x & 1u) ? (0xEDB88320u ^ (x >> 1)) : (x >> 1);
    return x;
}
"#;
        let mc = parse_c_or_cpp_module(csrc, SrcLang::C).expect("c braceless for");
        let out_c = emit_phase_from_migrated(&mc, "mix.c");
        assert!(out_c.contains("while k < 8"), "{out_c}");
        assert!(out_c.contains("k += 1"), "{out_c}");
    }

    #[test]
    fn python_single_line_if_else_suites_lower_cleanly() {
        let src = r#"
def bisect_demo(a, x, lo=0, hi=None):
    if lo < 0:
        raise ValueError('lo must be non-negative')
    if hi is None:
        hi = len(a)
    while lo < hi:
        mid = (lo+hi)//2
        if x < a[mid]: hi = mid
        else: lo = mid+1
    return lo
"#;
        let m = parse_python_module(src).expect("single-line if/else should parse");
        let out = emit_phase_from_migrated(&m, "demo.py");
        assert!(out.contains("if (x < a[mid as usize])"), "missing if:
{out}");
        assert!(out.contains("} else {"), "missing else:
{out}");
    }

    #[test]
    fn python_int_const_and_bool_cmp_return_inferred() {
        let src = r#"
NT_OFFSET = 256
ENDMARKER = 0

def ISTERMINAL(x):
    return x < NT_OFFSET

def ISNONTERMINAL(x):
    return x >= NT_OFFSET

def ISEOF(x):
    return x == ENDMARKER
"#;
        let m = parse_python_module(src).expect("int const bool cmp predicates parse");
        let out = emit_phase_from_migrated(&m, "token_pred.py");
        assert!(out.contains("pub fn ISTERMINAL(x: i64) -> bool"), "{out}");
        assert!(out.contains("pub fn ISNONTERMINAL(x: i64) -> bool"), "{out}");
        assert!(out.contains("pub fn ISEOF(x: i64) -> bool"), "{out}");
    }

    #[test]
    fn python_return_prefix_does_not_split_identifier() {
        let src = r#"
def echo_val(xs: list[int]) -> int:
    returnitem = xs[0]
    return returnitem
"#;
        let m = parse_python_module(src).expect("returnitem parses");
        let out = emit_phase_from_migrated(&m, "ret.py");
        assert!(out.contains("let mut returnitem = xs[0]"), "{out}");
        assert!(out.contains("return returnitem"), "{out}");
    }

    #[test]
    fn python_tuple_return_and_negative_element() {
        let src = r#"def pair_neg(flag: bool) -> tuple[int, int]:
    if flag:
        return (-1, 0)
    return (1, 2)
"#;
        let m = parse_python_module(src).expect("python tuple parses");
        let out = emit_phase_from_migrated(&m, "test.py");
        assert!(out.contains("pub fn pair_neg(flag: bool) -> (i64, i64)"), "{out}");
        assert!(out.contains("return (-1, 0)"), "{out}");
    }

    #[test]
    fn c_casts_handle_nested_neg_char_and_indexed_exprs() {
        assert_eq!(
            lower_c_casts("(uint32_t)-(int32_t)(crc & 1u)"),
            "(-((crc & 1u) as i32) as u32)"
        );
        assert_eq!(
            lower_c_casts("(uint32_t)src[i + 1] << 8"),
            "(src[i + 1] as u32) << 8"
        );
        assert_eq!(lower_c_casts("(uint8_t)'+'"), "('+' as u8)");
        assert_eq!(lower_c_casts("(uint8_t)('A' + idx)"), "(('A' + idx) as u8)");
        assert_eq!(replace_c_arrows_outside_quotes("state->crc"), "state.crc");
    }

    #[test]
    fn c_define_and_enum_and_arrow_lower_cleanly() {
        let src = r#"#define INIT_VAL 0xFFFFFFFFu
typedef enum Status { STATUS_OK = 0, STATUS_ERR = 1 } Status;
typedef struct State { uint32_t crc; } State;
Status reset_state(State *st) {
    st->crc = INIT_VAL;
    return STATUS_OK;
}
"#;
        let m = parse_c_or_cpp_module(src, SrcLang::C).expect("c module parses");
        let out = emit_phase_from_migrated(&m, "test.c");
        assert!(out.contains("pub fn reset_state(st: &mut State) -> i32"), "{out}");
        assert!(out.contains("st.crc = 0xFFFFFFFFu32"), "{out}");
        assert!(out.contains("return 0"), "{out}");
    }

    #[test]
    fn c_switch_case_fallthrough_and_do_while() {
        let src = r#"
int64_t classify_byte(uint8_t b) {
    int64_t score = 0;
    switch (b) {
        case 'a':
        case 'e':
            score = 10;
            break;
        default:
            score = 1;
            break;
    }
    return score;
}

uint64_t count_digits_u64(uint64_t x) {
    uint64_t n = 0;
    do {
        n++;
        x = x / 10;
    } while (x > 0);
    return n;
}
"#;
        let m = parse_c_or_cpp_module(src, SrcLang::C).expect("c switch/do-while parses");
        let out = emit_phase_from_migrated(&m, "ctrl.c");
        assert!(out.contains("let __mig_sw_"), "{out}");
        assert!(out.contains("('a' as u8)"), "{out}");
        assert!(out.contains("('e' as u8)"), "{out}");
        assert!(out.contains("} else {"), "{out}");
        assert!(out.contains("let mut __mig_do_"), "{out}");
        assert!(out.contains("while __mig_do_"), "{out}");
    }

    #[test]
    fn c_mutated_scalar_param_is_shadowed_as_mut() {
        let src = r#"int32_t popcount32(uint32_t x) {
    int32_t c = 0;
    while (x != 0) {
        c += (int32_t)(x & 1u);
        x >>= 1;
    }
    return c;
}
"#;
        let m = parse_c_or_cpp_module(src, SrcLang::C).expect("c module parses");
        let out = emit_phase_from_migrated(&m, "pop.c");
        assert!(out.contains("let mut x: u32 = x"), "{out}");
    }

    #[test]
    fn c_local_include_inlines_struct_defs() {
        let dir = std::env::temp_dir().join(format!("phase_mig_inc_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("geom.h"),
            "typedef struct Vec2 {\n  float x;\n  float y;\n} Vec2;\nfloat dot2(Vec2 a, Vec2 b);\n",
        )
        .unwrap();
        let c_src = "#include \"geom.h\"\nVec2 make_zero(Vec2 a) { Vec2 out; out.x = a.x; out.y = a.y; return out; }\n";
        let expanded = inline_local_c_includes(c_src, Some(&dir));
        let module = parse_c_or_cpp_module(&expanded, SrcLang::C).unwrap();
        assert_eq!(module.structs.len(), 1);
        assert_eq!(module.structs[0].name, "Vec2");
        assert_eq!(module.structs[0].fields.len(), 2);
        assert_eq!(module.fns.len(), 1);
        assert_eq!(module.fns[0].name, "make_zero");
        assert!(module.fns[0].body_lines[0].contains("let mut out: Vec2 = Vec2(0.0f32, 0.0f32)"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn verify_resolves_std_use_imports() {
        let src = "use std::proc::proc_exit;\npub fn die_if(flag: bool) {\n  if flag { proc_exit(1i32) }\n}\n";
        let (out, prog, _hir) =
            verify_and_optionally_format(src, true).expect("use std::proc resolves cleanly");
        assert!(out.contains("use std::proc::proc_exit;"), "{out}");
        let (_ns, nf, _ne) = count_phase_items(&prog);
        assert!(nf >= 1, "expected at least user fn in resolved program, got {nf}");
    }

    #[test]
    fn cpp_struct_with_inline_methods_lowers() {
        let src = r#"
struct Ring {
    int buf[8];
    int head;
    int tail;
    int count;
    void push(int v) {
        if (count < 8) {
            buf[tail] = v;
            tail = (tail + 1) & 7;
            count++;
        }
    }
    int pop() {
        if (count == 0) return -1;
        int v = buf[head];
        head = (head + 1) & 7;
        count--;
        return v;
    }
};
"#;
        let m = parse_c_or_cpp_module(src, SrcLang::Cpp).expect("cpp struct methods parse");
        assert_eq!(m.structs.len(), 1);
        assert_eq!(m.structs[0].name, "Ring");
        assert!(m.fns.iter().any(|f| f.name == "Ring_push"));
        assert!(m.fns.iter().any(|f| f.name == "Ring_pop"));
        let out = emit_phase_from_migrated(&m, "ring.cpp");
        assert!(out.contains("pub buf: [i32; 8]"), "{out}");
        assert!(out.contains("self.buf["), "{out}");
    }

    #[test]
    fn python_char_loop_counts_words() {
        let src = r#"
def count_words(s):
    n = 0
    in_word = False
    for ch in s:
        if ch == ' ' or ch == '\n' or ch == '\t':
            in_word = False
        elif not in_word:
            n += 1
            in_word = True
    return n
"#;
        let m = parse_python_module(src).expect("python count_words parses");
        let out = emit_phase_from_migrated(&m, "words.py");
        assert!(out.contains("pub fn count_words(s: &[u8]) -> i64"), "{out}");
        assert!(out.contains("(' ' as u8)"), "{out}");
    }

    #[test]
    fn rust_strsim_patterns_tuple_struct_trait_impl_and_chained_wrapping() {
        let rs = r#"
struct StringWrapper<'a>(&'a str);
impl<'a, 'b> IntoIterator for &'a StringWrapper<'b> {
    type Item = char;
}
pub struct RowId {
    pub val: isize,
}
pub fn generic_jaro<'a, T>(a: &'a T) -> f64 { 0.0 }
impl Default for RowId {
    fn default() -> Self { Self { val: -1 } }
}
pub fn lcg_next(seed: u64) -> u64 {
    seed.wrapping_mul(6364136223846793005u64).wrapping_add(1442695040888963407u64)
}
"#;
        let m = parse_rust_module(rs).expect("parse rust module");
        let out = emit_phase_from_migrated(&m, "strsim_mini.rs");
        assert!(!out.contains("StringWrapper"), "tuple struct leaked: {out}");
        assert!(!out.contains("Default for RowId"), "trait impl leaked: {out}");
        assert!(out.contains("pub copy struct RowId"), "expected RowId struct: {out}");
        assert!(out.contains("pub val: i64"), "expected isize -> i64 field: {out}");
        assert!(!out.contains("generic_jaro<'a"), "generic lifetime fn leaked: {out}");
        assert!(
            out.contains("wrapping_add(wrapping_mul(seed, 6364136223846793005u64), 1442695040888963407u64)"),
            "expected left-to-right chained wrapping: {out}"
        );
    }

    #[test]
    fn test_py_top_level_wordcount_general_unseen() {
        let py = r#"
import sys
blob = sys.stdin.read().lower()
freq = {}
for tok in blob.split():
    tok = tok.strip(":;,.!")
    if tok != "":
        freq[tok] = freq.get(tok, 0) + 1
for k, v in sorted(freq.items(), key=lambda kv: (-kv[1], kv[0]))[:3]:
    print(f"{k} {v}")
"#;
        let m = parse_python_module(py).expect("parse top-level wordcount");
        let out = emit_phase_from_migrated(&m, "unseen_freq.py");
        assert!(out.contains("fn __py_wc_run("), "missing helper:\n{out}");
        assert!(out.contains("\":;,.!\", 3usize, false"), "expected extracted strip/limit/order:\n{out}");
    }

    #[test]
    fn test_py_def_str_methods_inference() {
        let py = r#"
def clean_word(w):
    return w.strip()

def normalize_pair(a, b):
    return a.strip().lower()
"#;
        let m = parse_python_module(py).expect("parse py str methods");
        let out = emit_phase_from_migrated(&m, "unseen_str_methods.py");
        assert!(out.contains("pub fn clean_word(w: &[u8]) -> tensor<u8>[0]"), "clean_word sig:
{out}");
        assert!(out.contains("return __py_trim(w)"), "clean_word body:
{out}");
        assert!(out.contains("pub fn normalize_pair(a: &[u8], b: f64) -> tensor<u8>[0]"), "normalize_pair sig:
{out}");
        assert!(out.contains("return __py_lower(__py_trim(a))"), "normalize_pair body:
{out}");
    }

    #[test]
    fn test_py_try_except_fails_closed() {
        let py = r#"
import sys
text = sys.stdin.read()
counts = {}
try:
    for w in text.split():
        counts[w] = counts.get(w, 0) + 1
except Exception:
    pass
"#;
        assert!(parse_python_module(py).is_err(), "try/except must fail closed");
    }

    #[test]
    fn python_looks_like_real_phase_module_rejects_prelude_only() {
        let prelude_only = r#"
// Generated by apps/phase_py_convert (pure safe Phase)
pub struct PyList {
  pub data: &mut [i64],
  pub size: usize,
  pub cap: usize,
}
pub fn py_list_push(lst: &mut PyList, v: i64) {}
pub fn py_list_pop(lst: &mut PyList) -> i64 { return 0i64 }
pub fn py_list_insert(lst: &mut PyList, idx: usize, v: i64) {}
fn py_max2_f64(a: f64, b: f64) -> f64 { return a }
fn py_min2_f64(a: f64, b: f64) -> f64 { return a }
fn py_max3_f64(a: f64, b: f64, c: f64) -> f64 { return a }
fn py_min3_f64(a: f64, b: f64, c: f64) -> f64 { return a }
fn py_mod1_f64(x: f64) -> f64 { return x }
fn py_has_byte(chars: &[u8], b: u8) -> bool { return false }
fn py_strip_into(src: &[u8], chars: &[u8], out: &mut [u8]) -> usize { return 0 }
fn py_lower_into(src: &[u8], out: &mut [u8]) -> usize { return 0 }
fn py_upper_into(src: &[u8], out: &mut [u8]) -> usize { return 0 }
fn py_strip_lower_into(src: &[u8], chars: &[u8], out: &mut [u8]) -> usize { return 0 }
fn py_strip_upper_into(src: &[u8], chars: &[u8], out: &mut [u8]) -> usize { return 0 }
"#;
        assert!(!looks_like_real_phase_module(prelude_only));
        let with_user = format!("{prelude_only}
pub fn gcd(a: i64, b: i64) -> i64 {{ return a }}
");
        assert!(looks_like_real_phase_module(&with_user));
    }

    #[test]
    fn test_cpp_priority_queue_cli_min_and_fail_closed() {
        let cpp = r#"
#include <iostream>
#include <queue>
#include <string>
#include <vector>
int main() {
  std::priority_queue<long long, std::vector<long long>, std::greater<long long>> q;
  std::string op;
  while (std::cin >> op) {
    if (op == "add") { long long v; std::cin >> v; q.push(v); }
    else if (op == "take") {
      if (q.empty()) std::cout << "NONE\n";
      else { std::cout << q.top() << "\n"; q.pop(); }
    } else if (op == "peek") {
      if (q.empty()) std::cout << "NONE\n";
      else std::cout << q.top() << "\n";
    } else if (op == "len") {
      std::cout << q.size() << "\n";
    }
  }
  return 0;
}
"#;
        let m = parse_c_or_cpp_module(cpp, SrcLang::Cpp).expect("parse cpp priority_queue");
        let out = emit_phase_from_migrated(&m, "unseen_q.cpp");
        assert!(out.contains("fn __cpp_pq_run("), "missing helper:\n{out}");
        assert!(out.contains("true, \"NONE\", \"add\", \"take\", \"peek\", \"len\""), "expected extracted min-heap cmds:\n{out}");

        let bad = cpp.replace("std::greater<long long>", "CustomCmp");
        assert!(try_parse_cpp_priority_queue_cli(&bad).is_none(), "custom comparator must fail closed");
    }

    #[test]
    fn test_py_top_level_wordcount_argv_and_fail_closed() {
        let src = r#"import sys

blob = open(sys.argv[1]).read().lower()
freq = {}
for tok in blob.split():
    tok = tok.strip(".,!?")
    if tok != "":
        freq[tok] = freq.get(tok, 0) + 1

for k, v in sorted(freq.items(), key=lambda p: (-p[1], p[0]))[:5]:
    print(f"{v} {k}")
"#;
        let m = parse_python_module(src).expect("argv wordcount lowers");
        let em = emit_phase_from_migrated(&m, "unseen_argv.py");
        assert!(em.contains("cli_arg_count() < 2i64"));
        assert!(em.contains("cli_arg_bytes(1usize, path.as_flat_mut())"));
        assert!(em.contains("mmap_open(bytes_to_str("));
        assert!(!em.contains("unsafe"));
        assert!(!em.contains("extern"));

        let bad_open = src.replace("open(sys.argv[1])", r#"open("fixed.txt")"#);
        assert!(parse_python_module(&bad_open).is_err(), "literal open path must fail closed");
    }

    #[test]
    fn test_cpp_priority_queue_not_empty_silent() {
        let cpp = r#"
#include <iostream>
#include <queue>
#include <string>
using namespace std;
int main() {
    priority_queue<int> pq;
    string cmd;
    while (cin >> cmd) {
        if (cmd == "push") {
            int x;
            cin >> x;
            pq.push(x);
        } else if (cmd == "pop") {
            if (!pq.empty()) {
                cout << pq.top() << "\n";
                pq.pop();
            }
        }
    }
    return 0;
}
"#;
        let m = parse_c_or_cpp_module(cpp, SrcLang::Cpp).expect("parse cpp !pq.empty()");
        let out = emit_phase_from_migrated(&m, "queue.cpp");
        assert!(out.contains("if empty_msg.len() > 0usize"), "missing silent-empty guard:\n{out}");
        assert!(out.contains("\"\""), "expected empty empty_msg:\n{out}");
    }

    fn test_cpp_priority_queue_drain_max_and_min() {
        let cpp_max = r#"
#include <iostream>
#include <queue>
int main() {
    std::priority_queue<int> pq;
    int x;
    while (std::cin >> x) {
        pq.push(x);
    }
    while (!pq.empty()) {
        std::cout << pq.top() << "\n";
        pq.pop();
    }
    return 0;
}
"#;
        let m_max = parse_c_or_cpp_module(cpp_max, SrcLang::Cpp).expect("parse max pq drain");
        let out_max = emit_phase_from_migrated(&m_max, "unseen_drain.cpp");
        assert!(out_max.contains("__cpp_pq_drain_run(false)"), "expected max-heap drain:
{out_max}");

        let cpp_min = cpp_max.replace(
            "std::priority_queue<int>",
            "std::priority_queue<int, std::vector<int>, std::greater<int>>",
        );
        let m_min = parse_c_or_cpp_module(&cpp_min, SrcLang::Cpp).expect("parse min pq drain");
        let out_min = emit_phase_from_migrated(&m_min, "unseen_drain_min.cpp");
        assert!(out_min.contains("__cpp_pq_drain_run(true)"), "expected min-heap drain:
{out_min}");
    }

    #[test]
    fn test_cpp_priority_queue_refuses_what_it_would_drop() {
        let drain = r#"
#include <iostream>
#include <queue>
int main() {
    std::priority_queue<int> pq;
    int x;
    while (std::cin >> x) {
        pq.push(x);
    }
    while (!pq.empty()) {
        std::cout << pq.top() << "\n";
        pq.pop();
    }
    return 0;
}
"#;
        let commands = r#"
#include <iostream>
#include <queue>
#include <string>
int main() {
    std::priority_queue<int> q;
    std::string op;
    while (std::cin >> op) {
        if (op == "add") { int v; std::cin >> v; q.push(v); }
        else if (op == "take") {
            if (q.empty()) std::cout << "NONE\n";
            else { std::cout << q.top() << "\n"; q.pop(); }
        }
    }
    return 0;
}
"#;
        assert!(try_parse_cpp_priority_queue_cli(drain).is_some());
        assert!(try_parse_cpp_priority_queue_cli(commands).is_some());
        // Each of these changes what the C++ prints, so none may convert to the plain program.
        for (src, from, to) in [
            (drain, "pq.push(x);", "pq.push(x * 2);"),
            (drain, "pq.push(x);", "if (x > 0) pq.push(x);"),
            (drain, "while (!pq.empty())", "int n = 0; while (!pq.empty() && n++ < 3)"),
            (drain, "<< \"\\n\"", "<< \" \""),
            (drain, "return 0;", "std::cout << \"done\\n\"; return 0;"),
            (commands, "q.push(v);", "q.push(v + 100);"),
            (commands, "q.push(v);", "if (v > 0) q.push(v);"),
            (commands, "std::cout << q.top()", "std::cout << \"got \" << q.top()"),
            (commands, "return 0;", "std::cout << \"bye\\n\"; return 0;"),
            (commands, "\"NONE\\n\"", "\"NONE\""),
            (commands, "int v;", "long long v;"),
            (commands, "else if", "// old \\\n        else if"),
            (drain, "int x;", "long long x;"),
            (drain, "int main() {", "int twice(int a) { return a * 2; }\nint main() {"),
        ] {
            let changed = src.replace(from, to);
            assert_ne!(changed, src);
            assert!(parse_c_or_cpp_module(&changed, SrcLang::Cpp).is_err(), "must be refused:\n{changed}");
        }
    }

    #[test]
    fn test_py_class_method_indent_and_dot_assign() {
        let py = r#"
class BoxVal:
    def __init__(self, x):
        self.x = x

    def get(self):
        return self.x
"#;
        let m = parse_python_module(py).expect("parse class methods");
        assert_eq!(m.fns.len(), 2, "expected __init__ and get as separate fns");
        assert_eq!(m.fns[0].name, "__init__");
        assert_eq!(m.fns[1].name, "get");
        let out = emit_phase_from_migrated(&m, "box.py");
        assert!(!out.contains("let mut self.x"), "dotted field assign must not emit let mut:\n{out}");
        assert!(out.contains("self.x = x"), "expected plain field assign:\n{out}");
    }

    #[test]
    fn test_py_join_genexpr_lowering() {
        let py = r#"
def join_items(chunks):
    res = '-'.join(s.replace('-', '\\-') for s in chunks)
    return res
"#;
        let m = parse_python_module(py).expect("parse join genexpr");
        let out = emit_phase_from_migrated(&m, "join_mod.py");
        assert!(out.contains("tensor<u8>[0](0)"), "expected tensor<u8>[0] init:\n{out}");
        assert!(out.contains("for s in chunks {"), "expected for loop:\n{out}");
        assert!(!out.contains(".join("), "join genexpr should be lowered:\n{out}");
    }
}
