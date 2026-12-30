use std::collections::{BTreeSet, HashSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::{AbiExportedFunction, AbiParam, AbiSchema};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum BlendTarget {
    C,
    Cpp,
    Rust,
    Swift,
    Python,
    Node,
    Ruby,
    Go,
    Java,
    Cs,
}

impl BlendTarget {
    pub(crate) const ALL: [BlendTarget; 10] = [
        BlendTarget::C,
        BlendTarget::Cpp,
        BlendTarget::Rust,
        BlendTarget::Swift,
        BlendTarget::Python,
        BlendTarget::Node,
        BlendTarget::Ruby,
        BlendTarget::Go,
        BlendTarget::Java,
        BlendTarget::Cs,
    ];

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            BlendTarget::C => "c",
            BlendTarget::Cpp => "cpp",
            BlendTarget::Rust => "rust",
            BlendTarget::Swift => "swift",
            BlendTarget::Python => "python",
            BlendTarget::Node => "node",
            BlendTarget::Ruby => "ruby",
            BlendTarget::Go => "go",
            BlendTarget::Java => "java",
            BlendTarget::Cs => "cs",
        }
    }

    pub(crate) fn parse(raw: &str) -> Result<Vec<BlendTarget>, String> {
        let mut selected = BTreeSet::new();
        for part in raw.split(',') {
            let token = part.trim().to_ascii_lowercase();
            if token.is_empty() {
                continue;
            }
            match token.as_str() {
                "all" => {
                    for t in Self::ALL {
                        selected.insert(t);
                    }
                }
                "c" => {
                    selected.insert(BlendTarget::C);
                }
                "cpp" | "c++" | "cxx" => {
                    selected.insert(BlendTarget::Cpp);
                }
                "rust" | "rs" => {
                    selected.insert(BlendTarget::Rust);
                }
                "swift" => {
                    selected.insert(BlendTarget::Swift);
                }
                "python" | "py" => {
                    selected.insert(BlendTarget::Python);
                }
                "node" | "js" | "mjs" | "wasm" => {
                    selected.insert(BlendTarget::Node);
                }
                "ruby" | "rb" => {
                    selected.insert(BlendTarget::Ruby);
                }
                "go" | "golang" => {
                    selected.insert(BlendTarget::Go);
                }
                "java" => {
                    selected.insert(BlendTarget::Java);
                }
                "cs" | "csharp" | "c#" | "dotnet" => {
                    selected.insert(BlendTarget::Cs);
                }
                other => {
                    return Err(format!(
                        "unknown blend target `{other}` (expected all|c|cpp|rust|swift|python|node|ruby|go|java|cs)"
                    ));
                }
            }
        }
        if selected.is_empty() {
            return Err(
                "blend `--targets` list is empty (expected all|c|cpp|rust|swift|python|node|ruby|go|java|cs)"
                    .to_string(),
            );
        }
        Ok(selected.into_iter().collect())
    }

    pub(crate) fn output_filename(self, stem: &str) -> String {
        match self {
            BlendTarget::C => format!("{stem}.h"),
            BlendTarget::Cpp => format!("{stem}.hpp"),
            BlendTarget::Rust => format!("{stem}.rs"),
            BlendTarget::Swift => format!("{stem}.swift"),
            BlendTarget::Python => format!("{stem}.py"),
            BlendTarget::Node => format!("{stem}.mjs"),
            BlendTarget::Ruby => format!("{stem}.rb"),
            BlendTarget::Go => {
                if go_needs_prefix(stem) {
                    format!("ph.{stem}.gen.go")
                } else {
                    format!("{stem}.go")
                }
            }
            BlendTarget::Java => format!("{}.java", to_pascal_ident(stem)),
            BlendTarget::Cs => format!("{}.cs", to_pascal_ident(stem)),
        }
    }
}

pub(crate) fn default_wit_path(out: &Path) -> PathBuf {
    match out.extension().and_then(|e| e.to_str()) {
        Some("dylib" | "so" | "dll" | "o" | "obj" | "wasm") => out.with_extension("wit"),
        _ => {
            let mut os = out.as_os_str().to_os_string();
            os.push(".wit");
            PathBuf::from(os)
        }
    }
}

pub(crate) fn native_dylib_filename(stem: &str) -> String {
    if cfg!(target_os = "macos") {
        format!("lib{stem}.dylib")
    } else if cfg!(target_os = "windows") {
        format!("{stem}.dll")
    } else {
        format!("lib{stem}.so")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScalarTy {
    I8,
    I16,
    I32,
    I64,
    Isize,
    U8,
    U16,
    U32,
    U64,
    Usize,
    F32,
    F64,
    Bool,
}

impl ScalarTy {
    fn from_phase(raw: &str) -> Option<Self> {
        match raw.trim() {
            "i8" => Some(Self::I8),
            "i16" => Some(Self::I16),
            "i32" => Some(Self::I32),
            "i64" => Some(Self::I64),
            "isize" => Some(Self::Isize),
            "u8" => Some(Self::U8),
            "u16" => Some(Self::U16),
            "u32" => Some(Self::U32),
            "u64" => Some(Self::U64),
            "usize" => Some(Self::Usize),
            "f32" => Some(Self::F32),
            "f64" => Some(Self::F64),
            "bool" => Some(Self::Bool),
            _ => None,
        }
    }

    fn elem_bytes(self) -> usize {
        match self {
            Self::I8 | Self::U8 | Self::Bool => 1,
            Self::I16 | Self::U16 => 2,
            Self::I32 | Self::U32 | Self::F32 => 4,
            Self::I64 | Self::U64 | Self::Isize | Self::Usize | Self::F64 => 8,
        }
    }

    fn is_pointer_sized(self) -> bool {
        matches!(self, Self::Isize | Self::Usize)
    }

    fn int_bounds(self) -> Option<(i128, i128)> {
        match self {
            Self::I8 => Some((i8::MIN as i128, i8::MAX as i128)),
            Self::I16 => Some((i16::MIN as i128, i16::MAX as i128)),
            Self::I32 => Some((i32::MIN as i128, i32::MAX as i128)),
            Self::I64 | Self::Isize => Some((i64::MIN as i128, i64::MAX as i128)),
            Self::U8 => Some((0, u8::MAX as i128)),
            Self::U16 => Some((0, u16::MAX as i128)),
            Self::U32 => Some((0, u32::MAX as i128)),
            Self::U64 | Self::Usize => Some((0, u64::MAX as i128)),
            Self::F32 | Self::F64 | Self::Bool => None,
        }
    }

    fn c_name(self) -> &'static str {
        match self {
            Self::I8 => "int8_t",
            Self::I16 => "int16_t",
            Self::I32 => "int32_t",
            Self::I64 => "int64_t",
            Self::Isize => "intptr_t",
            Self::U8 => "uint8_t",
            Self::U16 => "uint16_t",
            Self::U32 => "uint32_t",
            Self::U64 => "uint64_t",
            Self::Usize => "size_t",
            Self::F32 => "float",
            Self::F64 => "double",
            Self::Bool => "bool",
        }
    }

    fn wit_name(self) -> &'static str {
        match self {
            Self::I8 => "s8",
            Self::I16 => "s16",
            Self::I32 => "s32",
            Self::I64 | Self::Isize => "s64",
            Self::U8 => "u8",
            Self::U16 => "u16",
            Self::U32 => "u32",
            Self::U64 | Self::Usize => "u64",
            Self::F32 => "f32",
            Self::F64 => "f64",
            Self::Bool => "bool",
        }
    }

    fn rust_name(self) -> &'static str {
        match self {
            Self::I8 => "i8",
            Self::I16 => "i16",
            Self::I32 => "i32",
            Self::I64 => "i64",
            Self::Isize => "isize",
            Self::U8 => "u8",
            Self::U16 => "u16",
            Self::U32 => "u32",
            Self::U64 => "u64",
            Self::Usize => "usize",
            Self::F32 => "f32",
            Self::F64 => "f64",
            Self::Bool => "bool",
        }
    }

    fn swift_name(self) -> &'static str {
        match self {
            Self::I8 => "Int8",
            Self::I16 => "Int16",
            Self::I32 => "Int32",
            Self::I64 => "Int64",
            Self::Isize => "Int",
            Self::U8 => "UInt8",
            Self::U16 => "UInt16",
            Self::U32 => "UInt32",
            Self::U64 => "UInt64",
            Self::Usize => "UInt",
            Self::F32 => "Float",
            Self::F64 => "Double",
            Self::Bool => "Bool",
        }
    }

    fn py_ctypes(self) -> &'static str {
        match self {
            Self::I8 => "ctypes.c_int8",
            Self::I16 => "ctypes.c_int16",
            Self::I32 => "ctypes.c_int32",
            Self::I64 => "ctypes.c_int64",
            Self::Isize => "ctypes.c_ssize_t",
            Self::U8 => "ctypes.c_uint8",
            Self::U16 => "ctypes.c_uint16",
            Self::U32 => "ctypes.c_uint32",
            Self::U64 => "ctypes.c_uint64",
            Self::Usize => "ctypes.c_size_t",
            Self::F32 => "ctypes.c_float",
            Self::F64 => "ctypes.c_double",
            Self::Bool => "ctypes.c_bool",
        }
    }

    fn ruby_fiddle(self) -> &'static str {
        match self {
            Self::I8 => "Fiddle::TYPE_CHAR",
            Self::U8 | Self::Bool => "-Fiddle::TYPE_CHAR",
            Self::I16 => "Fiddle::TYPE_SHORT",
            Self::U16 => "-Fiddle::TYPE_SHORT",
            Self::I32 => "Fiddle::TYPE_INT",
            Self::U32 => "-Fiddle::TYPE_INT",
            Self::I64 => "Fiddle::TYPE_LONG_LONG",
            Self::U64 => "-Fiddle::TYPE_LONG_LONG",
            Self::Isize => "Fiddle::TYPE_SSIZE_T",
            Self::Usize => "Fiddle::TYPE_SIZE_T",
            Self::F32 => "Fiddle::TYPE_FLOAT",
            Self::F64 => "Fiddle::TYPE_DOUBLE",
        }
    }

    fn js_typed_array(self) -> &'static str {
        match self {
            Self::I8 => "Int8Array",
            Self::U8 | Self::Bool => "Uint8Array",
            Self::I16 => "Int16Array",
            Self::U16 => "Uint16Array",
            Self::I32 => "Int32Array",
            Self::U32 => "Uint32Array",
            Self::I64 | Self::Isize => "BigInt64Array",
            Self::U64 | Self::Usize => "BigUint64Array",
            Self::F32 => "Float32Array",
            Self::F64 => "Float64Array",
        }
    }

    fn go_name(self) -> &'static str {
        match self {
            Self::I8 => "int8",
            Self::I16 => "int16",
            Self::I32 => "int32",
            Self::I64 => "int64",
            Self::Isize => "int",
            Self::U8 => "uint8",
            Self::U16 => "uint16",
            Self::U32 => "uint32",
            Self::U64 => "uint64",
            Self::Usize => "uintptr",
            Self::F32 => "float32",
            Self::F64 => "float64",
            Self::Bool => "bool",
        }
    }

    fn java_type(self) -> &'static str {
        match self {
            Self::I8 | Self::U8 => "byte",
            Self::I16 | Self::U16 => "short",
            Self::I32 | Self::U32 => "int",
            Self::I64 | Self::U64 | Self::Isize | Self::Usize => "long",
            Self::F32 => "float",
            Self::F64 => "double",
            Self::Bool => "boolean",
        }
    }

    fn java_layout(self) -> &'static str {
        match self {
            Self::I8 | Self::U8 => "JAVA_BYTE",
            Self::I16 | Self::U16 => "JAVA_SHORT",
            Self::I32 | Self::U32 => "JAVA_INT",
            Self::I64 | Self::U64 | Self::Isize | Self::Usize => "JAVA_LONG",
            Self::F32 => "JAVA_FLOAT",
            Self::F64 => "JAVA_DOUBLE",
            Self::Bool => "JAVA_BOOLEAN",
        }
    }

    fn cs_name(self) -> &'static str {
        match self {
            Self::I8 => "sbyte",
            Self::U8 => "byte",
            Self::I16 => "short",
            Self::U16 => "ushort",
            Self::I32 => "int",
            Self::U32 => "uint",
            Self::I64 => "long",
            Self::U64 => "ulong",
            Self::Isize => "nint",
            Self::Usize => "nuint",
            Self::F32 => "float",
            Self::F64 => "double",
            Self::Bool => "bool",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum LogicalParam {
    Scalar {
        name: String,
        ty: ScalarTy,
    },
    Slice {
        name: String,
        elem: ScalarTy,
        is_mut: bool,
    },
    OpaqueRegion {
        name: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LogicalRet {
    Void,
    Scalar(ScalarTy),
}

#[derive(Debug, Clone)]
struct LogicalFn<'a> {
    raw: &'a AbiExportedFunction,
    params: Vec<LogicalParam>,
    ret: LogicalRet,
}

fn parse_slice_elem(phase_type: &str) -> Option<(bool, ScalarTy)> {
    let trimmed = phase_type.trim();
    let (is_mut, rest) = if let Some(r) = trimmed.strip_prefix("&mut [") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("&[") {
        (false, r)
    } else {
        return None;
    };
    let inner = rest.strip_suffix(']')?;
    let elem_str = inner.split(';').next()?.trim();
    Some((is_mut, ScalarTy::from_phase(elem_str)?))
}

fn lower_abi_fn<'a>(f: &'a AbiExportedFunction) -> Result<LogicalFn<'a>, String> {
    let ret = if f.return_type == "void" || f.c_return_type == "void" {
        LogicalRet::Void
    } else if let Some(st) = ScalarTy::from_phase(&f.return_type) {
        LogicalRet::Scalar(st)
    } else {
        return Err(format!(
            "exported function `{}` has unsupported flat-ABI return type `{}` (expected scalar or void)",
            f.name, f.return_type
        ));
    };

    let mut params = Vec::new();
    let mut i = 0usize;
    while i < f.params.len() {
        let p: &AbiParam = &f.params[i];
        match p.kind.as_str() {
            "scalar" => {
                let st = ScalarTy::from_phase(&p.phase_type).ok_or_else(|| {
                    format!(
                        "exported function `{}` param `{}` has unsupported scalar type `{}`",
                        f.name, p.name, p.phase_type
                    )
                })?;
                params.push(LogicalParam::Scalar {
                    name: p.name.clone(),
                    ty: st,
                });
                i += 1;
            }
            "slice_ptr" => {
                let next = f.params.get(i + 1).ok_or_else(|| {
                    format!(
                        "exported function `{}` malformed ABI schema: slice_ptr `{}` missing slice_len",
                        f.name, p.name
                    )
                })?;
                if next.kind != "slice_len" || next.slice_of != p.slice_of {
                    return Err(format!(
                        "exported function `{}` malformed ABI schema: slice_ptr `{}` not paired with matching slice_len",
                        f.name, p.name
                    ));
                }
                let (parsed_mut, elem) = parse_slice_elem(&p.phase_type).ok_or_else(|| {
                    format!(
                        "exported function `{}` slice param `{}` has unsupported element type `{}`",
                        f.name, p.name, p.phase_type
                    )
                })?;
                let is_mut = p.mutable.unwrap_or(parsed_mut);
                let logical_name = p
                    .slice_of
                    .clone()
                    .unwrap_or_else(|| p.name.trim_end_matches("_ptr").to_string());
                params.push(LogicalParam::Slice {
                    name: logical_name,
                    elem,
                    is_mut,
                });
                i += 2;
            }
            "opaque" if p.phase_type == "region" => {
                params.push(LogicalParam::OpaqueRegion {
                    name: p.name.clone(),
                });
                i += 1;
            }
            other => {
                return Err(format!(
                    "exported function `{}` param `{}` has unsupported flat-ABI kind `{other}` (`{}`)",
                    f.name, p.name, p.phase_type
                ));
            }
        }
    }

    Ok(LogicalFn {
        raw: f,
        params,
        ret,
    })
}

fn lower_schema<'a>(schema: &'a AbiSchema) -> Result<Vec<LogicalFn<'a>>, String> {
    if schema.exported_functions.is_empty() {
        return Err(
            "no exported functions found to blend (mark functions `pub fn` or `#export`)"
                .to_string(),
        );
    }
    schema.exported_functions.iter().map(lower_abi_fn).collect()
}

pub(crate) fn validate_schema_for_targets(
    schema: &AbiSchema,
    targets: &[BlendTarget],
    build_wasm: bool,
) -> Result<(), String> {
    let fns = lower_schema(schema)?;
    let wants_wasm = build_wasm || targets.contains(&BlendTarget::Node);
    for f in &fns {
        let mut has_region = false;
        for p in &f.params {
            match p {
                LogicalParam::Scalar { name, ty } if wants_wasm && ty.is_pointer_sized() => {
                    return Err(format!(
                        "exported function `{}` param `{name}` uses pointer-sized type `{}` which differs between 64-bit native and wasm32; use fixed-width integer or omit `node`/`--wasm`",
                        f.raw.name,
                        ty.rust_name()
                    ));
                }
                LogicalParam::Slice { name, elem, .. } if wants_wasm && elem.is_pointer_sized() => {
                    return Err(format!(
                        "exported function `{}` slice `{name}` uses pointer-sized element `{}` which differs between 64-bit native and wasm32; use fixed-width element or omit `node`/`--wasm`",
                        f.raw.name,
                        elem.rust_name()
                    ));
                }
                LogicalParam::OpaqueRegion { .. } => {
                    has_region = true;
                }
                _ => {}
            }
        }
        if wants_wasm {
            if let LogicalRet::Scalar(rt) = f.ret {
                if rt.is_pointer_sized() {
                    return Err(format!(
                        "exported function `{}` returns pointer-sized `{}` which differs between 64-bit native and wasm32; use fixed-width integer or omit `node`/`--wasm`",
                        f.raw.name,
                        rt.rust_name()
                    ));
                }
            }
            if has_region {
                return Err(format!(
                    "exported function `{}` takes an opaque region handle unsupported in standalone wasm32/node binding; omit `node`/`--wasm`",
                    f.raw.name
                ));
            }
        }
    }
    Ok(())
}

fn ensure_pure_ascii_lf(mut s: String) -> String {
    if s.contains('\r') {
        s = s.replace('\r', "");
    }
    if !s.ends_with('\n') {
        s.push('\n');
    }
    debug_assert!(s.is_ascii(), "generated blend artifact must be pure ASCII");
    s
}

fn to_wit_kebab(raw: &str) -> String {
    let mut out = String::new();
    let chars: Vec<char> = raw.chars().collect();
    for (idx, &ch) in chars.iter().enumerate() {
        if ch.is_ascii_alphanumeric() {
            if ch.is_ascii_uppercase() {
                if idx > 0 {
                    let prev = chars[idx - 1];
                    if prev.is_ascii_lowercase() || prev.is_ascii_digit() {
                        if !out.ends_with('-') && !out.is_empty() {
                            out.push('-');
                        }
                    }
                }
                out.push(ch.to_ascii_lowercase());
            } else {
                out.push(ch);
            }
        } else if !out.is_empty() && !out.ends_with('-') {
            out.push('-');
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() || !out.as_bytes()[0].is_ascii_alphabetic() {
        out = format!("p-{out}");
        while out.ends_with('-') {
            out.pop();
        }
        if out == "p" {
            out = "phase-item".to_string();
        }
    }
    if is_wit_keyword(&out) {
        format!("%{out}")
    } else {
        out
    }
}

fn is_wit_keyword(s: &str) -> bool {
    matches!(
        s,
        "use"
            | "type"
            | "func"
            | "u8"
            | "u16"
            | "u32"
            | "u64"
            | "s8"
            | "s16"
            | "s32"
            | "s64"
            | "f32"
            | "f64"
            | "float32"
            | "float64"
            | "char"
            | "record"
            | "flags"
            | "variant"
            | "enum"
            | "union"
            | "bool"
            | "string"
            | "option"
            | "result"
            | "future"
            | "stream"
            | "list"
            | "tuple"
            | "underscore"
            | "resource"
            | "own"
            | "borrow"
            | "static"
            | "interface"
            | "world"
            | "import"
            | "export"
            | "package"
            | "include"
            | "with"
            | "as"
            | "from"
            | "constructor"
    )
}

fn to_pascal_ident(raw: &str) -> String {
    let mut out = String::new();
    let mut cap_next = true;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            if cap_next {
                out.push(ch.to_ascii_uppercase());
                cap_next = false;
            } else {
                out.push(ch);
            }
        } else {
            cap_next = true;
        }
    }
    if out.is_empty() || !out.as_bytes()[0].is_ascii_alphabetic() {
        format!("Phase{out}")
    } else {
        out
    }
}

fn sanitize_c_ident(raw: &str) -> String {
    let mut out: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if out.is_empty() || out.as_bytes()[0].is_ascii_digit() {
        out.insert_str(0, "phase_");
    }
    out
}

fn escape_rust_ident(raw: &str) -> String {
    let id = sanitize_c_ident(raw);
    if matches!(
        id.as_str(),
        "as" | "break"
            | "const"
            | "continue"
            | "crate"
            | "else"
            | "enum"
            | "extern"
            | "false"
            | "fn"
            | "for"
            | "if"
            | "impl"
            | "in"
            | "let"
            | "loop"
            | "match"
            | "mod"
            | "move"
            | "mut"
            | "pub"
            | "ref"
            | "return"
            | "self"
            | "Self"
            | "static"
            | "struct"
            | "super"
            | "trait"
            | "true"
            | "type"
            | "unsafe"
            | "use"
            | "where"
            | "while"
            | "async"
            | "await"
            | "dyn"
    ) {
        format!("r#{id}")
    } else {
        id
    }
}

fn escape_swift_ident(raw: &str) -> String {
    let id = sanitize_c_ident(raw);
    if matches!(
        id.as_str(),
        "associatedtype"
            | "class"
            | "deinit"
            | "enum"
            | "extension"
            | "fileprivate"
            | "func"
            | "import"
            | "init"
            | "inout"
            | "internal"
            | "let"
            | "open"
            | "operator"
            | "private"
            | "precedencegroup"
            | "protocol"
            | "public"
            | "rethrows"
            | "static"
            | "struct"
            | "subscript"
            | "typealias"
            | "var"
            | "break"
            | "case"
            | "catch"
            | "continue"
            | "default"
            | "defer"
            | "do"
            | "else"
            | "fallthrough"
            | "for"
            | "guard"
            | "if"
            | "in"
            | "repeat"
            | "return"
            | "throw"
            | "switch"
            | "where"
            | "while"
            | "as"
            | "false"
            | "is"
            | "nil"
            | "self"
            | "Self"
            | "super"
            | "throws"
            | "true"
            | "try"
    ) {
        format!("`{id}`")
    } else {
        id
    }
}

fn go_needs_prefix(stem: &str) -> bool {
    stem.starts_with('_')
        || stem.starts_with('.')
        || stem.ends_with("_test")
        || stem.ends_with("_wasm")
        || stem.ends_with("_linux")
        || stem.ends_with("_darwin")
        || stem.ends_with("_windows")
}

pub(crate) fn emit_wit(schema: &AbiSchema) -> Result<String, String> {
    let fns = lower_schema(schema)?;
    let pkg_name = to_wit_kebab(&schema.module);
    let iface_name = pkg_name.trim_start_matches('%');
    let world_name = format!("{iface_name}-world");
    let has_region = fns.iter().any(|f| {
        f.params
            .iter()
            .any(|p| matches!(p, LogicalParam::OpaqueRegion { .. }))
    });

    let mut out = String::new();
    let _ = writeln!(
        out,
        "// Generated by phasec from single-schema {} (schema_version={}).",
        schema.abi, schema.schema_version
    );
    let _ = writeln!(
        out,
        "// Native shared libraries use zero-copy flat (ptr, len) C ABI slices"
    );
    let _ = writeln!(
        out,
        "// rather than WIT Canonical-ABI lifting/lowering buffer copies."
    );
    let _ = writeln!(out, "package phase:{iface_name}@0.1.0;");
    let _ = writeln!(out);
    let _ = writeln!(out, "interface {pkg_name} {{");
    if has_region {
        let _ = writeln!(out, "  /// Opaque Phase region arena handle.");
        let _ = writeln!(out, "  resource region;");
        let _ = writeln!(out);
    }

    let mut used_fn_names = HashSet::new();
    for f in &fns {
        let mut wit_fn = to_wit_kebab(&f.raw.name);
        if !used_fn_names.insert(wit_fn.clone()) {
            return Err(format!(
                "WIT identifier collision for exported function `{}` -> `{wit_fn}`",
                f.raw.name
            ));
        }
        let _ = writeln!(
            out,
            "  /// c-symbol: {} | link-mode: {} | no-trap: {}",
            f.raw.c_symbol, schema.link_mode, f.raw.no_trap
        );
        for req in &f.raw.requires {
            let _ = writeln!(out, "  /// requires: {req}");
        }
        for p in &f.params {
            if let LogicalParam::Slice {
                name,
                elem,
                is_mut: true,
            } = p
            {
                let _ = writeln!(
                    out,
                    "  /// mut-slice: {} (native flat C ABI mutates {}* in place, zero copy)",
                    name,
                    elem.c_name()
                );
            }
        }
        let mut param_parts = Vec::with_capacity(f.params.len());
        let mut used_pnames = HashSet::new();
        for (pidx, p) in f.params.iter().enumerate() {
            let (raw_name, ty_str) = match p {
                LogicalParam::Scalar { name, ty } => (name.as_str(), ty.wit_name().to_string()),
                LogicalParam::Slice { name, elem, .. } => {
                    (name.as_str(), format!("list<{}>", elem.wit_name()))
                }
                LogicalParam::OpaqueRegion { name } => (name.as_str(), "borrow<region>".to_string()),
            };
            let mut pname = to_wit_kebab(raw_name);
            if !used_pnames.insert(pname.clone()) {
                pname = format!("arg-{pidx}");
                used_pnames.insert(pname.clone());
            }
            param_parts.push(format!("{pname}: {ty_str}"));
        }
        if wit_fn.is_empty() {
            wit_fn = "phase-fn".to_string();
        }
        match f.ret {
            LogicalRet::Void => {
                let _ = writeln!(out, "  {wit_fn}: func({});", param_parts.join(", "));
            }
            LogicalRet::Scalar(rt) => {
                let _ = writeln!(
                    out,
                    "  {wit_fn}: func({}) -> {};",
                    param_parts.join(", "),
                    rt.wit_name()
                );
            }
        }
    }
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
    let _ = writeln!(out, "world {world_name} {{");
    let _ = writeln!(out, "  export {pkg_name};");
    let _ = writeln!(out, "}}");
    Ok(ensure_pure_ascii_lf(out))
}

pub(crate) fn emit_host_binding(
    target: BlendTarget,
    schema: &AbiSchema,
    stem: &str,
) -> Result<String, String> {
    let fns = lower_schema(schema)?;
    let raw = match target {
        BlendTarget::C => emit_c_header(schema, &fns),
        BlendTarget::Cpp => emit_cpp_header(schema, &fns, stem),
        BlendTarget::Rust => emit_rust_binding(schema, &fns),
        BlendTarget::Swift => emit_swift_binding(schema, &fns),
        BlendTarget::Python => emit_python_binding(schema, &fns, stem),
        BlendTarget::Node => emit_node_binding(schema, &fns, stem)?,
        BlendTarget::Ruby => emit_ruby_binding(schema, &fns, stem),
        BlendTarget::Go => emit_go_binding(schema, &fns, stem),
        BlendTarget::Java => emit_java_binding(schema, &fns, stem),
        BlendTarget::Cs => emit_cs_binding(schema, &fns, stem),
    };
    Ok(ensure_pure_ascii_lf(raw))
}

fn c_param_list(params: &[LogicalParam]) -> String {
    if params.is_empty() {
        return "void".to_string();
    }
    let mut parts = Vec::new();
    for p in params {
        match p {
            LogicalParam::Scalar { name, ty } => {
                parts.push(format!("{} {}", ty.c_name(), sanitize_c_ident(name)));
            }
            LogicalParam::Slice { name, elem, is_mut } => {
                let id = sanitize_c_ident(name);
                if *is_mut {
                    parts.push(format!("{}* {id}_ptr, size_t {id}_len", elem.c_name()));
                } else {
                    parts.push(format!(
                        "const {}* {id}_ptr, size_t {id}_len",
                        elem.c_name()
                    ));
                }
            }
            LogicalParam::OpaqueRegion { name } => {
                parts.push(format!("void* {}", sanitize_c_ident(name)));
            }
        }
    }
    parts.join(", ")
}

fn emit_c_header(schema: &AbiSchema, fns: &[LogicalFn<'_>]) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "/* Generated by phasec blend (target=c, abi={}, module={}) */",
        schema.abi, schema.module
    );
    let _ = writeln!(out, "#pragma once");
    let _ = writeln!(out, "#include <stdbool.h>");
    let _ = writeln!(out, "#include <stddef.h>");
    let _ = writeln!(out, "#include <stdint.h>");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "#define PHASE_ABI_SCHEMA_VERSION {}",
        schema.schema_version
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "#ifdef __cplusplus");
    let _ = writeln!(out, "extern \"C\" {{");
    let _ = writeln!(out, "#endif");
    let _ = writeln!(out);
    for f in fns {
        let _ = writeln!(out, "/* no_trap: {} */", f.raw.no_trap);
        for req in &f.raw.requires {
            let _ = writeln!(out, "/* requires: {req} */");
        }
        let ret = match f.ret {
            LogicalRet::Void => "void",
            LogicalRet::Scalar(st) => st.c_name(),
        };
        let _ = writeln!(out, "{ret} {}({});", f.raw.c_symbol, c_param_list(&f.params));
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "#ifdef __cplusplus");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out, "#endif");
    out
}

fn emit_cpp_header(schema: &AbiSchema, fns: &[LogicalFn<'_>], stem: &str) -> String {
    let ns = sanitize_c_ident(stem);
    let mut out = String::new();
    let _ = writeln!(
        out,
        "// Generated by phasec blend (target=cpp20, abi={}, module={})",
        schema.abi, schema.module
    );
    let _ = writeln!(out, "#pragma once");
    let _ = writeln!(out, "#include <cstddef>");
    let _ = writeln!(out, "#include <cstdint>");
    let _ = writeln!(out, "#include <span>");
    let _ = writeln!(out);
    let _ = writeln!(out, "extern \"C\" {{");
    for f in fns {
        let ret = match f.ret {
            LogicalRet::Void => "void",
            LogicalRet::Scalar(st) => st.c_name(),
        };
        let _ = writeln!(
            out,
            "  {ret} {}({});",
            f.raw.c_symbol,
            c_param_list(&f.params)
        );
    }
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
    let _ = writeln!(out, "namespace phase::{ns} {{");
    for f in fns {
        let ret = match f.ret {
            LogicalRet::Void => "void",
            LogicalRet::Scalar(st) => st.c_name(),
        };
        let mut sig_params = Vec::new();
        let mut call_args = Vec::new();
        for (idx, p) in f.params.iter().enumerate() {
            let an = format!("a{idx}");
            match p {
                LogicalParam::Scalar { ty, .. } => {
                    sig_params.push(format!("{} {an}", ty.c_name()));
                    call_args.push(an);
                }
                LogicalParam::Slice { elem, is_mut, .. } => {
                    if *is_mut {
                        sig_params.push(format!("std::span<{}> {an}", elem.c_name()));
                    } else {
                        sig_params.push(format!("std::span<const {}> {an}", elem.c_name()));
                    }
                    call_args.push(format!("{an}.data(), {an}.size()"));
                }
                LogicalParam::OpaqueRegion { .. } => {
                    sig_params.push(format!("void* {an}"));
                    call_args.push(an);
                }
            }
        }
        let noex = if f.raw.no_trap { " noexcept" } else { "" };
        let fn_id = sanitize_c_ident(&f.raw.name);
        let _ = writeln!(
            out,
            "inline {ret} {fn_id}({}){noex} {{",
            sig_params.join(", ")
        );
        if matches!(f.ret, LogicalRet::Void) {
            let _ = writeln!(out, "  ::{}({});", f.raw.c_symbol, call_args.join(", "));
        } else {
            let _ = writeln!(
                out,
                "  return ::{}({});",
                f.raw.c_symbol,
                call_args.join(", ")
            );
        }
        let _ = writeln!(out, "}}");
    }
    let _ = writeln!(out, "}} // namespace phase::{ns}");
    out
}

fn emit_rust_binding(schema: &AbiSchema, fns: &[LogicalFn<'_>]) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "// Generated by phasec blend (target=rust, abi={}, module={})",
        schema.abi, schema.module
    );
    let _ = writeln!(out, "#![allow(dead_code, non_camel_case_types)]");
    let _ = writeln!(out);
    let _ = writeln!(out, "extern \"C\" {{");
    for f in fns {
        let raw_name = format!("__phase_raw_{}", sanitize_c_ident(&f.raw.name));
        let _ = writeln!(out, "    #[link_name = \"{}\"]", f.raw.c_symbol);
        let mut ext_params = Vec::new();
        for (idx, p) in f.params.iter().enumerate() {
            match p {
                LogicalParam::Scalar { ty, .. } => {
                    ext_params.push(format!("a{idx}: {}", ty.rust_name()));
                }
                LogicalParam::Slice { elem, is_mut, .. } => {
                    let ptr = if *is_mut { "*mut" } else { "*const" };
                    ext_params.push(format!(
                        "a{idx}_ptr: {ptr} {}, a{idx}_len: usize",
                        elem.rust_name()
                    ));
                }
                LogicalParam::OpaqueRegion { .. } => {
                    ext_params.push(format!("a{idx}: *mut core::ffi::c_void"));
                }
            }
        }
        let ret = match f.ret {
            LogicalRet::Void => String::new(),
            LogicalRet::Scalar(st) => format!(" -> {}", st.rust_name()),
        };
        let _ = writeln!(out, "    fn {raw_name}({}){ret};", ext_params.join(", "));
    }
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
    for f in fns {
        let raw_name = format!("__phase_raw_{}", sanitize_c_ident(&f.raw.name));
        let fn_id = escape_rust_ident(&f.raw.name);
        let mut pub_params = Vec::new();
        let mut call_args = Vec::new();
        for (idx, p) in f.params.iter().enumerate() {
            let pname = format!("a{idx}");
            match p {
                LogicalParam::Scalar { ty, .. } => {
                    pub_params.push(format!("{pname}: {}", ty.rust_name()));
                    call_args.push(pname);
                }
                LogicalParam::Slice { elem, is_mut, .. } => {
                    if *is_mut {
                        pub_params.push(format!("{pname}: &mut [{}]", elem.rust_name()));
                        call_args.push(format!("{pname}.as_mut_ptr(), {pname}.len()"));
                    } else {
                        pub_params.push(format!("{pname}: &[{}]", elem.rust_name()));
                        call_args.push(format!("{pname}.as_ptr(), {pname}.len()"));
                    }
                }
                LogicalParam::OpaqueRegion { .. } => {
                    pub_params.push(format!("{pname}: *mut core::ffi::c_void"));
                    call_args.push(pname);
                }
            }
        }
        let ret = match f.ret {
            LogicalRet::Void => String::new(),
            LogicalRet::Scalar(st) => format!(" -> {}", st.rust_name()),
        };
        let _ = writeln!(out, "pub fn {fn_id}({}){ret} {{", pub_params.join(", "));
        let _ = writeln!(out, "    unsafe {{ {raw_name}({}) }}", call_args.join(", "));
        let _ = writeln!(out, "}}");
    }
    out
}

fn emit_swift_binding(schema: &AbiSchema, fns: &[LogicalFn<'_>]) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "// Generated by phasec blend (target=swift, abi={}, module={})",
        schema.abi, schema.module
    );
    let _ = writeln!(out, "import Foundation");
    let _ = writeln!(out);
    for f in fns {
        let raw_name = format!("_phase_raw_{}", sanitize_c_ident(&f.raw.name));
        let mut raw_params = Vec::new();
        for (idx, p) in f.params.iter().enumerate() {
            match p {
                LogicalParam::Scalar { ty, .. } => {
                    raw_params.push(format!("_ a{idx}: {}", ty.swift_name()));
                }
                LogicalParam::Slice { elem, is_mut, .. } => {
                    if *is_mut {
                        raw_params.push(format!(
                            "_ a{idx}_ptr: UnsafeMutablePointer<{}>?, _ a{idx}_len: UInt",
                            elem.swift_name()
                        ));
                    } else {
                        raw_params.push(format!(
                            "_ a{idx}_ptr: UnsafePointer<{}>?, _ a{idx}_len: UInt",
                            elem.swift_name()
                        ));
                    }
                }
                LogicalParam::OpaqueRegion { .. } => {
                    raw_params.push(format!("_ a{idx}: UnsafeMutableRawPointer?"));
                }
            }
        }
        let ret_str = match f.ret {
            LogicalRet::Void => "Void",
            LogicalRet::Scalar(st) => st.swift_name(),
        };
        let _ = writeln!(out, "@_silgen_name(\"{}\")", f.raw.c_symbol);
        let _ = writeln!(
            out,
            "private func {raw_name}({}) -> {ret_str}",
            raw_params.join(", ")
        );
    }
    let _ = writeln!(out);
    for f in fns {
        let raw_name = format!("_phase_raw_{}", sanitize_c_ident(&f.raw.name));
        let fn_id = escape_swift_ident(&f.raw.name);
        let mut pub_params = Vec::new();
        let mut slice_indices = Vec::new();
        let mut call_args = Vec::new();
        for (idx, p) in f.params.iter().enumerate() {
            let pname = format!("a{idx}");
            match p {
                LogicalParam::Scalar { ty, .. } => {
                    pub_params.push(format!("_ {pname}: {}", ty.swift_name()));
                    call_args.push(pname);
                }
                LogicalParam::Slice { elem, is_mut, .. } => {
                    if *is_mut {
                        pub_params.push(format!("_ {pname}: inout [{}]", elem.swift_name()));
                    } else {
                        pub_params.push(format!("_ {pname}: [{}]", elem.swift_name()));
                    }
                    slice_indices.push((idx, *is_mut));
                    call_args.push(format!("_b{idx}.baseAddress, UInt(_b{idx}.count)"));
                }
                LogicalParam::OpaqueRegion { .. } => {
                    pub_params.push(format!("_ {pname}: UnsafeMutableRawPointer?"));
                    call_args.push(pname);
                }
            }
        }
        let ret_clause = match f.ret {
            LogicalRet::Void => String::new(),
            LogicalRet::Scalar(st) => format!(" -> {}", st.swift_name()),
        };
        let _ = writeln!(
            out,
            "public func {fn_id}({}){ret_clause} {{",
            pub_params.join(", ")
        );
        let mut indent = 2usize;
        for &(idx, is_mut) in &slice_indices {
            let pad = " ".repeat(indent);
            let ret_prefix = if matches!(f.ret, LogicalRet::Void) {
                ""
            } else {
                "return "
            };
            if is_mut {
                let _ = writeln!(
                    out,
                    "{pad}{ret_prefix}a{idx}.withUnsafeMutableBufferPointer {{ _b{idx} in"
                );
            } else {
                let _ = writeln!(
                    out,
                    "{pad}{ret_prefix}a{idx}.withUnsafeBufferPointer {{ _b{idx} in"
                );
            }
            indent += 2;
        }
        let pad = " ".repeat(indent);
        if matches!(f.ret, LogicalRet::Void) {
            let _ = writeln!(out, "{pad}{raw_name}({})", call_args.join(", "));
        } else {
            let _ = writeln!(out, "{pad}return {raw_name}({})", call_args.join(", "));
        }
        for _ in 0..slice_indices.len() {
            indent -= 2;
            let pad = " ".repeat(indent);
            let _ = writeln!(out, "{pad}}}");
        }
        let _ = writeln!(out, "}}");
    }
    out
}

fn emit_python_binding(schema: &AbiSchema, fns: &[LogicalFn<'_>], stem: &str) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# Generated by phasec blend (target=python, abi={}, module={})",
        schema.abi, schema.module
    );
    let _ = writeln!(out, "import ctypes");
    let _ = writeln!(out, "import sys");
    let _ = writeln!(out, "from pathlib import Path");
    let _ = writeln!(out);
    let _ = writeln!(out, "def _default_lib_path():");
    let _ = writeln!(out, "    here = Path(__file__).resolve().parent");
    let _ = writeln!(out, "    if sys.platform == 'darwin':");
    let _ = writeln!(out, "        return str(here / 'lib{stem}.dylib')");
    let _ = writeln!(out, "    if sys.platform == 'win32':");
    let _ = writeln!(out, "        return str(here / '{stem}.dll')");
    let _ = writeln!(out, "    return str(here / 'lib{stem}.so')");
    let _ = writeln!(out);
    let _ = writeln!(out, "def _check_int(val, lo, hi, label):");
    let _ = writeln!(out, "    if isinstance(val, bool) or not isinstance(val, int):");
    let _ = writeln!(out, "        raise TypeError(f'Expected int for {{label}}')");
    let _ = writeln!(out, "    if val < lo or val > hi:");
    let _ = writeln!(out, "        raise OverflowError(f'Value out of range for {{label}}')");
    let _ = writeln!(out, "    return val");
    let _ = writeln!(out);
    let _ = writeln!(out, "def _check_bool(val, label):");
    let _ = writeln!(out, "    if not isinstance(val, bool):");
    let _ = writeln!(out, "        raise TypeError(f'Expected bool for {{label}}')");
    let _ = writeln!(out, "    return val");
    let _ = writeln!(out);
    let _ = writeln!(out, "def _bind_slice(arg, ctype, mutable):");
    let _ = writeln!(out, "    elem_size = ctypes.sizeof(ctype)");
    let _ = writeln!(out, "    if isinstance(arg, ctypes.Array):");
    let _ = writeln!(out, "        if arg._type_ is not ctype:");
    let _ = writeln!(out, "            raise TypeError(f'Expected ctypes.Array of {{ctype.__name__}}')");
    let _ = writeln!(out, "        n = len(arg)");
    let _ = writeln!(out, "        if n == 0:");
    let _ = writeln!(out, "            return None, 0, None, 0, 0");
    let _ = writeln!(out, "        return arg, n, arg, ctypes.addressof(arg), n * elem_size");
    let _ = writeln!(out, "    if isinstance(arg, bytes):");
    let _ = writeln!(out, "        if mutable:");
    let _ = writeln!(out, "            raise TypeError('Mutable slice cannot accept read-only bytes')");
    let _ = writeln!(out, "        if ctype is not ctypes.c_uint8:");
    let _ = writeln!(out, "            raise TypeError('bytes only valid for &[u8] slice')");
    let _ = writeln!(out, "        n = len(arg)");
    let _ = writeln!(out, "        if n == 0:");
    let _ = writeln!(out, "            return None, 0, None, 0, 0");
    let _ = writeln!(out, "        buf = (ctypes.c_uint8 * n).from_buffer_copy(arg)");
    let _ = writeln!(out, "        return buf, n, buf, ctypes.addressof(buf), n");
    let _ = writeln!(out, "    if isinstance(arg, (bytearray, memoryview)) or hasattr(arg, '__buffer__') or type(arg).__name__ == 'array':");
    let _ = writeln!(out, "        mv = memoryview(arg)");
    let _ = writeln!(out, "        if mutable and mv.readonly:");
    let _ = writeln!(out, "            raise TypeError('Mutable slice requires a writable buffer')");
    let _ = writeln!(out, "        if not mv.c_contiguous:");
    let _ = writeln!(out, "            raise TypeError('Slice buffer must be C-contiguous')");
    let _ = writeln!(out, "        if mv.nbytes % elem_size != 0:");
    let _ = writeln!(out, "            raise ValueError('Partial slice element')");
    let _ = writeln!(out, "        n = mv.nbytes // elem_size");
    let _ = writeln!(out, "        if n == 0:");
    let _ = writeln!(out, "            return None, 0, mv, 0, 0");
    let _ = writeln!(out, "        if mv.readonly:");
    let _ = writeln!(out, "            buf = (ctype * n).from_buffer_copy(mv)");
    let _ = writeln!(out, "        else:");
    let _ = writeln!(out, "            buf = (ctype * n).from_buffer(mv)");
    let _ = writeln!(out, "        return buf, n, (mv, buf), ctypes.addressof(buf), mv.nbytes");
    let _ = writeln!(out, "    if isinstance(arg, (list, tuple)):");
    let _ = writeln!(out, "        if mutable:");
    let _ = writeln!(out, "            raise TypeError('Mutable slice requires ctypes.Array, bytearray, array.array, or writable memoryview')");
    let _ = writeln!(out, "        n = len(arg)");
    let _ = writeln!(out, "        if n == 0:");
    let _ = writeln!(out, "            return None, 0, None, 0, 0");
    let _ = writeln!(out, "        buf = (ctype * n)(*arg)");
    let _ = writeln!(out, "        return buf, n, buf, ctypes.addressof(buf), n * elem_size");
    let _ = writeln!(out, "    raise TypeError(f'Unsupported slice argument type: {{type(arg).__name__}}')");
    let _ = writeln!(out);
    let _ = writeln!(out, "def _check_no_overlap(spans):");
    let _ = writeln!(out, "    for i in range(len(spans)):");
    let _ = writeln!(out, "        a0, s0, m0 = spans[i]");
    let _ = writeln!(out, "        if s0 == 0:");
    let _ = writeln!(out, "            continue");
    let _ = writeln!(out, "        for j in range(i + 1, len(spans)):");
    let _ = writeln!(out, "            a1, s1, m1 = spans[j]");
    let _ = writeln!(out, "            if s1 == 0 or not (m0 or m1):");
    let _ = writeln!(out, "                continue");
    let _ = writeln!(out, "            if a0 < a1 + s1 and a1 < a0 + s0:");
    let _ = writeln!(out, "                raise ValueError('Overlapping mutable slice violates Phase noalias')");
    let _ = writeln!(out);
    let _ = writeln!(out, "class PhaseKernel:");
    let _ = writeln!(out, "    def __init__(self, dylib_path=None):");
    let _ = writeln!(out, "        path = _default_lib_path() if dylib_path is None else str(dylib_path)");
    let _ = writeln!(out, "        self._lib = ctypes.CDLL(path)");
    for f in fns {
        let mut argtypes = Vec::new();
        for p in &f.params {
            match p {
                LogicalParam::Scalar { ty, .. } => argtypes.push(ty.py_ctypes().to_string()),
                LogicalParam::Slice { elem, .. } => {
                    argtypes.push(format!("ctypes.POINTER({})", elem.py_ctypes()));
                    argtypes.push("ctypes.c_size_t".to_string());
                }
                LogicalParam::OpaqueRegion { .. } => argtypes.push("ctypes.c_void_p".to_string()),
            }
        }
        let restype = match f.ret {
            LogicalRet::Void => "None",
            LogicalRet::Scalar(st) => st.py_ctypes(),
        };
        let _ = writeln!(out, "        _fn = getattr(self._lib, '{}')", f.raw.c_symbol);
        let _ = writeln!(out, "        _fn.argtypes = [{}]", argtypes.join(", "));
        let _ = writeln!(out, "        _fn.restype = {restype}");
        let _ = writeln!(
            out,
            "        self._fn_{} = _fn",
            sanitize_c_ident(&f.raw.name)
        );
    }
    for f in fns {
        let fn_id = sanitize_c_ident(&f.raw.name);
        let sig_args: Vec<String> = (0..f.params.len()).map(|i| format!("a{i}")).collect();
        if sig_args.is_empty() {
            let _ = writeln!(out, "\n    def {fn_id}(self):");
        } else {
            let _ = writeln!(out, "\n    def {fn_id}(self, {}):", sig_args.join(", "));
        }
        let mut has_slices = false;
        let mut call_args = Vec::new();
        for (idx, p) in f.params.iter().enumerate() {
            match p {
                LogicalParam::Scalar { ty, name } => {
                    if *ty == ScalarTy::Bool {
                        let _ = writeln!(out, "        _v{idx} = _check_bool(a{idx}, '{name}')");
                        call_args.push(format!("_v{idx}"));
                    } else if let Some((lo, hi)) = ty.int_bounds() {
                        let _ = writeln!(
                            out,
                            "        _v{idx} = _check_int(a{idx}, {lo}, {hi}, '{name}')"
                        );
                        call_args.push(format!("_v{idx}"));
                    } else {
                        call_args.push(format!("float(a{idx})"));
                    }
                }
                LogicalParam::Slice { elem, is_mut, .. } => {
                    if !has_slices {
                        let _ = writeln!(out, "        _spans = []");
                        let _ = writeln!(out, "        _keep = []");
                        has_slices = true;
                    }
                    let mut_flag = if *is_mut { "True" } else { "False" };
                    let _ = writeln!(
                        out,
                        "        _p{idx}, _n{idx}, _k{idx}, _a{idx}, _s{idx} = _bind_slice(a{idx}, {}, {mut_flag})",
                        elem.py_ctypes()
                    );
                    let _ = writeln!(out, "        _keep.append(_k{idx})");
                    let _ = writeln!(out, "        _spans.append((_a{idx}, _s{idx}, {mut_flag}))");
                    call_args.push(format!("_p{idx}"));
                    call_args.push(format!("_n{idx}"));
                }
                LogicalParam::OpaqueRegion { .. } => {
                    call_args.push(format!("a{idx}"));
                }
            }
        }
        if has_slices {
            let _ = writeln!(out, "        _check_no_overlap(_spans)");
        }
        let _ = writeln!(
            out,
            "        _res = self._fn_{fn_id}({})",
            call_args.join(", ")
        );
        if has_slices {
            let _ = writeln!(out, "        del _keep");
        }
        if matches!(f.ret, LogicalRet::Scalar(ScalarTy::Bool)) {
            let _ = writeln!(out, "        return bool(_res)");
        } else {
            let _ = writeln!(out, "        return _res");
        }
    }
    out
}

fn emit_ruby_binding(schema: &AbiSchema, fns: &[LogicalFn<'_>], stem: &str) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# Generated by phasec blend (target=ruby, abi={}, module={})",
        schema.abi, schema.module
    );
    let _ = writeln!(out, "require 'fiddle'");
    let _ = writeln!(out, "require 'rbconfig'");
    let _ = writeln!(out);
    let _ = writeln!(out, "class PhaseKernel");
    let _ = writeln!(out, "  def self.default_lib_path");
    let _ = writeln!(out, "    host = RbConfig::CONFIG['host_os'].to_s");
    let _ = writeln!(out, "    name = if host.include?('darwin')");
    let _ = writeln!(out, "      'lib{stem}.dylib'");
    let _ = writeln!(out, "    elsif host =~ /mswin|mingw|cygwin/");
    let _ = writeln!(out, "      '{stem}.dll'");
    let _ = writeln!(out, "    else");
    let _ = writeln!(out, "      'lib{stem}.so'");
    let _ = writeln!(out, "    end");
    let _ = writeln!(out, "    File.expand_path(name, __dir__)");
    let _ = writeln!(out, "  end");
    let _ = writeln!(out);
    let _ = writeln!(out, "  def initialize(dylib_path = nil)");
    let _ = writeln!(out, "    path = dylib_path.nil? ? self.class.default_lib_path : dylib_path.to_s");
    let _ = writeln!(out, "    @lib = Fiddle.dlopen(File.file?(path) ? File.expand_path(path) : path)");
    for f in fns {
        let mut arg_types = Vec::new();
        for p in &f.params {
            match p {
                LogicalParam::Scalar { ty, .. } => arg_types.push(ty.ruby_fiddle().to_string()),
                LogicalParam::Slice { .. } => {
                    arg_types.push("Fiddle::TYPE_VOIDP".to_string());
                    arg_types.push("Fiddle::TYPE_SIZE_T".to_string());
                }
                LogicalParam::OpaqueRegion { .. } => {
                    arg_types.push("Fiddle::TYPE_VOIDP".to_string());
                }
            }
        }
        let ret_ty = match f.ret {
            LogicalRet::Void => "Fiddle::TYPE_VOID",
            LogicalRet::Scalar(st) => st.ruby_fiddle(),
        };
        let _ = writeln!(
            out,
            "    @fn_{} = Fiddle::Function.new(@lib['{}'], [{}], {ret_ty})",
            sanitize_c_ident(&f.raw.name),
            f.raw.c_symbol,
            arg_types.join(", ")
        );
    }
    let _ = writeln!(out, "  end");
    for f in fns {
        let fn_id = sanitize_c_ident(&f.raw.name);
        let sig_args: Vec<String> = (0..f.params.len()).map(|i| format!("a{i}")).collect();
        let _ = writeln!(out);
        if sig_args.is_empty() {
            let _ = writeln!(out, "  def {fn_id}");
        } else {
            let _ = writeln!(out, "  def {fn_id}({})", sig_args.join(", "));
        }
        let mut slice_args = Vec::new();
        let mut call_args = Vec::new();
        for (idx, p) in f.params.iter().enumerate() {
            match p {
                LogicalParam::Scalar { ty, name } => {
                    if *ty == ScalarTy::Bool {
                        let _ = writeln!(
                            out,
                            "    raise TypeError, 'Expected boolean for {name}' unless a{idx} == true || a{idx} == false"
                        );
                        call_args.push(format!("(a{idx} ? 1 : 0)"));
                    } else if let Some((lo, hi)) = ty.int_bounds() {
                        let _ = writeln!(
                            out,
                            "    raise TypeError, 'Expected Integer for {name}' unless a{idx}.is_a?(Integer)"
                        );
                        let _ = writeln!(
                            out,
                            "    raise RangeError, 'Value out of range for {name}' if a{idx} < {lo} || a{idx} > {hi}"
                        );
                        call_args.push(format!("a{idx}"));
                    } else {
                        call_args.push(format!("a{idx}.to_f"));
                    }
                }
                LogicalParam::Slice { elem, is_mut, .. } => {
                    let w = elem.elem_bytes();
                    let _ = writeln!(
                        out,
                        "    raise TypeError, 'Expected binary String buffer' unless a{idx}.is_a?(String)"
                    );
                    if w > 1 {
                        let _ = writeln!(
                            out,
                            "    raise ArgumentError, 'Partial slice element' unless (a{idx}.bytesize % {w}).zero?"
                        );
                    }
                    if *is_mut {
                        let _ = writeln!(
                            out,
                            "    raise FrozenError, 'Mutable slice cannot be frozen' if a{idx}.frozen?"
                        );
                        let _ = writeln!(
                            out,
                            "    a{idx}.setbyte(0, a{idx}.getbyte(0)) unless a{idx}.empty?"
                        );
                    }
                    slice_args.push((idx, *is_mut));
                    call_args.push(format!(
                        "(a{idx}.empty? ? Fiddle::NULL : Fiddle::Pointer[a{idx}]), a{idx}.bytesize / {w}"
                    ));
                }
                LogicalParam::OpaqueRegion { .. } => {
                    call_args.push(format!("a{idx}"));
                }
            }
        }
        for i in 0..slice_args.len() {
            let (ia, ma) = slice_args[i];
            for &(ib, mb) in &slice_args[(i + 1)..] {
                if ma || mb {
                    let _ = writeln!(
                        out,
                        "    raise ArgumentError, 'Overlapping mutable slice violates Phase noalias' if a{ia}.equal?(a{ib}) && !a{ia}.empty?"
                    );
                }
            }
        }
        let call_expr = format!("@fn_{fn_id}.call({})", call_args.join(", "));
        match f.ret {
            LogicalRet::Void => {
                let _ = writeln!(out, "    {call_expr}");
                let _ = writeln!(out, "    nil");
            }
            LogicalRet::Scalar(ScalarTy::Bool) => {
                let _ = writeln!(out, "    {call_expr} != 0");
            }
            LogicalRet::Scalar(_) => {
                let _ = writeln!(out, "    {call_expr}");
            }
        }
        let _ = writeln!(out, "  end");
    }
    let _ = writeln!(out, "end");
    out
}

fn emit_node_binding(
    schema: &AbiSchema,
    fns: &[LogicalFn<'_>],
    stem: &str,
) -> Result<String, String> {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "// Generated by phasec blend (target=node/wasm32, abi={}, module={})",
        schema.abi, schema.module
    );
    let _ = writeln!(out, "import fs from 'node:fs';");
    let _ = writeln!(out, "import {{ fileURLToPath }} from 'node:url';");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "export function loadPhaseKernel(wasmPath = new URL('./{stem}.wasm', import.meta.url)) {{"
    );
    let _ = writeln!(
        out,
        "  const resolved = wasmPath instanceof URL ? fileURLToPath(wasmPath) : wasmPath;"
    );
    let _ = writeln!(
        out,
        "  const mod = new WebAssembly.Module(fs.readFileSync(resolved));"
    );
    let _ = writeln!(out, "  const inst = new WebAssembly.Instance(mod, {{}});");
    let _ = writeln!(out, "  const ex = inst.exports;");
    let _ = writeln!(out, "  const mem = ex.memory;");
    let _ = writeln!(
        out,
        "  // Reserve scratch strictly above initial data + stack; grow once before taking views."
    );
    let _ = writeln!(out, "  const base = mem.buffer.byteLength;");
    let _ = writeln!(out, "  function checkNum(v, lo, hi, label) {{");
    let _ = writeln!(
        out,
        "    if (typeof v !== 'number' || !Number.isInteger(v) || v < lo || v > hi)"
    );
    let _ = writeln!(
        out,
        "      throw new RangeError('Expected integer in range for ' + label);"
    );
    let _ = writeln!(out, "    return v;");
    let _ = writeln!(out, "  }}");
    let _ = writeln!(out, "  function checkBig(v, lo, hi, label) {{");
    let _ = writeln!(
        out,
        "    const b = typeof v === 'bigint' ? v : (Number.isSafeInteger(v) ? BigInt(v) : null);"
    );
    let _ = writeln!(out, "    if (b === null || b < lo || b > hi)");
    let _ = writeln!(
        out,
        "      throw new RangeError('Expected 64-bit integer in range for ' + label);"
    );
    let _ = writeln!(out, "    return b;");
    let _ = writeln!(out, "  }}");
    let _ = writeln!(out, "  function stage(...slices) {{");
    let _ = writeln!(out, "    let end = base;");
    let _ = writeln!(out, "    const ptrs = [];");
    let _ = writeln!(out, "    for (const [Type, arg, write] of slices) {{");
    let _ = writeln!(out, "      const size = Type.BYTES_PER_ELEMENT;");
    let _ = writeln!(
        out,
        "      if (!arg || !Number.isSafeInteger(arg.length) || arg.length < 0 || arg.buffer === mem.buffer)"
    );
    let _ = writeln!(
        out,
        "        throw new TypeError('Pass a host TypedArray, not a view into wasm memory');"
    );
    let _ = writeln!(out, "      if (!(arg instanceof Type))");
    let _ = writeln!(
        out,
        "        throw new TypeError('Slice requires ' + Type.name);"
    );
    let _ = writeln!(out, "      if (arg.byteLength) {{");
    let _ = writeln!(out, "        for (let j = 0; j < ptrs.length; j++) {{");
    let _ = writeln!(out, "          const [, prior, writes] = slices[j];");
    let _ = writeln!(
        out,
        "          if ((write || writes) && prior.byteLength && arg.buffer === prior.buffer &&"
    );
    let _ = writeln!(
        out,
        "              arg.byteOffset < prior.byteOffset + prior.byteLength &&"
    );
    let _ = writeln!(
        out,
        "              prior.byteOffset < arg.byteOffset + arg.byteLength)"
    );
    let _ = writeln!(
        out,
        "            throw new TypeError('Overlapping input and output arrays violate Phase noalias');"
    );
    let _ = writeln!(out, "        }}");
    let _ = writeln!(out, "      }}");
    let _ = writeln!(out, "      end = Math.ceil(end / size) * size;");
    let _ = writeln!(out, "      ptrs.push(end);");
    let _ = writeln!(out, "      end += arg.length * size;");
    let _ = writeln!(
        out,
        "      if (end > 4294967296) throw new RangeError('Slices exceed wasm32 memory');"
    );
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "    const need = end - mem.buffer.byteLength;");
    let _ = writeln!(out, "    if (need > 0) mem.grow(Math.ceil(need / 65536));");
    let _ = writeln!(
        out,
        "    slices.forEach(([Type, arg], i) => new Type(mem.buffer, ptrs[i], arg.length).set(arg));"
    );
    let _ = writeln!(out, "    return ptrs;");
    let _ = writeln!(out, "  }}");
    let _ = writeln!(out, "  return {{");
    let _ = writeln!(out, "    exports: ex,");
    let _ = writeln!(out, "    memory: mem,");

    for f in fns {
        let fn_id = sanitize_c_ident(&f.raw.name);
        let sig_args: Vec<String> = (0..f.params.len()).map(|i| format!("${i}")).collect();
        let _ = writeln!(out, "    {fn_id}({}) {{", sig_args.join(", "));
        let mut stage_entries = Vec::new();
        let mut call_args = Vec::new();
        let mut writebacks = Vec::new();
        let mut slice_slot = 0usize;
        for (idx, p) in f.params.iter().enumerate() {
            match p {
                LogicalParam::Scalar { ty, name } => {
                    if ty.is_pointer_sized() {
                        return Err(format!(
                            "wasm32/node binding does not support pointer-sized `{}` in `{}`",
                            ty.rust_name(),
                            f.raw.name
                        ));
                    }
                    match ty {
                        ScalarTy::Bool => {
                            let _ = writeln!(
                                out,
                                "      if (typeof ${idx} !== 'boolean') throw new TypeError('Expected boolean for {name}');"
                            );
                            call_args.push(format!("(${idx} ? 1 : 0)"));
                        }
                        ScalarTy::I64 => {
                            let _ = writeln!(
                                out,
                                "      const _a{idx} = checkBig(${idx}, -9223372036854775808n, 9223372036854775807n, '{name}');"
                            );
                            call_args.push(format!("_a{idx}"));
                        }
                        ScalarTy::U64 => {
                            let _ = writeln!(
                                out,
                                "      const _a{idx} = checkBig(${idx}, 0n, 18446744073709551615n, '{name}');"
                            );
                            call_args.push(format!("BigInt.asIntN(64, _a{idx})"));
                        }
                        ScalarTy::F32 | ScalarTy::F64 => {
                            let _ = writeln!(
                                out,
                                "      if (typeof ${idx} !== 'number') throw new TypeError('Expected number for {name}');"
                            );
                            call_args.push(format!("${idx}"));
                        }
                        _ => {
                            let (lo, hi) = ty.int_bounds().unwrap();
                            let _ = writeln!(
                                out,
                                "      const _a{idx} = checkNum(${idx}, {lo}, {hi}, '{name}');"
                            );
                            call_args.push(format!("_a{idx}"));
                        }
                    }
                }
                LogicalParam::Slice { elem, is_mut, .. } => {
                    if elem.is_pointer_sized() {
                        return Err(format!(
                            "wasm32/node binding does not support pointer-sized slice element `{}` in `{}`",
                            elem.rust_name(),
                            f.raw.name
                        ));
                    }
                    let ta = elem.js_typed_array();
                    if *is_mut {
                        stage_entries.push(format!("[{ta}, ${idx}, true]"));
                        writebacks.push((idx, slice_slot, ta));
                    } else {
                        stage_entries.push(format!("[{ta}, ${idx}, false]"));
                    }
                    call_args.push(format!("_ptrs[{slice_slot}], ${idx}.length"));
                    slice_slot += 1;
                }
                LogicalParam::OpaqueRegion { .. } => {
                    return Err(format!(
                        "wasm32/node binding does not support opaque region handle in `{}`",
                        f.raw.name
                    ));
                }
            }
        }
        if !stage_entries.is_empty() {
            let _ = writeln!(
                out,
                "      const _ptrs = stage({});",
                stage_entries.join(", ")
            );
        }
        let _ = writeln!(
            out,
            "      const _r = ex['{}']({});",
            f.raw.c_symbol,
            call_args.join(", ")
        );
        for (idx, slot, ta) in writebacks {
            let _ = writeln!(
                out,
                "      ${idx}.set(new {ta}(mem.buffer, _ptrs[{slot}], ${idx}.length));"
            );
        }
        match f.ret {
            LogicalRet::Void => {
                let _ = writeln!(out, "      return;");
            }
            LogicalRet::Scalar(ScalarTy::U64) => {
                let _ = writeln!(out, "      return BigInt.asUintN(64, _r);");
            }
            LogicalRet::Scalar(ScalarTy::U32) => {
                let _ = writeln!(out, "      return _r >>> 0;");
            }
            LogicalRet::Scalar(ScalarTy::U16) => {
                let _ = writeln!(out, "      return _r & 0xffff;");
            }
            LogicalRet::Scalar(ScalarTy::U8) => {
                let _ = writeln!(out, "      return _r & 0xff;");
            }
            LogicalRet::Scalar(ScalarTy::I8) => {
                let _ = writeln!(out, "      return (_r << 24) >> 24;");
            }
            LogicalRet::Scalar(ScalarTy::I16) => {
                let _ = writeln!(out, "      return (_r << 16) >> 16;");
            }
            LogicalRet::Scalar(ScalarTy::Bool) => {
                let _ = writeln!(out, "      return (_r & 1) !== 0;");
            }
            LogicalRet::Scalar(_) => {
                let _ = writeln!(out, "      return _r;");
            }
        }
        let _ = writeln!(out, "    }},");
    }
    let _ = writeln!(out, "  }};");
    let _ = writeln!(out, "}}");
    Ok(out)
}

fn emit_go_binding(schema: &AbiSchema, fns: &[LogicalFn<'_>], stem: &str) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "// Code generated by phasec blend (target=go, abi={}, module={}). DO NOT EDIT.",
        schema.abi, schema.module
    );
    let _ = writeln!(out, "package phase");
    let _ = writeln!(out);
    let _ = writeln!(out, "/*");
    let _ = writeln!(
        out,
        "#cgo LDFLAGS: -L${{SRCDIR}} -l{stem} -Wl,-rpath,${{SRCDIR}}"
    );
    let _ = writeln!(out, "#include <stdbool.h>");
    let _ = writeln!(out, "#include <stddef.h>");
    let _ = writeln!(out, "#include <stdint.h>");
    for f in fns {
        let ret = match f.ret {
            LogicalRet::Void => "void",
            LogicalRet::Scalar(st) => st.c_name(),
        };
        let _ = writeln!(out, "{ret} {}({});", f.raw.c_symbol, c_param_list(&f.params));
    }
    let _ = writeln!(out, "*/");
    let _ = writeln!(out, "import \"C\"");
    let any_slice = fns
        .iter()
        .any(|f| f.params.iter().any(|p| matches!(p, LogicalParam::Slice { .. })));
    let any_opaque = fns.iter().any(|f| {
        f.params
            .iter()
            .any(|p| matches!(p, LogicalParam::OpaqueRegion { .. }))
    });
    if any_slice || any_opaque {
        let _ = writeln!(out, "import (");
        if any_slice {
            let _ = writeln!(out, "\t\"runtime\"");
        }
        if any_opaque {
            let _ = writeln!(out, "\t\"unsafe\"");
        }
        let _ = writeln!(out, ")");
    }

    let mut pascal_counts = std::collections::HashMap::<String, usize>::new();
    for f in fns {
        *pascal_counts
            .entry(to_pascal_ident(&f.raw.name))
            .or_insert(0) += 1;
    }

    for f in fns {
        let cand = to_pascal_ident(&f.raw.name);
        let go_fn = if pascal_counts.get(&cand).copied().unwrap_or(0) > 1 || cand == "C" {
            format!("Phase_{}", sanitize_c_ident(&f.raw.name))
        } else {
            cand
        };
        let mut go_params = Vec::new();
        for (idx, p) in f.params.iter().enumerate() {
            match p {
                LogicalParam::Scalar { ty, .. } => {
                    go_params.push(format!("a{idx} {}", ty.go_name()));
                }
                LogicalParam::Slice { elem, .. } => {
                    go_params.push(format!("a{idx} []{}", elem.go_name()));
                }
                LogicalParam::OpaqueRegion { .. } => {
                    go_params.push(format!("a{idx} unsafe.Pointer"));
                }
            }
        }
        let ret_clause = match f.ret {
            LogicalRet::Void => String::new(),
            LogicalRet::Scalar(st) => format!(" {}", st.go_name()),
        };
        let _ = writeln!(out);
        let _ = writeln!(out, "func {go_fn}({}){ret_clause} {{", go_params.join(", "));
        let mut call_args = Vec::new();
        let mut keep_alives = Vec::new();
        for (idx, p) in f.params.iter().enumerate() {
            match p {
                LogicalParam::Scalar { ty, .. } => {
                    call_args.push(format!("C.{}(a{idx})", ty.c_name()));
                }
                LogicalParam::Slice { elem, .. } => {
                    let _ = writeln!(out, "\tvar p{idx} *C.{}", elem.c_name());
                    let _ = writeln!(
                        out,
                        "\tif len(a{idx}) != 0 {{ p{idx} = (*C.{})(&a{idx}[0]) }}",
                        elem.c_name()
                    );
                    call_args.push(format!("p{idx}, C.size_t(len(a{idx}))"));
                    keep_alives.push(format!("a{idx}"));
                }
                LogicalParam::OpaqueRegion { .. } => {
                    call_args.push(format!("a{idx}"));
                }
            }
        }
        match f.ret {
            LogicalRet::Void => {
                let _ = writeln!(out, "\tC.{}({})", f.raw.c_symbol, call_args.join(", "));
                for ka in keep_alives {
                    let _ = writeln!(out, "\truntime.KeepAlive({ka})");
                }
            }
            LogicalRet::Scalar(st) => {
                let _ = writeln!(
                    out,
                    "\t_res := {}(C.{}({}))",
                    st.go_name(),
                    f.raw.c_symbol,
                    call_args.join(", ")
                );
                for ka in keep_alives {
                    let _ = writeln!(out, "\truntime.KeepAlive({ka})");
                }
                let _ = writeln!(out, "\treturn _res");
            }
        }
        let _ = writeln!(out, "}}");
    }
    out
}

fn emit_java_binding(schema: &AbiSchema, fns: &[LogicalFn<'_>], stem: &str) -> String {
    let cls = to_pascal_ident(stem);
    let mut out = String::new();
    let _ = writeln!(
        out,
        "// Generated by phasec blend for Java 22+ FFM API (JEP 454, abi={}, module={}).",
        schema.abi, schema.module
    );
    let _ = writeln!(out, "import java.lang.foreign.*;");
    let _ = writeln!(out, "import java.lang.invoke.MethodHandle;");
    let _ = writeln!(out, "import java.nio.file.Path;");
    let _ = writeln!(out, "import static java.lang.foreign.ValueLayout.*;");
    let _ = writeln!(out);
    let _ = writeln!(out, "public final class {cls} implements AutoCloseable {{");
    let _ = writeln!(out, "  private final Arena libArena;");
    for (idx, _) in fns.iter().enumerate() {
        let _ = writeln!(out, "  private final MethodHandle f{idx};");
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "  public {cls}(Path library) {{");
    let _ = writeln!(out, "    this.libArena = Arena.ofShared();");
    let _ = writeln!(out, "    Linker linker = Linker.nativeLinker();");
    let _ = writeln!(
        out,
        "    SymbolLookup symbols = SymbolLookup.libraryLookup(library.toAbsolutePath(), this.libArena);"
    );
    for (idx, f) in fns.iter().enumerate() {
        let mut layouts = Vec::new();
        for p in &f.params {
            match p {
                LogicalParam::Scalar { ty, .. } => layouts.push(ty.java_layout().to_string()),
                LogicalParam::Slice { .. } => {
                    layouts.push("ADDRESS".to_string());
                    layouts.push("JAVA_LONG".to_string());
                }
                LogicalParam::OpaqueRegion { .. } => layouts.push("ADDRESS".to_string()),
            }
        }
        let desc = match f.ret {
            LogicalRet::Void => format!("FunctionDescriptor.ofVoid({})", layouts.join(", ")),
            LogicalRet::Scalar(st) => {
                if layouts.is_empty() {
                    format!("FunctionDescriptor.of({})", st.java_layout())
                } else {
                    format!(
                        "FunctionDescriptor.of({}, {})",
                        st.java_layout(),
                        layouts.join(", ")
                    )
                }
            }
        };
        let _ = writeln!(
            out,
            "    this.f{idx} = linker.downcallHandle(symbols.find(\"{}\").orElseThrow(), {desc});",
            f.raw.c_symbol
        );
    }
    let _ = writeln!(out, "  }}");
    let _ = writeln!(out);
    let _ = writeln!(out, "  @Override");
    let _ = writeln!(out, "  public void close() {{");
    let _ = writeln!(out, "    this.libArena.close();");
    let _ = writeln!(out, "  }}");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "  private static MemorySegment bind(Arena scope, MemorySegment s, int w, boolean write) {{"
    );
    let _ = writeln!(
        out,
        "    if (write && s.isReadOnly()) throw new IllegalArgumentException(\"Read-only output segment\");"
    );
    let _ = writeln!(
        out,
        "    if (s.byteSize() % w != 0) throw new IllegalArgumentException(\"Partial slice element\");"
    );
    let _ = writeln!(
        out,
        "    if (s.byteSize() == 0) return MemorySegment.NULL;"
    );
    let _ = writeln!(
        out,
        "    if (!s.isNative()) return scope.allocate(s.byteSize(), w).copyFrom(s);"
    );
    let _ = writeln!(
        out,
        "    if (s.address() % w != 0) throw new IllegalArgumentException(\"Unaligned native slice\");"
    );
    let _ = writeln!(out, "    return s;");
    let _ = writeln!(out, "  }}");

    for (idx, f) in fns.iter().enumerate() {
        let ret_ty = match f.ret {
            LogicalRet::Void => "void",
            LogicalRet::Scalar(st) => st.java_type(),
        };
        let fn_id = sanitize_c_ident(&f.raw.name);
        let mut sig_params = Vec::new();
        let mut has_slices = false;
        for (pidx, p) in f.params.iter().enumerate() {
            match p {
                LogicalParam::Scalar { ty, .. } => {
                    sig_params.push(format!("{} a{pidx}", ty.java_type()));
                }
                LogicalParam::Slice { .. } | LogicalParam::OpaqueRegion { .. } => {
                    sig_params.push(format!("MemorySegment a{pidx}"));
                    if matches!(p, LogicalParam::Slice { .. }) {
                        has_slices = true;
                    }
                }
            }
        }
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "  public {ret_ty} {fn_id}({}) throws Throwable {{",
            sig_params.join(", ")
        );
        if has_slices {
            let _ = writeln!(out, "    try (Arena scope = Arena.ofConfined()) {{");
        }
        let pad = if has_slices { "      " } else { "    " };
        let mut call_args = Vec::new();
        for (pidx, p) in f.params.iter().enumerate() {
            match p {
                LogicalParam::Scalar { .. } | LogicalParam::OpaqueRegion { .. } => {
                    call_args.push(format!("a{pidx}"));
                }
                LogicalParam::Slice { elem, is_mut, .. } => {
                    let w = elem.elem_bytes();
                    let _ = writeln!(
                        out,
                        "{pad}MemorySegment p{pidx} = bind(scope, a{pidx}, {w}, {});",
                        if *is_mut { "true" } else { "false" }
                    );
                    call_args.push(format!("p{pidx}, a{pidx}.byteSize() / {w}L"));
                }
            }
        }
        match f.ret {
            LogicalRet::Void => {
                let _ = writeln!(out, "{pad}f{idx}.invokeExact({});", call_args.join(", "));
            }
            LogicalRet::Scalar(st) => {
                let _ = writeln!(
                    out,
                    "{pad}{} result = ({}) f{idx}.invokeExact({});",
                    st.java_type(),
                    st.java_type(),
                    call_args.join(", ")
                );
            }
        }
        for (pidx, p) in f.params.iter().enumerate() {
            if matches!(p, LogicalParam::Slice { is_mut: true, .. }) {
                let _ = writeln!(
                    out,
                    "{pad}if (!a{pidx}.isNative() && a{pidx}.byteSize() > 0) a{pidx}.copyFrom(p{pidx});"
                );
            }
        }
        if !matches!(f.ret, LogicalRet::Void) {
            let _ = writeln!(out, "{pad}return result;");
        }
        if has_slices {
            let _ = writeln!(out, "    }}");
        }
        let _ = writeln!(out, "  }}");
    }
    let _ = writeln!(out, "}}");
    out
}

fn emit_cs_binding(schema: &AbiSchema, fns: &[LogicalFn<'_>], stem: &str) -> String {
    let cls = to_pascal_ident(stem);
    let mut out = String::new();
    let _ = writeln!(
        out,
        "// Generated by phasec blend for .NET (abi={}, module={}).",
        schema.abi, schema.module
    );
    let _ = writeln!(out, "using System;");
    let _ = writeln!(out, "using System.Runtime.InteropServices;");
    let _ = writeln!(out);
    let _ = writeln!(out, "public static class {cls} {{");
    for (idx, f) in fns.iter().enumerate() {
        let ret_ty = match f.ret {
            LogicalRet::Void => "void",
            LogicalRet::Scalar(st) => st.cs_name(),
        };
        let _ = writeln!(
            out,
            "  [DllImport(\"{stem}\", EntryPoint = \"{}\", ExactSpelling = true, CallingConvention = CallingConvention.Cdecl)]",
            f.raw.c_symbol
        );
        if matches!(f.ret, LogicalRet::Scalar(ScalarTy::Bool)) {
            let _ = writeln!(out, "  [return: MarshalAs(UnmanagedType.I1)]");
        }
        let mut ext_params = Vec::new();
        let mut pub_params = Vec::new();
        let mut call_args = Vec::new();
        for (pidx, p) in f.params.iter().enumerate() {
            match p {
                LogicalParam::Scalar { ty, .. } => {
                    let attr = if *ty == ScalarTy::Bool {
                        "[MarshalAs(UnmanagedType.I1)] "
                    } else {
                        ""
                    };
                    ext_params.push(format!("{attr}{} a{pidx}", ty.cs_name()));
                    pub_params.push(format!("{} a{pidx}", ty.cs_name()));
                    call_args.push(format!("a{pidx}"));
                }
                LogicalParam::Slice { elem, is_mut, .. } => {
                    let dir = if *is_mut { "[In, Out] " } else { "[In] " };
                    let arr_attr = if *elem == ScalarTy::Bool {
                        "[MarshalAs(UnmanagedType.LPArray, ArraySubType = UnmanagedType.I1)] "
                    } else {
                        ""
                    };
                    ext_params.push(format!(
                        "{dir}{arr_attr}{}[] a{pidx}, nuint n{pidx}",
                        elem.cs_name()
                    ));
                    pub_params.push(format!("{}[] a{pidx}", elem.cs_name()));
                    call_args.push(format!("a{pidx}, (nuint)(a{pidx}?.Length ?? 0)"));
                }
                LogicalParam::OpaqueRegion { .. } => {
                    ext_params.push(format!("IntPtr a{pidx}"));
                    pub_params.push(format!("IntPtr a{pidx}"));
                    call_args.push(format!("a{pidx}"));
                }
            }
        }
        let _ = writeln!(
            out,
            "  private static extern {ret_ty} _f{idx}({});",
            ext_params.join(", ")
        );
        let fn_id = sanitize_c_ident(&f.raw.name);
        let _ = writeln!(
            out,
            "  public static {ret_ty} @{fn_id}({}) {{",
            pub_params.join(", ")
        );
        if matches!(f.ret, LogicalRet::Void) {
            let _ = writeln!(out, "    _f{idx}({});", call_args.join(", "));
        } else {
            let _ = writeln!(out, "    return _f{idx}({});", call_args.join(", "));
        }
        let _ = writeln!(out, "  }}");
    }
    let _ = writeln!(out, "}}");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AbiExportedFunction, AbiParam, AbiSchema};

    fn sample_schema() -> AbiSchema {
        AbiSchema {
            schema_version: 1,
            abi: "phase-flat-c-v1".to_string(),
            link_mode: "self_contained".to_string(),
            target: "arm64-apple-macosx".to_string(),
            module: "demo_math".to_string(),
            exported_functions: vec![
                AbiExportedFunction {
                    name: "add_u8".to_string(),
                    c_symbol: "add_u8".to_string(),
                    params: vec![AbiParam {
                        name: "x".to_string(),
                        phase_type: "u8".to_string(),
                        c_type: "uint8_t".to_string(),
                        kind: "scalar".to_string(),
                        slice_of: None,
                        mutable: None,
                    }],
                    return_type: "u8".to_string(),
                    c_return_type: "uint8_t".to_string(),
                    no_trap: true,
                    requires: vec![],
                },
                AbiExportedFunction {
                    name: "scale_i64".to_string(),
                    c_symbol: "scale_i64".to_string(),
                    params: vec![
                        AbiParam {
                            name: "src_ptr".to_string(),
                            phase_type: "&[i64]".to_string(),
                            c_type: "const int64_t*".to_string(),
                            kind: "slice_ptr".to_string(),
                            slice_of: Some("src".to_string()),
                            mutable: Some(false),
                        },
                        AbiParam {
                            name: "src_len".to_string(),
                            phase_type: "usize".to_string(),
                            c_type: "size_t".to_string(),
                            kind: "slice_len".to_string(),
                            slice_of: Some("src".to_string()),
                            mutable: None,
                        },
                        AbiParam {
                            name: "dst_ptr".to_string(),
                            phase_type: "&mut [i64]".to_string(),
                            c_type: "int64_t*".to_string(),
                            kind: "slice_ptr".to_string(),
                            slice_of: Some("dst".to_string()),
                            mutable: Some(true),
                        },
                        AbiParam {
                            name: "dst_len".to_string(),
                            phase_type: "usize".to_string(),
                            c_type: "size_t".to_string(),
                            kind: "slice_len".to_string(),
                            slice_of: Some("dst".to_string()),
                            mutable: None,
                        },
                    ],
                    return_type: "void".to_string(),
                    c_return_type: "void".to_string(),
                    no_trap: false,
                    requires: vec!["src.len == dst.len".to_string()],
                },
            ],
        }
    }

    #[test]
    fn wit_and_all_ten_bindings_are_deterministic_ascii_lf() {
        let schema = sample_schema();
        let wit_a = emit_wit(&schema).expect("wit a");
        let wit_b = emit_wit(&schema).expect("wit b");
        assert_eq!(wit_a, wit_b);
        assert!(wit_a.is_ascii() && !wit_a.contains('\r'));
        assert!(wit_a.contains("package phase:demo-math@0.1.0;"));
        assert!(wit_a.contains("interface demo-math {"));
        assert!(wit_a.contains("add-u8: func(x: u8) -> u8;"));
        assert!(wit_a.contains("scale-i64: func(src: list<s64>, dst: list<s64>);"));
        assert!(wit_a.contains("world demo-math-world {"));

        for t in BlendTarget::ALL {
            let a = emit_host_binding(t, &schema, "demo_math").expect("emit a");
            let b = emit_host_binding(t, &schema, "demo_math").expect("emit b");
            assert_eq!(a, b, "target {:?} must be deterministic", t);
            assert!(a.is_ascii(), "target {:?} must be pure ASCII", t);
            assert!(!a.contains('\r'), "target {:?} must use LF", t);
        }
    }

    #[test]
    fn blend_target_parser_and_fail_closed_validation() {
        let all = BlendTarget::parse("all").expect("all");
        assert_eq!(all.len(), 10);
        let sub = BlendTarget::parse("c,py,js,c++,rs,rb,csharp").expect("aliases");
        assert_eq!(sub.len(), 7);
        assert!(BlendTarget::parse("fortran").is_err());
        assert!(BlendTarget::parse(" , ").is_err());

        let mut empty = sample_schema();
        empty.exported_functions.clear();
        assert!(emit_wit(&empty).is_err());

        let mut usize_schema = sample_schema();
        usize_schema.exported_functions[0].params[0].phase_type = "usize".to_string();
        assert!(validate_schema_for_targets(&usize_schema, &[BlendTarget::Node], true).is_err());
        assert!(validate_schema_for_targets(&usize_schema, &[BlendTarget::C], false).is_ok());
    }
}
