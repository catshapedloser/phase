use std::fmt::Write;

use thiserror::Error;

use crate::ir::{
    AggregateKind, AssertKind, BasicBlock, BlockId, ConstVal, IntervalFact, MarkKind, MirAttr, MirBinOp,
    MirContract, MirContractKind, MirExtern, MirFunc, MirInst, MirLoc, MirModule, MirOp, MirParam,
    MirStruct, MirTerm, MirType, MirUnOp, ParamMode, RegionId, ValueId,
};

#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("MIR parse error at line {line}, col {col}: {message}")]
pub struct ParseMirError {
    pub line: usize,
    pub col: usize,
    pub message: String,
}

/// Format a [`MirModule`] into deterministic, canonical pure-ASCII LF text.
pub fn format_mir(module: &MirModule) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "mir_module \"{}\" {{", escape_str(&module.name));

    for s in &module.structs {
        let _ = writeln!(out, "  struct {} {{", s.name);
        for (fname, fty) in &s.fields {
            let _ = writeln!(out, "    {fname}: {fty},");
        }
        let _ = writeln!(out, "  }}");
    }

    for ext in &module.externs {
        let _ = write!(out, "  extern fn {}(", ext.name);
        for (i, ty) in ext.params.iter().enumerate() {
            if i > 0 {
                let _ = write!(out, ", ");
            }
            let _ = write!(out, "{ty}");
        }
        let _ = writeln!(out, ") -> {}", ext.ret_type);
    }

    for func in &module.funcs {
        format_func(func, &mut out);
    }

    let _ = writeln!(out, "}}");
    out
}

fn format_func(func: &MirFunc, out: &mut String) {
    if !func.attrs.is_empty() {
        let _ = write!(out, "  ");
        for (i, attr) in func.attrs.iter().enumerate() {
            if i > 0 {
                let _ = write!(out, " ");
            }
            let _ = write!(out, "{attr}");
        }
        let _ = writeln!(out);
    }

    let _ = write!(out, "  fn {}(", func.name);
    for (i, p) in func.params.iter().enumerate() {
        if i > 0 {
            let _ = write!(out, ", ");
        }
        let _ = write!(
            out,
            "{} {} \"{}\": {}",
            p.mode,
            p.id,
            escape_str(&p.name),
            p.ty
        );
        if let Some(fact) = p.fact {
            let _ = write!(out, " {fact}");
        }
    }
    let _ = writeln!(out, ") -> {}", func.ret_type);

    for c in &func.contracts {
        let _ = write!(out, "    {}", c.kind.as_str());
        if let Some(target) = c.target {
            let _ = write!(out, " {target}");
        }
        if let Some(fact) = c.fact {
            let _ = write!(out, " {fact}");
        }
        let _ = writeln!(out, " \"{}\"", escape_str(&c.desc));
    }

    let _ = writeln!(out, "  {{");
    for bb in &func.blocks {
        let _ = writeln!(out, "    {}:", bb.id);
        for inst in &bb.insts {
            format_inst(inst, out);
        }
        format_term(&bb.term, out);
    }
    let _ = writeln!(out, "  }}");
}

fn format_inst(inst: &MirInst, out: &mut String) {
    let _ = write!(out, "      ");
    if let Some(dest) = inst.dest {
        let _ = write!(out, "{dest}: {} = ", inst.ty);
    }
    match &inst.op {
        MirOp::Const(cv) => {
            let _ = write!(out, "const ");
            match cv {
                ConstVal::Unit => {
                    let _ = write!(out, "unit");
                }
                ConstVal::Bool(b) => {
                    let _ = write!(out, "{b}");
                }
                ConstVal::Int(v) => {
                    let _ = write!(out, "int {v}");
                }
                ConstVal::UInt(v) => {
                    let _ = write!(out, "uint {v}");
                }
                ConstVal::Float(v) => {
                    let _ = write!(out, "float {}", format_f64(*v));
                }
                ConstVal::Char(c) => {
                    let _ = write!(out, "char '{}'", escape_char(*c));
                }
                ConstVal::Str(s) => {
                    let _ = write!(out, "str \"{}\"", escape_str(s));
                }
            }
        }
        MirOp::Copy(v) => {
            let _ = write!(out, "copy {v}");
        }
        MirOp::Phi(entries) => {
            let _ = write!(out, "phi [");
            for (i, (bb, val)) in entries.iter().enumerate() {
                if i > 0 {
                    let _ = write!(out, ", ");
                }
                let _ = write!(out, "{bb}: {val}");
            }
            let _ = write!(out, "]");
        }
        MirOp::Select {
            cond,
            then_val,
            else_val,
        } => {
            let _ = write!(out, "select {cond}, {then_val}, {else_val}");
        }
        MirOp::BinOp { op, lhs, rhs } => {
            let _ = write!(out, "binop {} {lhs}, {rhs}", op.as_str());
        }
        MirOp::UnOp { op, operand } => {
            let _ = write!(out, "unop {} {operand}", op.as_str());
        }
        MirOp::Cast { value, target } => {
            let _ = write!(out, "cast {value} to {target}");
        }
        MirOp::SlotAlloc { elem_ty } => {
            let _ = write!(out, "slot_alloc {elem_ty}");
        }
        MirOp::Load { ptr } => {
            let _ = write!(out, "load {ptr}");
        }
        MirOp::Store { ptr, value } => {
            let _ = write!(out, "store {ptr}, {value}");
        }
        MirOp::MakeAggregate { kind, elems } => {
            let _ = write!(out, "make_agg ");
            match kind {
                AggregateKind::Tuple => {
                    let _ = write!(out, "tuple(");
                }
                AggregateKind::Array => {
                    let _ = write!(out, "array(");
                }
                AggregateKind::Struct(name) => {
                    let _ = write!(out, "struct {name}(");
                }
            }
            for (i, e) in elems.iter().enumerate() {
                if i > 0 {
                    let _ = write!(out, ", ");
                }
                let _ = write!(out, "{e}");
            }
            let _ = write!(out, ")");
        }
        MirOp::FieldGet { base, field } => {
            let _ = write!(out, "field_get {base}, \"{}\"", escape_str(field));
        }
        MirOp::FieldAddr { base, field } => {
            let _ = write!(out, "field_addr {base}, \"{}\"", escape_str(field));
        }
        MirOp::IndexGet {
            base,
            index,
            checked,
        } => {
            let tag = if *checked { "checked" } else { "unchecked" };
            let _ = write!(out, "index_get {base}, {index} {tag}");
        }
        MirOp::IndexSet {
            base,
            index,
            value,
            checked,
        } => {
            let tag = if *checked { "checked" } else { "unchecked" };
            let _ = write!(out, "index_set {base}, {index}, {value} {tag}");
        }
        MirOp::IndexAddr {
            base,
            index,
            checked,
        } => {
            let tag = if *checked { "checked" } else { "unchecked" };
            let _ = write!(out, "index_addr {base}, {index} {tag}");
        }
        MirOp::SliceView { base, is_mut } => {
            let tag = if *is_mut { "mut" } else { "imm" };
            let _ = write!(out, "slice_view {base} {tag}");
        }
        MirOp::RegionEnter { region, name } => {
            let _ = write!(out, "region_enter {region} \"{}\"", escape_str(name));
        }
        MirOp::RegionExit { region } => {
            let _ = write!(out, "region_exit {region}");
        }
        MirOp::RegionAlloc {
            region,
            elem_ty,
            count,
            init,
        } => {
            let _ = write!(out, "region_alloc ");
            match region {
                Some(r) => {
                    let _ = write!(out, "{r}");
                }
                None => {
                    let _ = write!(out, "none");
                }
            }
            let _ = write!(out, " {elem_ty}, {count}");
            if let Some(iv) = init {
                let _ = write!(out, ", init {iv}");
            }
        }
        MirOp::Call {
            callee,
            args,
            in_region,
        } => {
            let _ = write!(out, "call {callee}(");
            for (i, a) in args.iter().enumerate() {
                if i > 0 {
                    let _ = write!(out, ", ");
                }
                let _ = write!(out, "{a}");
            }
            let _ = write!(out, ")");
            if let Some(r) = in_region {
                let _ = write!(out, " in {r}");
            }
        }
        MirOp::Intrinsic { name, args } => {
            let _ = write!(out, "intrinsic \"{}\"(", escape_str(name));
            for (i, a) in args.iter().enumerate() {
                if i > 0 {
                    let _ = write!(out, ", ");
                }
                let _ = write!(out, "{a}");
            }
            let _ = write!(out, ")");
        }
        MirOp::Assert { cond, kind } => {
            let _ = write!(out, "assert {} {cond}", kind.as_str());
        }
        MirOp::AssumeFact { value, fact } => {
            let _ = write!(out, "assume_fact {value} {fact}");
        }
        MirOp::ParFor {
            start,
            end,
            inclusive,
            tile,
            body_func,
            captures,
        } => {
            let dots = if *inclusive { "..=" } else { ".." };
            let _ = write!(out, "par_for {start}{dots}{end}");
            if let Some(t) = tile {
                let _ = write!(out, " tile {t}");
            }
            let _ = write!(out, " {body_func}(");
            for (i, c) in captures.iter().enumerate() {
                if i > 0 {
                    let _ = write!(out, ", ");
                }
                let _ = write!(out, "{c}");
            }
            let _ = write!(out, ")");
        }
        MirOp::Drop { value, path } => {
            let _ = write!(out, "drop {value}");
            format_path(path, out);
        }
        MirOp::Mark { kind, value, path } => {
            let _ = write!(out, "mark {} {value}", kind.as_str());
            format_path(path, out);
        }
    }

    if let Some(fact) = inst.fact {
        let _ = write!(out, " {fact}");
    }
    if let Some(loc) = &inst.loc {
        let _ = write!(out, " @{}:{}", loc.line, loc.col);
        if let Some(name) = &loc.name {
            let _ = write!(out, " {name}");
        }
    }
    let _ = writeln!(out);
}

/// ` .inner.buf`, the way to a part of a value.
fn format_path(path: &[String], out: &mut String) {
    if !path.is_empty() {
        let _ = write!(out, " .{}", path.join("."));
    }
}

fn format_term(term: &MirTerm, out: &mut String) {
    let _ = write!(out, "      ");
    match term {
        MirTerm::Goto { target } => {
            let _ = writeln!(out, "goto {target}");
        }
        MirTerm::Branch {
            cond,
            then_bb,
            else_bb,
        } => {
            let _ = writeln!(out, "branch {cond}, {then_bb}, {else_bb}");
        }
        MirTerm::Return(None) => {
            let _ = writeln!(out, "return");
        }
        MirTerm::Return(Some(v)) => {
            let _ = writeln!(out, "return {v}");
        }
        MirTerm::Trap { message } => {
            let _ = writeln!(out, "trap \"{}\"", escape_str(message));
        }
        MirTerm::Unreachable => {
            let _ = writeln!(out, "unreachable");
        }
    }
}

fn format_f64(v: f64) -> String {
    if v.is_nan() {
        "nan".to_string()
    } else if v.is_infinite() {
        if v.is_sign_negative() {
            "-inf".to_string()
        } else {
            "inf".to_string()
        }
    } else if v == 0.0 && v.is_sign_negative() {
        "-0.0".to_string()
    } else {
        format!("{v:?}")
    }
}

fn escape_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            c if c.is_ascii_graphic() || c == ' ' => out.push(c),
            c => {
                let _ = write!(out, "\\u{{{:x}}}", c as u32);
            }
        }
    }
    out
}

fn escape_char(ch: char) -> String {
    match ch {
        '\\' => "\\\\".to_string(),
        '\'' => "\\'".to_string(),
        '\n' => "\\n".to_string(),
        '\r' => "\\r".to_string(),
        '\t' => "\\t".to_string(),
        '\0' => "\\0".to_string(),
        c if c.is_ascii_graphic() || c == ' ' => c.to_string(),
        c => format!("\\u{{{:x}}}", c as u32),
    }
}

// ============================================================================
// Deterministic Parser
// ============================================================================

#[derive(Debug, Clone, PartialEq)]
enum TokKind {
    Ident(String),
    Int(i128),
    UInt(u128),
    Float(f64),
    Str(String),
    Char(char),
    Value(u32),
    /// `.inner.buf`, without the first dot.
    Path(String),
    Hash,
    LBrace,
    RBrace,
    LParen,
    RParen,
    LBracket,
    RBracket,
    LAngle,
    RAngle,
    Colon,
    Semi,
    Comma,
    Eq,
    Arrow,
    DotDot,
    DotDotEq,
    Star,
    Amp,
    Bang,
    At,
}

#[derive(Debug, Clone)]
struct Tok {
    kind: TokKind,
    line: usize,
    col: usize,
}

struct Lexer<'a> {
    src: &'a [u8],
    pos: usize,
    line: usize,
    col: usize,
}

impl<'a> Lexer<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            src: input.as_bytes(),
            pos: 0,
            line: 1,
            col: 1,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    fn peek_at(&self, offset: usize) -> Option<u8> {
        self.src.get(self.pos + offset).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        if b == b'\n' {
            self.line += 1;
            self.col = 1;
        } else {
            self.col += 1;
        }
        Some(b)
    }

    fn err(&self, line: usize, col: usize, msg: impl Into<String>) -> ParseMirError {
        ParseMirError {
            line,
            col,
            message: msg.into(),
        }
    }

    fn lex_all(mut self) -> Result<Vec<Tok>, ParseMirError> {
        let mut out = Vec::new();
        while let Some(b) = self.peek() {
            if b.is_ascii_whitespace() {
                self.bump();
                continue;
            }
            if b == b'/' && self.peek_at(1) == Some(b'/') {
                while let Some(c) = self.bump() {
                    if c == b'\n' {
                        break;
                    }
                }
                continue;
            }

            let line = self.line;
            let col = self.col;

            match b {
                b'#' => {
                    self.bump();
                    out.push(Tok {
                        kind: TokKind::Hash,
                        line,
                        col,
                    });
                }
                b'{' => {
                    self.bump();
                    out.push(Tok {
                        kind: TokKind::LBrace,
                        line,
                        col,
                    });
                }
                b'}' => {
                    self.bump();
                    out.push(Tok {
                        kind: TokKind::RBrace,
                        line,
                        col,
                    });
                }
                b'(' => {
                    self.bump();
                    out.push(Tok {
                        kind: TokKind::LParen,
                        line,
                        col,
                    });
                }
                b')' => {
                    self.bump();
                    out.push(Tok {
                        kind: TokKind::RParen,
                        line,
                        col,
                    });
                }
                b'[' => {
                    self.bump();
                    out.push(Tok {
                        kind: TokKind::LBracket,
                        line,
                        col,
                    });
                }
                b']' => {
                    self.bump();
                    out.push(Tok {
                        kind: TokKind::RBracket,
                        line,
                        col,
                    });
                }
                b'<' => {
                    self.bump();
                    out.push(Tok {
                        kind: TokKind::LAngle,
                        line,
                        col,
                    });
                }
                b'>' => {
                    self.bump();
                    out.push(Tok {
                        kind: TokKind::RAngle,
                        line,
                        col,
                    });
                }
                b':' => {
                    self.bump();
                    out.push(Tok {
                        kind: TokKind::Colon,
                        line,
                        col,
                    });
                }
                b';' => {
                    self.bump();
                    out.push(Tok {
                        kind: TokKind::Semi,
                        line,
                        col,
                    });
                }
                b',' => {
                    self.bump();
                    out.push(Tok {
                        kind: TokKind::Comma,
                        line,
                        col,
                    });
                }
                b'=' => {
                    self.bump();
                    out.push(Tok {
                        kind: TokKind::Eq,
                        line,
                        col,
                    });
                }
                b'*' => {
                    self.bump();
                    out.push(Tok {
                        kind: TokKind::Star,
                        line,
                        col,
                    });
                }
                b'&' => {
                    self.bump();
                    out.push(Tok {
                        kind: TokKind::Amp,
                        line,
                        col,
                    });
                }
                b'!' => {
                    self.bump();
                    out.push(Tok {
                        kind: TokKind::Bang,
                        line,
                        col,
                    });
                }
                b'@' => {
                    self.bump();
                    out.push(Tok {
                        kind: TokKind::At,
                        line,
                        col,
                    });
                }
                b'.' => {
                    if self.peek_at(1) == Some(b'.') {
                        self.bump();
                        self.bump();
                        if self.peek() == Some(b'=') {
                            self.bump();
                            out.push(Tok {
                                kind: TokKind::DotDotEq,
                                line,
                                col,
                            });
                        } else {
                            out.push(Tok {
                                kind: TokKind::DotDot,
                                line,
                                col,
                            });
                        }
                    } else {
                        self.bump();
                        let mut path = String::new();
                        while let Some(c) = self.peek().filter(|c| {
                            c.is_ascii_alphanumeric()
                                || matches!(c, b'_' | b'.' | b'[' | b']' | b'#' | b'|')
                        }) {
                            path.push(c as char);
                            self.bump();
                        }
                        if path.is_empty() || path.split('.').any(str::is_empty) {
                            return Err(self.err(line, col, "unexpected `.`"));
                        }
                        out.push(Tok { kind: TokKind::Path(path), line, col });
                    }
                }
                b'-' => {
                    if self.peek_at(1) == Some(b'>') {
                        self.bump();
                        self.bump();
                        out.push(Tok {
                            kind: TokKind::Arrow,
                            line,
                            col,
                        });
                    } else if self.peek_at(1).is_some_and(|c| c.is_ascii_digit()) {
                        out.push(self.lex_number(line, col)?);
                    } else if self.src[self.pos..].starts_with(b"-inf")
                        && !self
                            .peek_at(4)
                            .is_some_and(|c| c.is_ascii_alphanumeric() || c == b'_')
                    {
                        for _ in 0..4 {
                            self.bump();
                        }
                        out.push(Tok {
                            kind: TokKind::Float(f64::NEG_INFINITY),
                            line,
                            col,
                        });
                    } else {
                        return Err(self.err(line, col, "unexpected `-`"));
                    }
                }
                b'%' => {
                    self.bump();
                    let start = self.pos;
                    while self.peek().is_some_and(|c| c.is_ascii_digit()) {
                        self.bump();
                    }
                    if self.pos == start {
                        return Err(self.err(line, col, "expected digits after `%`"));
                    }
                    let num_str = std::str::from_utf8(&self.src[start..self.pos])
                        .map_err(|_| self.err(line, col, "invalid utf-8 in value id"))?;
                    let id: u32 = num_str
                        .parse()
                        .map_err(|_| self.err(line, col, "value id out of u32 range"))?;
                    out.push(Tok {
                        kind: TokKind::Value(id),
                        line,
                        col,
                    });
                }
                b'"' => {
                    let s = self.lex_string(line, col)?;
                    out.push(Tok {
                        kind: TokKind::Str(s),
                        line,
                        col,
                    });
                }
                b'\'' => {
                    let c = self.lex_char(line, col)?;
                    out.push(Tok {
                        kind: TokKind::Char(c),
                        line,
                        col,
                    });
                }
                c if c.is_ascii_digit() => {
                    out.push(self.lex_number(line, col)?);
                }
                c if c.is_ascii_alphabetic() || c == b'_' => {
                    let start = self.pos;
                    while self
                        .peek()
                        .is_some_and(|ch| ch.is_ascii_alphanumeric() || ch == b'_')
                    {
                        self.bump();
                    }
                    let ident = std::str::from_utf8(&self.src[start..self.pos])
                        .map_err(|_| self.err(line, col, "invalid utf-8 in identifier"))?
                        .to_string();
                    out.push(Tok {
                        kind: TokKind::Ident(ident),
                        line,
                        col,
                    });
                }
                other => {
                    return Err(
                        self.err(line, col, format!("unexpected character `{}`", other as char))
                    );
                }
            }
        }
        Ok(out)
    }

    fn lex_number(&mut self, line: usize, col: usize) -> Result<Tok, ParseMirError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.bump();
        }
        while self.peek().is_some_and(|c| c.is_ascii_digit()) {
            self.bump();
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') && self.peek_at(1).is_some_and(|c| c.is_ascii_digit()) {
            is_float = true;
            self.bump();
            while self.peek().is_some_and(|c| c.is_ascii_digit()) {
                self.bump();
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.bump();
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.bump();
            }
            while self.peek().is_some_and(|c| c.is_ascii_digit()) {
                self.bump();
            }
        }
        let text = std::str::from_utf8(&self.src[start..self.pos])
            .map_err(|_| self.err(line, col, "invalid utf-8 in number"))?;
        if is_float {
            let v: f64 = text
                .parse()
                .map_err(|_| self.err(line, col, format!("invalid float `{text}`")))?;
            Ok(Tok {
                kind: TokKind::Float(v),
                line,
                col,
            })
        } else if let Ok(v) = text.parse::<i128>() {
            Ok(Tok {
                kind: TokKind::Int(v),
                line,
                col,
            })
        } else if let Ok(v) = text.parse::<u128>() {
            Ok(Tok {
                kind: TokKind::UInt(v),
                line,
                col,
            })
        } else {
            Err(self.err(line, col, format!("invalid integer `{text}`")))
        }
    }

    fn lex_escape(&mut self, line: usize, col: usize) -> Result<char, ParseMirError> {
        let Some(esc) = self.bump() else {
            return Err(self.err(line, col, "unterminated escape sequence"));
        };
        match esc {
            b'\\' => Ok('\\'),
            b'"' => Ok('"'),
            b'\'' => Ok('\''),
            b'n' => Ok('\n'),
            b'r' => Ok('\r'),
            b't' => Ok('\t'),
            b'0' => Ok('\0'),
            b'u' => {
                if self.bump() != Some(b'{') {
                    return Err(self.err(line, col, "expected `{` after `\\u`"));
                }
                let start = self.pos;
                while self.peek().is_some_and(|c| c != b'}') {
                    self.bump();
                }
                let hex = std::str::from_utf8(&self.src[start..self.pos])
                    .map_err(|_| self.err(line, col, "invalid utf-8 in unicode escape"))?;
                if self.bump() != Some(b'}') {
                    return Err(self.err(line, col, "expected `}` in unicode escape"));
                }
                let code = u32::from_str_radix(hex, 16)
                    .map_err(|_| self.err(line, col, format!("invalid hex escape `{hex}`")))?;
                char::from_u32(code)
                    .ok_or_else(|| self.err(line, col, "invalid unicode scalar value"))
            }
            other => Err(self.err(line, col, format!("unknown escape `\\{}`", other as char))),
        }
    }

    fn lex_string(&mut self, line: usize, col: usize) -> Result<String, ParseMirError> {
        self.bump(); // opening "
        let mut out = String::new();
        while let Some(b) = self.bump() {
            match b {
                b'"' => return Ok(out),
                b'\\' => out.push(self.lex_escape(line, col)?),
                other => out.push(other as char),
            }
        }
        Err(self.err(line, col, "unterminated string literal"))
    }

    fn lex_char(&mut self, line: usize, col: usize) -> Result<char, ParseMirError> {
        self.bump(); // opening '
        let ch = match self.bump() {
            Some(b'\\') => self.lex_escape(line, col)?,
            Some(b'\'') => return Err(self.err(line, col, "empty char literal")),
            Some(other) => other as char,
            None => return Err(self.err(line, col, "unterminated char literal")),
        };
        if self.bump() != Some(b'\'') {
            return Err(self.err(line, col, "expected closing `'` in char literal"));
        }
        Ok(ch)
    }
}

struct Parser {
    toks: Vec<Tok>,
    pos: usize,
}

impl Parser {
    fn new(toks: Vec<Tok>) -> Self {
        Self { toks, pos: 0 }
    }

    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }

    fn peek_kind(&self) -> Option<&TokKind> {
        self.peek().map(|t| &t.kind)
    }

    fn bump(&mut self) -> Option<Tok> {
        let t = self.toks.get(self.pos).cloned()?;
        self.pos += 1;
        Some(t)
    }

    fn cur_loc(&self) -> (usize, usize) {
        self.peek()
            .map(|t| (t.line, t.col))
            .or_else(|| self.toks.last().map(|t| (t.line, t.col)))
            .unwrap_or((1, 1))
    }

    fn err(&self, msg: impl Into<String>) -> ParseMirError {
        let (line, col) = self.cur_loc();
        ParseMirError {
            line,
            col,
            message: msg.into(),
        }
    }

    fn expect_kind(&mut self, expected: &TokKind, desc: &str) -> Result<(), ParseMirError> {
        match self.peek_kind() {
            Some(k) if k == expected => {
                self.bump();
                Ok(())
            }
            other => Err(self.err(format!("expected {desc}, found {other:?}"))),
        }
    }

    fn expect_kw(&mut self, kw: &str) -> Result<(), ParseMirError> {
        match self.peek_kind() {
            Some(TokKind::Ident(s)) if s == kw => {
                self.bump();
                Ok(())
            }
            other => Err(self.err(format!("expected `{kw}`, found {other:?}"))),
        }
    }

    fn eat_kw(&mut self, kw: &str) -> bool {
        if matches!(self.peek_kind(), Some(TokKind::Ident(s)) if s == kw) {
            self.bump();
            true
        } else {
            false
        }
    }

    fn expect_ident(&mut self) -> Result<String, ParseMirError> {
        match self.bump() {
            Some(Tok {
                kind: TokKind::Ident(s),
                ..
            }) => Ok(s),
            other => Err(self.err(format!("expected identifier, found {other:?}"))),
        }
    }

    fn expect_str(&mut self) -> Result<String, ParseMirError> {
        match self.bump() {
            Some(Tok {
                kind: TokKind::Str(s),
                ..
            }) => Ok(s),
            other => Err(self.err(format!("expected string literal, found {other:?}"))),
        }
    }

    fn parse_path(&mut self) -> Vec<String> {
        let Some(TokKind::Path(p)) = self.peek_kind() else { return Vec::new() };
        let path = p.split('.').map(String::from).collect();
        self.bump();
        path
    }

    fn expect_value(&mut self) -> Result<ValueId, ParseMirError> {
        match self.bump() {
            Some(Tok {
                kind: TokKind::Value(id),
                ..
            }) => Ok(ValueId(id)),
            other => Err(self.err(format!("expected SSA value `%N`, found {other:?}"))),
        }
    }

    fn expect_block_id(&mut self) -> Result<BlockId, ParseMirError> {
        let ident = self.expect_ident()?;
        let rest = ident
            .strip_prefix("bb")
            .ok_or_else(|| self.err(format!("expected block id `bbN`, found `{ident}`")))?;
        let id: u32 = rest
            .parse()
            .map_err(|_| self.err(format!("invalid block id `{ident}`")))?;
        Ok(BlockId(id))
    }

    fn expect_region_id(&mut self) -> Result<RegionId, ParseMirError> {
        let ident = self.expect_ident()?;
        let rest = ident
            .strip_prefix('r')
            .ok_or_else(|| self.err(format!("expected region id `rN`, found `{ident}`")))?;
        let id: u32 = rest
            .parse()
            .map_err(|_| self.err(format!("invalid region id `{ident}`")))?;
        Ok(RegionId(id))
    }

    fn parse_module(&mut self) -> Result<MirModule, ParseMirError> {
        self.expect_kw("mir_module")?;
        let name = self.expect_str()?;
        self.expect_kind(&TokKind::LBrace, "`{`")?;

        let mut module = MirModule::new(name);
        while !matches!(self.peek_kind(), Some(TokKind::RBrace) | None) {
            if self.eat_kw("struct") {
                module.structs.push(self.parse_struct()?);
            } else if self.eat_kw("extern") {
                module.externs.push(self.parse_extern()?);
            } else {
                module.funcs.push(self.parse_func()?);
            }
        }
        self.expect_kind(&TokKind::RBrace, "`}`")?;
        if self.peek().is_some() {
            return Err(self.err("unexpected trailing tokens after module"));
        }
        Ok(module)
    }

    fn parse_struct(&mut self) -> Result<MirStruct, ParseMirError> {
        let name = self.expect_ident()?;
        self.expect_kind(&TokKind::LBrace, "`{`")?;
        let mut fields = Vec::new();
        while !matches!(self.peek_kind(), Some(TokKind::RBrace) | None) {
            let fname = self.expect_ident()?;
            self.expect_kind(&TokKind::Colon, "`:`")?;
            let fty = self.parse_type()?;
            self.expect_kind(&TokKind::Comma, "`,`")?;
            fields.push((fname, fty));
        }
        self.expect_kind(&TokKind::RBrace, "`}`")?;
        Ok(MirStruct { name, fields })
    }

    fn parse_extern(&mut self) -> Result<MirExtern, ParseMirError> {
        self.expect_kw("fn")?;
        let name = self.expect_ident()?;
        self.expect_kind(&TokKind::LParen, "`(`")?;
        let mut params = Vec::new();
        while !matches!(self.peek_kind(), Some(TokKind::RParen) | None) {
            params.push(self.parse_type()?);
            if matches!(self.peek_kind(), Some(TokKind::Comma)) {
                self.bump();
            } else {
                break;
            }
        }
        self.expect_kind(&TokKind::RParen, "`)`")?;
        self.expect_kind(&TokKind::Arrow, "`->`")?;
        let ret_type = self.parse_type()?;
        Ok(MirExtern {
            name,
            params,
            ret_type,
        })
    }

    fn parse_func(&mut self) -> Result<MirFunc, ParseMirError> {
        let mut attrs = Vec::new();
        while matches!(self.peek_kind(), Some(TokKind::Hash)) {
            self.bump();
            let aname = self.expect_ident()?;
            let attr = MirAttr::parse_str(&aname)
                .ok_or_else(|| self.err(format!("unknown MIR attribute `#{aname}`")))?;
            attrs.push(attr);
        }

        self.expect_kw("fn")?;
        let name = self.expect_ident()?;
        self.expect_kind(&TokKind::LParen, "`(`")?;
        let mut params = Vec::new();
        while !matches!(self.peek_kind(), Some(TokKind::RParen) | None) {
            let mode_s = self.expect_ident()?;
            let mode = ParamMode::parse_str(&mode_s)
                .ok_or_else(|| self.err(format!("unknown param mode `{mode_s}`")))?;
            let id = self.expect_value()?;
            let pname = self.expect_str()?;
            self.expect_kind(&TokKind::Colon, "`:`")?;
            let ty = self.parse_type()?;
            let fact = if matches!(self.peek_kind(), Some(TokKind::LBracket)) {
                Some(self.parse_interval_fact()?)
            } else {
                None
            };
            params.push(MirParam {
                id,
                name: pname,
                ty,
                mode,
                fact,
            });
            if matches!(self.peek_kind(), Some(TokKind::Comma)) {
                self.bump();
            } else {
                break;
            }
        }
        self.expect_kind(&TokKind::RParen, "`)`")?;
        self.expect_kind(&TokKind::Arrow, "`->`")?;
        let ret_type = self.parse_type()?;

        let mut contracts = Vec::new();
        while let Some(TokKind::Ident(s)) = self.peek_kind() {
            if let Some(kind) = MirContractKind::parse_str(s) {
                self.bump();
                let target = if matches!(self.peek_kind(), Some(TokKind::Value(_))) {
                    Some(self.expect_value()?)
                } else {
                    None
                };
                let fact = if matches!(self.peek_kind(), Some(TokKind::LBracket)) {
                    Some(self.parse_interval_fact()?)
                } else {
                    None
                };
                let desc = self.expect_str()?;
                contracts.push(MirContract {
                    kind,
                    target,
                    fact,
                    desc,
                });
            } else {
                break;
            }
        }

        self.expect_kind(&TokKind::LBrace, "`{`")?;
        let mut blocks = Vec::new();
        while !matches!(self.peek_kind(), Some(TokKind::RBrace) | None) {
            blocks.push(self.parse_block()?);
        }
        self.expect_kind(&TokKind::RBrace, "`}`")?;

        Ok(MirFunc {
            name,
            attrs,
            params,
            ret_type,
            contracts,
            blocks,
        })
    }

    fn parse_block(&mut self) -> Result<BasicBlock, ParseMirError> {
        let id = self.expect_block_id()?;
        self.expect_kind(&TokKind::Colon, "`:`")?;
        let mut insts = Vec::new();
        loop {
            match self.peek_kind() {
                Some(TokKind::Ident(s))
                    if matches!(
                        s.as_str(),
                        "goto" | "branch" | "return" | "trap" | "unreachable"
                    ) =>
                {
                    let term = self.parse_term()?;
                    return Ok(BasicBlock { id, insts, term });
                }
                _ => {
                    insts.push(self.parse_inst()?);
                }
            }
        }
    }

    fn parse_inst(&mut self) -> Result<MirInst, ParseMirError> {
        let (dest, ty) = if matches!(self.peek_kind(), Some(TokKind::Value(_))) {
            let v = self.expect_value()?;
            self.expect_kind(&TokKind::Colon, "`:`")?;
            let t = self.parse_type()?;
            self.expect_kind(&TokKind::Eq, "`=`")?;
            (Some(v), t)
        } else {
            (None, MirType::Unit)
        };

        let op_name = self.expect_ident()?;
        let op = match op_name.as_str() {
            "const" => {
                let kind = self.expect_ident()?;
                let cv = match kind.as_str() {
                    "unit" => ConstVal::Unit,
                    "true" => ConstVal::Bool(true),
                    "false" => ConstVal::Bool(false),
                    "int" => match self.bump() {
                        Some(Tok {
                            kind: TokKind::Int(v),
                            ..
                        }) => ConstVal::Int(v),
                        other => return Err(self.err(format!("expected int, found {other:?}"))),
                    },
                    "uint" => match self.bump() {
                        Some(Tok {
                            kind: TokKind::Int(v),
                            ..
                        }) if v >= 0 => ConstVal::UInt(v as u128),
                        Some(Tok {
                            kind: TokKind::UInt(v),
                            ..
                        }) => ConstVal::UInt(v),
                        other => return Err(self.err(format!("expected uint, found {other:?}"))),
                    },
                    "float" => match self.bump() {
                        Some(Tok {
                            kind: TokKind::Float(v),
                            ..
                        }) => ConstVal::Float(v),
                        Some(Tok {
                            kind: TokKind::Int(v),
                            ..
                        }) => ConstVal::Float(v as f64),
                        Some(Tok {
                            kind: TokKind::Ident(ref s),
                            ..
                        }) if s == "inf" => ConstVal::Float(f64::INFINITY),
                        Some(Tok {
                            kind: TokKind::Ident(ref s),
                            ..
                        }) if s == "nan" => ConstVal::Float(f64::NAN),
                        other => return Err(self.err(format!("expected float, found {other:?}"))),
                    },
                    "char" => match self.bump() {
                        Some(Tok {
                            kind: TokKind::Char(c),
                            ..
                        }) => ConstVal::Char(c),
                        other => return Err(self.err(format!("expected char, found {other:?}"))),
                    },
                    "str" => ConstVal::Str(self.expect_str()?),
                    other => return Err(self.err(format!("unknown const kind `{other}`"))),
                };
                MirOp::Const(cv)
            }
            "copy" => MirOp::Copy(self.expect_value()?),
            "phi" => {
                self.expect_kind(&TokKind::LBracket, "`[`")?;
                let mut entries = Vec::new();
                while !matches!(self.peek_kind(), Some(TokKind::RBracket) | None) {
                    let bb = self.expect_block_id()?;
                    self.expect_kind(&TokKind::Colon, "`:`")?;
                    let v = self.expect_value()?;
                    entries.push((bb, v));
                    if matches!(self.peek_kind(), Some(TokKind::Comma)) {
                        self.bump();
                    } else {
                        break;
                    }
                }
                self.expect_kind(&TokKind::RBracket, "`]`")?;
                MirOp::Phi(entries)
            }
            "select" => {
                let cond = self.expect_value()?;
                self.expect_kind(&TokKind::Comma, "`,`")?;
                let then_val = self.expect_value()?;
                self.expect_kind(&TokKind::Comma, "`,`")?;
                let else_val = self.expect_value()?;
                MirOp::Select {
                    cond,
                    then_val,
                    else_val,
                }
            }
            "binop" => {
                let bname = self.expect_ident()?;
                let op = MirBinOp::parse_str(&bname)
                    .ok_or_else(|| self.err(format!("unknown binop `{bname}`")))?;
                let lhs = self.expect_value()?;
                self.expect_kind(&TokKind::Comma, "`,`")?;
                let rhs = self.expect_value()?;
                MirOp::BinOp { op, lhs, rhs }
            }
            "unop" => {
                let uname = self.expect_ident()?;
                let op = MirUnOp::parse_str(&uname)
                    .ok_or_else(|| self.err(format!("unknown unop `{uname}`")))?;
                let operand = self.expect_value()?;
                MirOp::UnOp { op, operand }
            }
            "cast" => {
                let value = self.expect_value()?;
                self.expect_kw("to")?;
                let target = self.parse_type()?;
                MirOp::Cast { value, target }
            }
            "slot_alloc" => MirOp::SlotAlloc {
                elem_ty: self.parse_type()?,
            },
            "load" => MirOp::Load {
                ptr: self.expect_value()?,
            },
            "store" => {
                let ptr = self.expect_value()?;
                self.expect_kind(&TokKind::Comma, "`,`")?;
                let value = self.expect_value()?;
                MirOp::Store { ptr, value }
            }
            "make_agg" => {
                let k = self.expect_ident()?;
                let kind = match k.as_str() {
                    "tuple" => AggregateKind::Tuple,
                    "array" => AggregateKind::Array,
                    "struct" => AggregateKind::Struct(self.expect_ident()?),
                    other => return Err(self.err(format!("unknown aggregate kind `{other}`"))),
                };
                let elems = self.parse_value_list()?;
                MirOp::MakeAggregate { kind, elems }
            }
            "field_get" => {
                let base = self.expect_value()?;
                self.expect_kind(&TokKind::Comma, "`,`")?;
                let field = self.expect_str()?;
                MirOp::FieldGet { base, field }
            }
            "field_addr" => {
                let base = self.expect_value()?;
                self.expect_kind(&TokKind::Comma, "`,`")?;
                let field = self.expect_str()?;
                MirOp::FieldAddr { base, field }
            }
            "index_get" => {
                let base = self.expect_value()?;
                self.expect_kind(&TokKind::Comma, "`,`")?;
                let index = self.expect_value()?;
                let checked = self.parse_checked_tag()?;
                MirOp::IndexGet {
                    base,
                    index,
                    checked,
                }
            }
            "index_set" => {
                let base = self.expect_value()?;
                self.expect_kind(&TokKind::Comma, "`,`")?;
                let index = self.expect_value()?;
                self.expect_kind(&TokKind::Comma, "`,`")?;
                let value = self.expect_value()?;
                let checked = self.parse_checked_tag()?;
                MirOp::IndexSet {
                    base,
                    index,
                    value,
                    checked,
                }
            }
            "index_addr" => {
                let base = self.expect_value()?;
                self.expect_kind(&TokKind::Comma, "`,`")?;
                let index = self.expect_value()?;
                let checked = self.parse_checked_tag()?;
                MirOp::IndexAddr {
                    base,
                    index,
                    checked,
                }
            }
            "slice_view" => {
                let base = self.expect_value()?;
                let tag = self.expect_ident()?;
                let is_mut = match tag.as_str() {
                    "mut" => true,
                    "imm" => false,
                    other => {
                        return Err(self.err(format!(
                            "expected `mut` or `imm` in slice_view, found `{other}`"
                        )))
                    }
                };
                MirOp::SliceView { base, is_mut }
            }
            "region_enter" => {
                let region = self.expect_region_id()?;
                let name = self.expect_str()?;
                MirOp::RegionEnter { region, name }
            }
            "region_exit" => MirOp::RegionExit {
                region: self.expect_region_id()?,
            },
            "region_alloc" => {
                let region = if self.eat_kw("none") {
                    None
                } else {
                    Some(self.expect_region_id()?)
                };
                let elem_ty = self.parse_type()?;
                self.expect_kind(&TokKind::Comma, "`,`")?;
                let count = self.expect_value()?;
                let init = if matches!(self.peek_kind(), Some(TokKind::Comma)) {
                    self.bump();
                    self.expect_kw("init")?;
                    Some(self.expect_value()?)
                } else {
                    None
                };
                MirOp::RegionAlloc {
                    region,
                    elem_ty,
                    count,
                    init,
                }
            }
            "call" => {
                let callee = self.expect_ident()?;
                let args = self.parse_value_list()?;
                let in_region = if self.eat_kw("in") {
                    Some(self.expect_region_id()?)
                } else {
                    None
                };
                MirOp::Call {
                    callee,
                    args,
                    in_region,
                }
            }
            "intrinsic" => {
                let name = self.expect_str()?;
                let args = self.parse_value_list()?;
                MirOp::Intrinsic { name, args }
            }
            "assert" => {
                let kname = self.expect_ident()?;
                let kind = AssertKind::parse_str(&kname)
                    .ok_or_else(|| self.err(format!("unknown assert kind `{kname}`")))?;
                let cond = self.expect_value()?;
                MirOp::Assert { cond, kind }
            }
            "assume_fact" => {
                let value = self.expect_value()?;
                let fact = self.parse_interval_fact()?;
                MirOp::AssumeFact { value, fact }
            }
            "par_for" => {
                let start = self.expect_value()?;
                let inclusive = match self.bump() {
                    Some(Tok {
                        kind: TokKind::DotDot,
                        ..
                    }) => false,
                    Some(Tok {
                        kind: TokKind::DotDotEq,
                        ..
                    }) => true,
                    other => return Err(self.err(format!("expected `..` or `..=`, found {other:?}"))),
                };
                let end = self.expect_value()?;
                let tile = if self.eat_kw("tile") {
                    match self.bump() {
                        Some(Tok {
                            kind: TokKind::Int(v),
                            ..
                        }) if v >= 0 => Some(v as u64),
                        other => return Err(self.err(format!("expected tile int, found {other:?}"))),
                    }
                } else {
                    None
                };
                let body_func = self.expect_ident()?;
                let captures = self.parse_value_list()?;
                MirOp::ParFor {
                    start,
                    end,
                    inclusive,
                    tile,
                    body_func,
                    captures,
                }
            }
            "drop" => MirOp::Drop {
                value: self.expect_value()?,
                path: self.parse_path(),
            },
            "mark" => {
                let name = self.expect_ident()?;
                let kind = MarkKind::parse_str(&name)
                    .ok_or_else(|| self.err(format!("unknown mark `{name}`")))?;
                MirOp::Mark {
                    kind,
                    value: self.expect_value()?,
                    path: self.parse_path(),
                }
            }
            other => return Err(self.err(format!("unknown MIR opcode `{other}`"))),
        };

        let fact = if matches!(self.peek_kind(), Some(TokKind::LBracket)) {
            Some(self.parse_interval_fact()?)
        } else {
            None
        };

        let loc = if matches!(self.peek_kind(), Some(TokKind::At)) {
            Some(self.parse_source_loc()?)
        } else {
            None
        };

        Ok(MirInst {
            dest,
            ty,
            op,
            fact,
            loc,
        })
    }

    fn parse_source_loc(&mut self) -> Result<MirLoc, ParseMirError> {
        self.expect_kind(&TokKind::At, "`@`")?;
        let line = match self.bump() {
            Some(Tok {
                kind: TokKind::Int(v),
                ..
            }) if v >= 0 && v <= u32::MAX as i128 => v as u32,
            other => return Err(self.err(format!("expected source line number, found {other:?}"))),
        };
        self.expect_kind(&TokKind::Colon, "`:`")?;
        let col_tok = self.bump();
        let (col, col_line) = match col_tok {
            Some(Tok {
                kind: TokKind::Int(v),
                line: tline,
                ..
            }) if v >= 0 && v <= u32::MAX as i128 => (v as u32, tline),
            other => {
                return Err(self.err(format!("expected source column number, found {other:?}")))
            }
        };
        // Optional trailing name on the same line as `@line:col`, consumed only when it is the
        // final token on that line (or followed by `}` / EOF) so single-line MIR like
        // `@1:1 return %0` and multi-line MIR with keyword-named variables both parse cleanly.
        let name = match self.peek() {
            Some(Tok {
                kind: TokKind::Ident(s),
                line: nline,
                ..
            }) if *nline == col_line => {
                let s = s.clone();
                match self.toks.get(self.pos + 1) {
                    None
                    | Some(Tok {
                        kind: TokKind::RBrace,
                        ..
                    }) => {
                        self.bump();
                        Some(s)
                    }
                    Some(Tok { line: after_line, .. }) if *after_line != col_line => {
                        self.bump();
                        Some(s)
                    }
                    Some(Tok {
                        kind: TokKind::Path(rest),
                        line: pline,
                        ..
                    }) if *pline == col_line
                        && self.toks.get(self.pos + 2).is_none_or(|t| {
                            t.line != col_line || matches!(t.kind, TokKind::RBrace)
                        }) =>
                    {
                        let rest = rest.clone();
                        self.bump();
                        self.bump();
                        Some(format!("{s}.{rest}"))
                    }
                    _ => None,
                }
            }
            _ => None,
        };
        Ok(MirLoc { line, col, name })
    }

    fn parse_checked_tag(&mut self) -> Result<bool, ParseMirError> {
        let tag = self.expect_ident()?;
        match tag.as_str() {
            "checked" => Ok(true),
            "unchecked" => Ok(false),
            other => Err(self.err(format!(
                "expected `checked` or `unchecked`, found `{other}`"
            ))),
        }
    }

    fn parse_value_list(&mut self) -> Result<Vec<ValueId>, ParseMirError> {
        self.expect_kind(&TokKind::LParen, "`(`")?;
        let mut vals = Vec::new();
        while !matches!(self.peek_kind(), Some(TokKind::RParen) | None) {
            vals.push(self.expect_value()?);
            if matches!(self.peek_kind(), Some(TokKind::Comma)) {
                self.bump();
            } else {
                break;
            }
        }
        self.expect_kind(&TokKind::RParen, "`)`")?;
        Ok(vals)
    }

    fn parse_term(&mut self) -> Result<MirTerm, ParseMirError> {
        let kw = self.expect_ident()?;
        match kw.as_str() {
            "goto" => Ok(MirTerm::Goto {
                target: self.expect_block_id()?,
            }),
            "branch" => {
                let cond = self.expect_value()?;
                self.expect_kind(&TokKind::Comma, "`,`")?;
                let then_bb = self.expect_block_id()?;
                self.expect_kind(&TokKind::Comma, "`,`")?;
                let else_bb = self.expect_block_id()?;
                Ok(MirTerm::Branch {
                    cond,
                    then_bb,
                    else_bb,
                })
            }
            "return" => {
                if matches!(self.peek_kind(), Some(TokKind::Value(_))) {
                    Ok(MirTerm::Return(Some(self.expect_value()?)))
                } else {
                    Ok(MirTerm::Return(None))
                }
            }
            "trap" => Ok(MirTerm::Trap {
                message: self.expect_str()?,
            }),
            "unreachable" => Ok(MirTerm::Unreachable),
            other => Err(self.err(format!("unknown terminator `{other}`"))),
        }
    }

    fn parse_interval_fact(&mut self) -> Result<IntervalFact, ParseMirError> {
        self.expect_kind(&TokKind::LBracket, "`[`")?;
        let min = self.parse_interval_bound()?;
        self.expect_kind(&TokKind::DotDotEq, "`..=`")?;
        let max = self.parse_interval_bound()?;
        self.expect_kind(&TokKind::RBracket, "`]`")?;
        Ok(IntervalFact { min, max })
    }

    fn parse_interval_bound(&mut self) -> Result<Option<i128>, ParseMirError> {
        match self.bump() {
            Some(Tok {
                kind: TokKind::Int(v),
                ..
            }) => Ok(Some(v)),
            Some(Tok {
                kind: TokKind::Ident(ref s),
                ..
            }) if s == "_" => Ok(None),
            other => Err(self.err(format!("expected integer or `_` bound, found {other:?}"))),
        }
    }

    fn parse_type(&mut self) -> Result<MirType, ParseMirError> {
        match self.peek_kind() {
            Some(TokKind::Bang) => {
                self.bump();
                Ok(MirType::Never)
            }
            Some(TokKind::Star) => {
                self.bump();
                let is_mut = self.eat_kw("mut");
                let elem = self.parse_type()?;
                Ok(MirType::ptr(is_mut, elem))
            }
            Some(TokKind::Amp) => {
                self.bump();
                let is_mut = self.eat_kw("mut");
                self.expect_kind(&TokKind::LBracket, "`[`")?;
                let elem = self.parse_type()?;
                self.expect_kind(&TokKind::RBracket, "`]`")?;
                Ok(MirType::slice(is_mut, elem))
            }
            Some(TokKind::LBracket) => {
                self.bump();
                let elem = self.parse_type()?;
                self.expect_kind(&TokKind::Semi, "`;`")?;
                let len = match self.bump() {
                    Some(Tok {
                        kind: TokKind::Int(v),
                        ..
                    }) if v >= 0 => v as u64,
                    other => return Err(self.err(format!("expected array len, found {other:?}"))),
                };
                self.expect_kind(&TokKind::RBracket, "`]`")?;
                Ok(MirType::Array {
                    elem: Box::new(elem),
                    len,
                })
            }
            Some(TokKind::LParen) => {
                self.bump();
                if matches!(self.peek_kind(), Some(TokKind::RParen)) {
                    self.bump();
                    return Ok(MirType::Unit);
                }
                let mut elems = Vec::new();
                while !matches!(self.peek_kind(), Some(TokKind::RParen) | None) {
                    elems.push(self.parse_type()?);
                    if matches!(self.peek_kind(), Some(TokKind::Comma)) {
                        self.bump();
                    } else {
                        break;
                    }
                }
                self.expect_kind(&TokKind::RParen, "`)`")?;
                Ok(MirType::Tuple(elems))
            }
            Some(TokKind::Ident(_)) => {
                let ident = self.expect_ident()?;
                match ident.as_str() {
                    "bool" => Ok(MirType::Bool),
                    "char" => Ok(MirType::Char),
                    "str" => Ok(MirType::Str),
                    "struct" => Ok(MirType::Struct(self.expect_ident()?)),
                    "tensor" => {
                        self.expect_kind(&TokKind::LAngle, "`<`")?;
                        let elem = self.parse_type()?;
                        self.expect_kind(&TokKind::Comma, "`,`")?;
                        let rank = match self.bump() {
                            Some(Tok {
                                kind: TokKind::Int(v),
                                ..
                            }) if v >= 0 => v as usize,
                            other => {
                                return Err(
                                    self.err(format!("expected tensor rank, found {other:?}"))
                                )
                            }
                        };
                        self.expect_kind(&TokKind::RAngle, "`>`")?;
                        Ok(MirType::Tensor {
                            elem: Box::new(elem),
                            rank,
                        })
                    }
                    s if s.starts_with('i') => {
                        let bits: u16 = s[1..]
                            .parse()
                            .map_err(|_| self.err(format!("unknown type `{s}`")))?;
                        Ok(MirType::Int(bits))
                    }
                    s if s.starts_with('u') => {
                        let bits: u16 = s[1..]
                            .parse()
                            .map_err(|_| self.err(format!("unknown type `{s}`")))?;
                        Ok(MirType::UInt(bits))
                    }
                    s if s.starts_with('f') => {
                        let bits: u16 = s[1..]
                            .parse()
                            .map_err(|_| self.err(format!("unknown type `{s}`")))?;
                        Ok(MirType::Float(bits))
                    }
                    other => Err(self.err(format!("unknown MIR type `{other}`"))),
                }
            }
            other => Err(self.err(format!("expected MIR type, found {other:?}"))),
        }
    }
}

/// Parse deterministic MIR text produced by [`format_mir`] back into a [`MirModule`].
pub fn parse_mir(input: &str) -> Result<MirModule, ParseMirError> {
    let toks = Lexer::new(input).lex_all()?;
    let mut parser = Parser::new(toks);
    parser.parse_module()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify::verify_mir;

    #[test]
    fn round_trip_all_26_opcodes_and_terminators() {
        let mut module = MirModule::new("roundtrip_all_ops");
        module.structs.push(MirStruct {
            name: "Pair".to_string(),
            fields: vec![
                ("a".to_string(), MirType::Int(64)),
                ("b".to_string(), MirType::Float(64)),
            ],
        });
        module.externs.push(MirExtern {
            name: "ext_sink".to_string(),
            params: vec![MirType::Int(64)],
            ret_type: MirType::Unit,
        });

        // Helper body for ParFor
        module.funcs.push(MirFunc {
            name: "par_worker".to_string(),
            attrs: vec![MirAttr::Tile, MirAttr::Local],
            params: vec![
                MirParam {
                    id: ValueId(0),
                    name: "i".to_string(),
                    ty: MirType::UInt(64),
                    mode: ParamMode::Let,
                    fact: Some(IntervalFact::at_least(0)),
                },
                MirParam {
                    id: ValueId(1),
                    name: "buf".to_string(),
                    ty: MirType::slice(true, MirType::UInt(8)),
                    mode: ParamMode::InOut,
                    fact: None,
                },
            ],
            ret_type: MirType::Unit,
            contracts: vec![],
            blocks: vec![BasicBlock {
                id: BlockId(0),
                insts: vec![
                    MirInst {
                        dest: Some(ValueId(2)),
                        ty: MirType::UInt(8),
                        op: MirOp::Const(ConstVal::UInt(7)),
                        fact: Some(IntervalFact::exact(7)),
                        loc: None,
                    },
                    MirInst {
                        dest: None,
                        ty: MirType::Unit,
                        op: MirOp::IndexSet {
                            base: ValueId(1),
                            index: ValueId(0),
                            value: ValueId(2),
                            checked: false,
                        },
                        fact: None,
                        loc: None,
                    },
                ],
                term: MirTerm::Return(None),
            }],
        });

        // Main function exercising all remaining opcodes, attributes, contracts, and terminators.
        module.funcs.push(MirFunc {
            name: "exercise_all".to_string(),
            attrs: vec![
                MirAttr::Gpu,
                MirAttr::Sme2,
                MirAttr::AsmKernel,
                MirAttr::ConstantTime,
                MirAttr::Diff,
            ],
            params: vec![
                MirParam {
                    id: ValueId(0),
                    name: "n".to_string(),
                    ty: MirType::UInt(64),
                    mode: ParamMode::Let,
                    fact: Some(IntervalFact::range(1, 1024)),
                },
                MirParam {
                    id: ValueId(1),
                    name: "out_slot".to_string(),
                    ty: MirType::ptr(true, MirType::Struct("Pair".to_string())),
                    mode: ParamMode::InOut,
                    fact: None,
                },
            ],
            ret_type: MirType::Int(64),
            contracts: vec![
                MirContract {
                    kind: MirContractKind::Requires,
                    target: Some(ValueId(0)),
                    fact: Some(IntervalFact::range(1, 1024)),
                    desc: "n in 1..=1024".to_string(),
                },
                MirContract {
                    kind: MirContractKind::Ensures,
                    target: None,
                    fact: Some(IntervalFact::at_least(0)),
                    desc: "non-negative result".to_string(),
                },
            ],
            blocks: vec![
                BasicBlock {
                    id: BlockId(0),
                    insts: vec![
                        MirInst {
                            dest: Some(ValueId(2)),
                            ty: MirType::Int(64),
                            op: MirOp::Const(ConstVal::Int(-5)),
                            fact: Some(IntervalFact::exact(-5)),
                            loc: None,
                        },
                        MirInst {
                            dest: Some(ValueId(3)),
                            ty: MirType::Int(64),
                            op: MirOp::UnOp {
                                op: MirUnOp::Neg,
                                operand: ValueId(2),
                            },
                            fact: None,
                            loc: None,
                        },
                        MirInst {
                            dest: Some(ValueId(4)),
                            ty: MirType::Int(64),
                            op: MirOp::Copy(ValueId(3)),
                            fact: None,
                            loc: None,
                        },
                        MirInst {
                            dest: Some(ValueId(5)),
                            ty: MirType::Bool,
                            op: MirOp::BinOp {
                                op: MirBinOp::Gt,
                                lhs: ValueId(4),
                                rhs: ValueId(2),
                            },
                            fact: None,
                            loc: None,
                        },
                        MirInst {
                            dest: None,
                            ty: MirType::Unit,
                            op: MirOp::Assert {
                                cond: ValueId(5),
                                kind: AssertKind::Requires,
                            },
                            fact: None,
                            loc: None,
                        },
                        MirInst {
                            dest: None,
                            ty: MirType::Unit,
                            op: MirOp::AssumeFact {
                                value: ValueId(0),
                                fact: IntervalFact::range(1, 1024),
                            },
                            fact: None,
                            loc: None,
                        },
                        MirInst {
                            dest: Some(ValueId(6)),
                            ty: MirType::Int(64),
                            op: MirOp::Select {
                                cond: ValueId(5),
                                then_val: ValueId(3),
                                else_val: ValueId(2),
                            },
                            fact: None,
                            loc: None,
                        },
                        MirInst {
                            dest: Some(ValueId(7)),
                            ty: MirType::Float(64),
                            op: MirOp::Cast {
                                value: ValueId(6),
                                target: MirType::Float(64),
                            },
                            fact: None,
                            loc: None,
                        },
                        MirInst {
                            dest: Some(ValueId(8)),
                            ty: MirType::Struct("Pair".to_string()),
                            op: MirOp::MakeAggregate {
                                kind: AggregateKind::Struct("Pair".to_string()),
                                elems: vec![ValueId(6), ValueId(7)],
                            },
                            fact: None,
                            loc: None,
                        },
                        MirInst {
                            dest: Some(ValueId(9)),
                            ty: MirType::Int(64),
                            op: MirOp::FieldGet {
                                base: ValueId(8),
                                field: "a".to_string(),
                            },
                            fact: None,
                            loc: None,
                        },
                        MirInst {
                            dest: Some(ValueId(10)),
                            ty: MirType::ptr(true, MirType::Int(64)),
                            op: MirOp::FieldAddr {
                                base: ValueId(1),
                                field: "a".to_string(),
                            },
                            fact: None,
                            loc: None,
                        },
                        MirInst {
                            dest: None,
                            ty: MirType::Unit,
                            op: MirOp::Store {
                                ptr: ValueId(10),
                                value: ValueId(9),
                            },
                            fact: None,
                            loc: None,
                        },
                        MirInst {
                            dest: Some(ValueId(11)),
                            ty: MirType::ptr(true, MirType::Int(64)),
                            op: MirOp::SlotAlloc {
                                elem_ty: MirType::Int(64),
                            },
                            fact: None,
                            loc: None,
                        },
                        MirInst {
                            dest: None,
                            ty: MirType::Unit,
                            op: MirOp::Store {
                                ptr: ValueId(11),
                                value: ValueId(9),
                            },
                            fact: None,
                            loc: None,
                        },
                        MirInst {
                            dest: Some(ValueId(12)),
                            ty: MirType::Int(64),
                            op: MirOp::Load { ptr: ValueId(11) },
                            fact: None,
                            loc: None,
                        },
                        MirInst {
                            dest: None,
                            ty: MirType::Unit,
                            op: MirOp::RegionEnter {
                                region: RegionId(1),
                                name: "arena".to_string(),
                            },
                            fact: None,
                            loc: None,
                        },
                        MirInst {
                            dest: Some(ValueId(13)),
                            ty: MirType::UInt(8),
                            op: MirOp::Const(ConstVal::UInt(0)),
                            fact: None,
                            loc: None,
                        },
                        MirInst {
                            dest: Some(ValueId(14)),
                            ty: MirType::Tensor {
                                elem: Box::new(MirType::UInt(8)),
                                rank: 1,
                            },
                            op: MirOp::RegionAlloc {
                                region: Some(RegionId(1)),
                                elem_ty: MirType::UInt(8),
                                count: ValueId(0),
                                init: Some(ValueId(13)),
                            },
                            fact: None,
                            loc: None,
                        },
                        MirInst {
                            dest: Some(ValueId(15)),
                            ty: MirType::slice(true, MirType::UInt(8)),
                            op: MirOp::SliceView {
                                base: ValueId(14),
                                is_mut: true,
                            },
                            fact: None,
                            loc: None,
                        },
                        MirInst {
                            dest: Some(ValueId(16)),
                            ty: MirType::UInt(64),
                            op: MirOp::Const(ConstVal::UInt(0)),
                            fact: None,
                            loc: None,
                        },
                        MirInst {
                            dest: None,
                            ty: MirType::Unit,
                            op: MirOp::ParFor {
                                start: ValueId(16),
                                end: ValueId(0),
                                inclusive: false,
                                tile: Some(64),
                                body_func: "par_worker".to_string(),
                                captures: vec![ValueId(15)],
                            },
                            fact: None,
                            loc: None,
                        },
                        MirInst {
                            dest: Some(ValueId(17)),
                            ty: MirType::UInt(8),
                            op: MirOp::IndexGet {
                                base: ValueId(15),
                                index: ValueId(16),
                                checked: true,
                            },
                            fact: None,
                            loc: None,
                        },
                        MirInst {
                            dest: Some(ValueId(18)),
                            ty: MirType::ptr(true, MirType::UInt(8)),
                            op: MirOp::IndexAddr {
                                base: ValueId(15),
                                index: ValueId(16),
                                checked: true,
                            },
                            fact: None,
                            loc: None,
                        },
                        MirInst {
                            dest: Some(ValueId(19)),
                            ty: MirType::UInt(32),
                            op: MirOp::Intrinsic {
                                name: "crc32b".to_string(),
                                args: vec![ValueId(17)],
                            },
                            fact: None,
                            loc: None,
                        },
                        MirInst {
                            dest: None,
                            ty: MirType::Unit,
                            op: MirOp::Call {
                                callee: "ext_sink".to_string(),
                                args: vec![ValueId(12)],
                                in_region: Some(RegionId(1)),
                            },
                            fact: None,
                            loc: None,
                        },
                        MirInst {
                            dest: None,
                            ty: MirType::Unit,
                            op: MirOp::Drop { value: ValueId(14), path: vec!["inner".into(), "0".into()] },
                            fact: None,
                            loc: None,
                        },
                        MirInst {
                            dest: None,
                            ty: MirType::Unit,
                            op: MirOp::RegionExit {
                                region: RegionId(1),
                            },
                            fact: None,
                            loc: None,
                        },
                    ],
                    term: MirTerm::Branch {
                        cond: ValueId(5),
                        then_bb: BlockId(1),
                        else_bb: BlockId(2),
                    },
                },
                BasicBlock {
                    id: BlockId(1),
                    insts: vec![MirInst {
                        dest: Some(ValueId(20)),
                        ty: MirType::Int(64),
                        op: MirOp::Cast {
                            value: ValueId(19),
                            target: MirType::Int(64),
                        },
                        fact: None,
                        loc: None,
                    }],
                    term: MirTerm::Goto { target: BlockId(3) },
                },
                BasicBlock {
                    id: BlockId(2),
                    insts: vec![MirInst {
                        dest: Some(ValueId(21)),
                        ty: MirType::Int(64),
                        op: MirOp::Copy(ValueId(12)),
                        fact: None,
                        loc: None,
                    }],
                    term: MirTerm::Goto { target: BlockId(3) },
                },
                BasicBlock {
                    id: BlockId(3),
                    insts: vec![MirInst {
                        dest: Some(ValueId(22)),
                        ty: MirType::Int(64),
                        op: MirOp::Phi(vec![(BlockId(1), ValueId(20)), (BlockId(2), ValueId(21))]),
                        fact: None,
                        loc: None,
                    }],
                    term: MirTerm::Return(Some(ValueId(22))),
                },
            ],
        });

        verify_mir(&module).expect("hand-built module must verify");
        let text = format_mir(&module);
        assert!(text.is_ascii(), "formatted MIR must be pure ASCII");
        let parsed = parse_mir(&text).expect("must parse formatted MIR");
        assert_eq!(parsed, module, "exact AST round-trip failed");
        let text2 = format_mir(&parsed);
        assert_eq!(text2, text, "canonical re-format must be byte-identical");
        verify_mir(&parsed).expect("parsed module must verify");
    }

    #[test]
    fn parser_rejects_malformed_text() {
        assert!(parse_mir("not_a_module").is_err());
        assert!(parse_mir("mir_module \"x\" { fn f() -> i64 { bb0: bogus_op return } }").is_err());
    }

    #[test]
    fn round_trip_source_loc_with_and_without_name_and_legacy() {
        let with_loc = r#"mir_module "loc" {
  fn f(let %0 "x": i64) -> i64
  {
    bb0:
      %1: i64 = const int 2 [2..=2] @4:10 two
      %2: i64 = binop add %0, %1 @4:5
      %3: i64 = copy %2 @5:3 store
      return %3
  }
}
"#;
        let parsed = parse_mir(with_loc).expect("parse with @line:col");
        let insts = &parsed.funcs[0].blocks[0].insts;
        assert_eq!(
            insts[0].loc,
            Some(MirLoc { line: 4, col: 10, name: Some("two".into()) })
        );
        assert_eq!(
            insts[1].loc,
            Some(MirLoc { line: 4, col: 5, name: None })
        );
        assert_eq!(
            insts[2].loc,
            Some(MirLoc { line: 5, col: 3, name: Some("store".into()) })
        );
        let formatted = format_mir(&parsed);
        assert_eq!(formatted, with_loc, "formatted MIR with @loc must round-trip byte-for-byte");

        // Legacy text without @... still parses cleanly.
        let legacy = "mir_module \"old\" { fn f() -> i64 { bb0: %0: i64 = const int 1 return %0 } }";
        let old = parse_mir(legacy).expect("legacy MIR without @loc must parse");
        assert_eq!(old.funcs[0].blocks[0].insts[0].loc, None);

        // Single-line MIR with @line:col before terminator must not consume `return`.
        let one_line = "mir_module \"ol\" { fn f() -> i64 { bb0: %0: i64 = const int 1 @1:1 return %0 } }";
        let ol = parse_mir(one_line).expect("single-line MIR with @loc before return must parse");
        assert_eq!(ol.funcs[0].blocks[0].insts[0].loc, Some(MirLoc { line: 1, col: 1, name: None }));
        assert_eq!(ol.funcs[0].blocks[0].term, MirTerm::Return(Some(ValueId(0))));
    }
}
