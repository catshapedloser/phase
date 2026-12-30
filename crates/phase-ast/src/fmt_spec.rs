//! Format-string and format-specifier parsing shared across parser, HIR, and codegen.
//!
//! Supported specifiers:
//! - Default: `{expr}` or `{}`
//! - Integer bases and zero-padding: `:x`, `:X`, `:b`, `:o`, `:d`, `:0Nx`, `:0NX`, `:0Nb`, `:0No`, `:0Nd` (1 <= N <= 64)
//! - Fixed-point float precision: `:.N` or `:.Nf` (0 <= N <= 18)

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FormatKind {
    Default,
    Int {
        base: u8,
        upper: bool,
        zero_pad_width: u16,
    },
    FloatFixed {
        precision: u16,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormatSpec {
    pub kind: FormatKind,
    pub raw: String,
}

impl FormatSpec {
    pub fn default_spec() -> Self {
        Self {
            kind: FormatKind::Default,
            raw: String::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RawFmtSegment {
    Literal(String),
    Expr {
        expr_src: String,
        spec: FormatSpec,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TemplatePart {
    Literal(String),
    Slot(FormatSpec),
}

fn invalid_spec_err(raw: &str) -> String {
    format!(
        "invalid format specifier `:{raw}`; expected one of `:x`, `:X`, `:b`, `:o`, `:d`, `:0Nd`, `:0Nx`, `:0NX`, `:0Nb`, `:0No`, or `:.N`"
    )
}

/// Parse the text after `:` in a format placeholder `{expr:spec}` or `{:spec}`.
pub fn parse_format_spec(raw: &str) -> Result<FormatSpec, String> {
    if raw.is_empty() {
        return Ok(FormatSpec::default_spec());
    }

    // Float fixed precision: `.N` or `.Nf`
    if let Some(rest) = raw.strip_prefix('.') {
        let digits = rest.strip_suffix('f').unwrap_or(rest);
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(invalid_spec_err(raw));
        }
        let prec: u16 = digits.parse().map_err(|_| invalid_spec_err(raw))?;
        if prec > 18 {
            return Err(format!(
                "format precision `:{raw}` exceeds maximum supported precision of 18"
            ));
        }
        return Ok(FormatSpec {
            kind: FormatKind::FloatFixed { precision: prec },
            raw: raw.to_string(),
        });
    }

    // Bare integer radix specifiers: x, X, b, o, d
    if raw.len() == 1 {
        let b = raw.as_bytes()[0];
        if let Some((base, upper)) = radix_from_byte(b) {
            return Ok(FormatSpec {
                kind: FormatKind::Int {
                    base,
                    upper,
                    zero_pad_width: 0,
                },
                raw: raw.to_string(),
            });
        }
        return Err(invalid_spec_err(raw));
    }

    // Zero-padded integer specifiers: 0<width><ty> where width in 1..=64
    if let Some(rest) = raw.strip_prefix('0') {
        if rest.len() >= 2 {
            let bytes = rest.as_bytes();
            let last = bytes[bytes.len() - 1];
            let width_str = &rest[..rest.len() - 1];
            if let Some((base, upper)) = radix_from_byte(last) {
                if width_str.bytes().all(|b| b.is_ascii_digit())
                    && !width_str.starts_with('0')
                {
                    let width: u16 = width_str.parse().map_err(|_| invalid_spec_err(raw))?;
                    if (1..=64).contains(&width) {
                        return Ok(FormatSpec {
                            kind: FormatKind::Int {
                                base,
                                upper,
                                zero_pad_width: width,
                            },
                            raw: raw.to_string(),
                        });
                    }
                    return Err(format!(
                        "format width `:{raw}` must be between 1 and 64"
                    ));
                }
            }
        }
    }

    Err(invalid_spec_err(raw))
}

fn radix_from_byte(b: u8) -> Option<(u8, bool)> {
    match b {
        b'x' => Some((16, false)),
        b'X' => Some((16, true)),
        b'b' => Some((2, false)),
        b'o' => Some((8, false)),
        b'd' => Some((10, false)),
        _ => None,
    }
}

/// Split an interpolated format string like `"off={off:08x}  b={b:02x}"` into
/// literal chunks and `{expr[:spec]}` segments.
pub fn parse_interpolated_string(raw: &str) -> Result<Vec<RawFmtSegment>, String> {
    let bytes = raw.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut lit = String::new();
    let mut out = Vec::new();

    while i < len {
        match bytes[i] {
            b'{' => {
                if i + 1 < len && bytes[i + 1] == b'{' {
                    lit.push('{');
                    i += 2;
                    continue;
                }
                if !lit.is_empty() {
                    out.push(RawFmtSegment::Literal(std::mem::take(&mut lit)));
                }
                i += 1; // skip '{'
                let start = i;
                let mut depth_brace = 0usize;
                let mut depth_paren = 0usize;
                let mut depth_bracket = 0usize;
                let mut in_str: Option<u8> = None;
                let mut escaped = false;
                let mut end_idx = None;

                while i < len {
                    let c = bytes[i];
                    if let Some(q) = in_str {
                        if escaped {
                            escaped = false;
                        } else if c == b'\\' {
                            escaped = true;
                        } else if c == q {
                            in_str = None;
                        }
                        i += 1;
                        continue;
                    }
                    match c {
                        b'"' | b'\'' => {
                            in_str = Some(c);
                            i += 1;
                        }
                        b'(' => {
                            depth_paren += 1;
                            i += 1;
                        }
                        b')' => {
                            depth_paren = depth_paren.saturating_sub(1);
                            i += 1;
                        }
                        b'[' => {
                            depth_bracket += 1;
                            i += 1;
                        }
                        b']' => {
                            depth_bracket = depth_bracket.saturating_sub(1);
                            i += 1;
                        }
                        b'{' => {
                            depth_brace += 1;
                            i += 1;
                        }
                        b'}' => {
                            if depth_brace == 0 && depth_paren == 0 && depth_bracket == 0 {
                                end_idx = Some(i);
                                i += 1;
                                break;
                            }
                            depth_brace = depth_brace.saturating_sub(1);
                            i += 1;
                        }
                        _ => {
                            i += 1;
                        }
                    }
                }

                let Some(close) = end_idx else {
                    return Err(
                        "unclosed `{` in format string; use `{{` for a literal opening brace"
                            .to_string(),
                    );
                };

                let inner = &raw[start..close];
                let (expr_part, spec_part) = split_expr_and_spec(inner);
                let expr_src = expr_part.trim();
                if expr_src.is_empty() {
                    return Err("empty format expression inside `{}`".to_string());
                }
                let spec = parse_format_spec(spec_part)?;
                out.push(RawFmtSegment::Expr {
                    expr_src: expr_src.to_string(),
                    spec,
                });
            }
            b'}' => {
                if i + 1 < len && bytes[i + 1] == b'}' {
                    lit.push('}');
                    i += 2;
                    continue;
                }
                return Err(
                    "unmatched `}` in format string; use `}}` for a literal closing brace"
                        .to_string(),
                );
            }
            _ => {
                let ch = raw[i..].chars().next().expect("valid utf-8");
                lit.push(ch);
                i += ch.len_utf8();
            }
        }
    }

    if !lit.is_empty() {
        out.push(RawFmtSegment::Literal(lit));
    }
    Ok(out)
}

/// Find the top-level format-specifier separator `:` (not `::`) inside `{...}`.
fn split_expr_and_spec(inner: &str) -> (&str, &str) {
    let bytes = inner.as_bytes();
    let len = bytes.len();
    let mut depth_brace = 0usize;
    let mut depth_paren = 0usize;
    let mut depth_bracket = 0usize;
    let mut in_str: Option<u8> = None;
    let mut escaped = false;
    let mut split_at: Option<usize> = None;
    let mut i = 0usize;

    while i < len {
        let c = bytes[i];
        if let Some(q) = in_str {
            if escaped {
                escaped = false;
            } else if c == b'\\' {
                escaped = true;
            } else if c == q {
                in_str = None;
            }
            i += 1;
            continue;
        }
        match c {
            b'"' | b'\'' => {
                in_str = Some(c);
                i += 1;
            }
            b'(' => {
                depth_paren += 1;
                i += 1;
            }
            b')' => {
                depth_paren = depth_paren.saturating_sub(1);
                i += 1;
            }
            b'[' => {
                depth_bracket += 1;
                i += 1;
            }
            b']' => {
                depth_bracket = depth_bracket.saturating_sub(1);
                i += 1;
            }
            b'{' => {
                depth_brace += 1;
                i += 1;
            }
            b'}' => {
                depth_brace = depth_brace.saturating_sub(1);
                i += 1;
            }
            b':' if depth_brace == 0 && depth_paren == 0 && depth_bracket == 0 => {
                let prev_colon = i > 0 && bytes[i - 1] == b':';
                let next_colon = i + 1 < len && bytes[i + 1] == b':';
                if !prev_colon && !next_colon {
                    split_at = Some(i);
                }
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }

    match split_at {
        Some(idx) => (&inner[..idx], &inner[idx + 1..]),
        None => (inner, ""),
    }
}

/// Encode parsed interpolated segments into a positional format template (`{}` / `{:spec}`),
/// escaping literal braces as `{{` and `}}`.
pub fn encode_template(segments: &[RawFmtSegment]) -> String {
    let mut out = String::new();
    for seg in segments {
        match seg {
            RawFmtSegment::Literal(s) => {
                for ch in s.chars() {
                    match ch {
                        '{' => out.push_str("{{"),
                        '}' => out.push_str("}}"),
                        other => out.push(other),
                    }
                }
            }
            RawFmtSegment::Expr { spec, .. } => {
                if spec.raw.is_empty() {
                    out.push_str("{}");
                } else {
                    out.push_str("{:");
                    out.push_str(&spec.raw);
                    out.push('}');
                }
            }
        }
    }
    out
}

/// Parse a positional format template (`{}` / `{:spec}` with `{{` / `}}` escapes).
pub fn parse_template(template: &str) -> Result<Vec<TemplatePart>, String> {
    let bytes = template.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut lit = String::new();
    let mut out = Vec::new();

    while i < len {
        match bytes[i] {
            b'{' => {
                if i + 1 < len && bytes[i + 1] == b'{' {
                    lit.push('{');
                    i += 2;
                    continue;
                }
                if !lit.is_empty() {
                    out.push(TemplatePart::Literal(std::mem::take(&mut lit)));
                }
                i += 1;
                let start = i;
                while i < len && bytes[i] != b'}' {
                    i += 1;
                }
                if i >= len {
                    return Err(
                        "unclosed `{` in format string; use `{{` for a literal opening brace"
                            .to_string(),
                    );
                }
                let inner = &template[start..i];
                i += 1; // skip '}'
                let spec = if inner.is_empty() {
                    FormatSpec::default_spec()
                } else if let Some(spec_str) = inner.strip_prefix(':') {
                    parse_format_spec(spec_str)?
                } else {
                    return Err(format!(
                        "unexpected placeholder `{{{inner}}}` in format template"
                    ));
                };
                out.push(TemplatePart::Slot(spec));
            }
            b'}' => {
                if i + 1 < len && bytes[i + 1] == b'}' {
                    lit.push('}');
                    i += 2;
                    continue;
                }
                return Err(
                    "unmatched `}` in format string; use `}}` for a literal closing brace"
                        .to_string(),
                );
            }
            _ => {
                let ch = template[i..].chars().next().expect("valid utf-8");
                lit.push(ch);
                i += ch.len_utf8();
            }
        }
    }

    if !lit.is_empty() {
        out.push(TemplatePart::Literal(lit));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_int_and_float_specs() {
        assert_eq!(
            parse_format_spec("02x").unwrap().kind,
            FormatKind::Int {
                base: 16,
                upper: false,
                zero_pad_width: 2
            }
        );
        assert_eq!(
            parse_format_spec("08x").unwrap().kind,
            FormatKind::Int {
                base: 16,
                upper: false,
                zero_pad_width: 8
            }
        );
        assert_eq!(
            parse_format_spec("x").unwrap().kind,
            FormatKind::Int {
                base: 16,
                upper: false,
                zero_pad_width: 0
            }
        );
        assert_eq!(
            parse_format_spec("X").unwrap().kind,
            FormatKind::Int {
                base: 16,
                upper: true,
                zero_pad_width: 0
            }
        );
        assert_eq!(
            parse_format_spec("b").unwrap().kind,
            FormatKind::Int {
                base: 2,
                upper: false,
                zero_pad_width: 0
            }
        );
        assert_eq!(
            parse_format_spec("o").unwrap().kind,
            FormatKind::Int {
                base: 8,
                upper: false,
                zero_pad_width: 0
            }
        );
        assert_eq!(
            parse_format_spec("04d").unwrap().kind,
            FormatKind::Int {
                base: 10,
                upper: false,
                zero_pad_width: 4
            }
        );
        assert_eq!(
            parse_format_spec(".2").unwrap().kind,
            FormatKind::FloatFixed { precision: 2 }
        );
        assert_eq!(
            parse_format_spec(".4f").unwrap().kind,
            FormatKind::FloatFixed { precision: 4 }
        );
    }

    #[test]
    fn rejects_malformed_specs() {
        for bad in ["z", "0x", "00x", "-2x", ".f", "099x", "02z", "abc"] {
            assert!(parse_format_spec(bad).is_err(), "expected error for `{bad}`");
        }
    }

    #[test]
    fn roundtrips_interpolated_string() {
        let segs = parse_interpolated_string("off={off:08x}  b={arr[i]:02x} {{ok}}").unwrap();
        let tmpl = encode_template(&segs);
        assert_eq!(tmpl, "off={:08x}  b={:02x} {{ok}}");
        let parts = parse_template(&tmpl).unwrap();
        assert_eq!(parts.len(), 5);
    }
}
