use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub struct Span {
    pub file_id: u32,
    pub start: u32,
    pub end: u32,
    pub line: u32,
    pub col: u32,
}

impl Span {
    pub fn new(file_id: u32, start: u32, end: u32, line: u32, col: u32) -> Self {
        Self {
            file_id,
            start,
            end,
            line,
            col,
        }
    }

    pub fn merge(self, other: Span) -> Span {
        Span {
            file_id: self.file_id,
            start: self.start.min(other.start),
            end: self.end.max(other.end),
            line: self.line,
            col: self.col,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum TokenKind {
    Ident(String),
    IntLit {
        value: u128,
        suffix: Option<String>,
        raw: String,
    },
    FloatLit {
        value: f64,
        suffix: Option<String>,
        raw: String,
    },
    StrLit(String),
    CharLit(char),

    // Keywords (exact docs/GRAMMAR.md & grammar/phase.y set)
    KwTrue,
    KwFalse,
    KwMod,
    KwUse,
    KwPub,
    KwFn,
    KwLet,
    KwMut,
    KwStruct,
    KwSoa,
    KwTable,
    KwEnum,
    KwType,
    KwConst,
    KwExtern,
    KwIf,
    KwElse,
    KwMatch,
    KwFor,
    KwIn,
    KwWhile,
    KwPar,
    KwReduce,
    KwRegion,
    KwReturn,
    KwBreak,
    KwContinue,
    KwRequires,
    KwEnsures,
    KwInvariant,
    KwAssert,
    KwUnsafe,
    KwLin,
    KwAff,
    KwCopy,
    KwTensor,
    KwMps,
    KwQreg,
    KwQbit,
    KwQkernel,
    KwAlloc,
    KwContract,
    KwAs,

    // Multi-char operators & punctuation
    Arrow,      // ->
    FatArrow,   // =>
    DotDot,     // ..
    DotDotEq,   // ..=
    ColonColon, // ::
    PlusEq,     // +=
    MinusEq,    // -=
    StarEq,     // *=
    SlashEq,    // /=
    OrOr,       // ||
    AndAnd,     // &&
    EqEq,       // ==
    Neq,        // !=
    Le,         // <=
    Ge,         // >=
    LShift,     // <<
    RShift,     // >>

    // Single-char operators & punctuation
    LParen,     // (
    RParen,     // )
    LBrace,     // {
    RBrace,     // }
    LBracket,   // [
    RBracket,   // ]
    Comma,      // ,
    Colon,      // :
    Dot,        // .
    Semi,       // ; (explicit or auto-inserted)
    Hash,       // #
    At,         // @
    Underscore, // _
    Plus,       // +
    Minus,      // -
    Star,       // *
    Slash,      // /
    Percent,    // %
    Eq,         // =
    Bang,       // !
    Question,   // ?
    Lt,         // <
    Gt,         // >
    Amp,        // &
    Pipe,       // |
    Caret,      // ^
    AmpEq,      // &=
    LShiftEq,   // <<=
    PipeEq,     // |=
    CaretEq,    // ^=
    RShiftEq,   // >>=
    PercentEq,  // %=
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Token {
    pub kind: TokenKind,
    pub span: Span,
    pub lexeme: String,
    pub is_auto_semi: bool,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum LexError {
    #[error("unexpected character '{ch}' at {line}:{col}")]
    UnexpectedChar { ch: char, line: u32, col: u32, offset: u32 },
    #[error("unterminated string literal at {line}:{col}")]
    UnterminatedString { line: u32, col: u32, offset: u32 },
    #[error("unterminated character literal at {line}:{col}")]
    UnterminatedChar { line: u32, col: u32, offset: u32 },
    #[error("invalid character literal at {line}:{col}: {reason}")]
    InvalidCharLiteral {
        reason: String,
        line: u32,
        col: u32,
        offset: u32,
    },
    #[error("unterminated block comment at {line}:{col}")]
    UnterminatedBlockComment { line: u32, col: u32, offset: u32 },
    #[error("invalid escape sequence '\\{ch}' at {line}:{col}")]
    InvalidEscape { ch: char, line: u32, col: u32, offset: u32 },
    #[error("invalid numeric literal '{raw}' at {line}:{col}: {reason}")]
    InvalidNumber {
        raw: String,
        reason: String,
        line: u32,
        col: u32,
        offset: u32,
    },
}

// 256-entry ASCII character classification LUT
const WS_BIT: u8 = 1 << 0;
const IDENT_START_BIT: u8 = 1 << 1;
const IDENT_CONT_BIT: u8 = 1 << 2;
const DIGIT_BIT: u8 = 1 << 3;
const DEC_NUM_CONT_BIT: u8 = 1 << 4;
const HEX_NUM_CONT_BIT: u8 = 1 << 5;
const BIN_NUM_CONT_BIT: u8 = 1 << 6;
const OCT_NUM_CONT_BIT: u8 = 1 << 7;

const fn build_char_lut() -> [u8; 256] {
    let mut lut = [0u8; 256];
    lut[b' ' as usize] |= WS_BIT;
    lut[b'\t' as usize] |= WS_BIT;
    lut[b'\r' as usize] |= WS_BIT;
    lut[b'\n' as usize] |= WS_BIT;

    let mut b = b'a';
    while b <= b'z' {
        lut[b as usize] |= IDENT_START_BIT | IDENT_CONT_BIT;
        if b <= b'f' {
            lut[b as usize] |= HEX_NUM_CONT_BIT;
        }
        b += 1;
    }

    let mut b = b'A';
    while b <= b'Z' {
        lut[b as usize] |= IDENT_START_BIT | IDENT_CONT_BIT;
        if b <= b'F' {
            lut[b as usize] |= HEX_NUM_CONT_BIT;
        }
        b += 1;
    }

    let mut b = b'0';
    while b <= b'9' {
        lut[b as usize] |= IDENT_CONT_BIT | DIGIT_BIT | DEC_NUM_CONT_BIT | HEX_NUM_CONT_BIT;
        if b <= b'1' {
            lut[b as usize] |= BIN_NUM_CONT_BIT;
        }
        if b <= b'7' {
            lut[b as usize] |= OCT_NUM_CONT_BIT;
        }
        b += 1;
    }

    lut[b'_' as usize] |= IDENT_START_BIT
        | IDENT_CONT_BIT
        | DEC_NUM_CONT_BIT
        | HEX_NUM_CONT_BIT
        | BIN_NUM_CONT_BIT
        | OCT_NUM_CONT_BIT;

    lut
}

static CHAR_LUT: [u8; 256] = build_char_lut();

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AttrState {
    None,
    SawHash,
    SawAttrIdent,
    InAttrArgs { target_paren_depth: usize },
}

#[derive(Debug, Clone, Copy)]
struct LastTokenInfo {
    triggers_semi: bool,
    completes_attr: bool,
    span: Span,
}

#[inline(always)]
fn keyword_or_ident(word: &str) -> TokenKind {
    let bytes = word.as_bytes();
    match bytes.len() {
        1 => {
            if bytes[0] == b'_' {
                return TokenKind::Underscore;
            }
        }
        2 => match bytes {
            b"fn" => return TokenKind::KwFn,
            b"if" => return TokenKind::KwIf,
            b"in" => return TokenKind::KwIn,
            b"as" => return TokenKind::KwAs,
            _ => {}
        },
        3 => match bytes {
            b"let" => return TokenKind::KwLet,
            b"mut" => return TokenKind::KwMut,
            b"pub" => return TokenKind::KwPub,
            b"for" => return TokenKind::KwFor,
            b"use" => return TokenKind::KwUse,
            b"mod" => return TokenKind::KwMod,
            b"par" => return TokenKind::KwPar,
            b"lin" => return TokenKind::KwLin,
            b"aff" => return TokenKind::KwAff,
            b"soa" => return TokenKind::KwSoa,
            b"mps" => return TokenKind::KwMps,
            _ => {}
        },
        4 => match bytes {
            b"true" => return TokenKind::KwTrue,
            b"else" => return TokenKind::KwElse,
            b"type" => return TokenKind::KwType,
            b"enum" => return TokenKind::KwEnum,
            b"copy" => return TokenKind::KwCopy,
            b"qreg" => return TokenKind::KwQreg,
            b"qbit" => return TokenKind::KwQbit,
            _ => {}
        },
        5 => match bytes {
            b"false" => return TokenKind::KwFalse,
            b"match" => return TokenKind::KwMatch,
            b"while" => return TokenKind::KwWhile,
            b"const" => return TokenKind::KwConst,
            b"break" => return TokenKind::KwBreak,
            b"table" => return TokenKind::KwTable,
            b"alloc" => return TokenKind::KwAlloc,
            _ => {}
        },
        6 => match bytes {
            b"return" => return TokenKind::KwReturn,
            b"struct" => return TokenKind::KwStruct,
            b"tensor" => return TokenKind::KwTensor,
            b"region" => return TokenKind::KwRegion,
            b"reduce" => return TokenKind::KwReduce,
            b"assert" => return TokenKind::KwAssert,
            b"unsafe" => return TokenKind::KwUnsafe,
            b"extern" => return TokenKind::KwExtern,
            _ => {}
        },
        7 => match bytes {
            b"ensures" => return TokenKind::KwEnsures,
            b"qkernel" => return TokenKind::KwQkernel,
            _ => {}
        },
        8 => match bytes {
            b"continue" => return TokenKind::KwContinue,
            b"requires" => return TokenKind::KwRequires,
            b"contract" => return TokenKind::KwContract,
            _ => {}
        },
        9 => {
            if bytes == b"invariant" {
                return TokenKind::KwInvariant;
            }
        }
        _ => {}
    }
    TokenKind::Ident(word.to_owned())
}

#[inline(always)]
fn triggers_semi(kind: &TokenKind) -> bool {
    matches!(
        kind,
        TokenKind::Ident(_)
            | TokenKind::IntLit { .. }
            | TokenKind::FloatLit { .. }
            | TokenKind::StrLit(_)
            | TokenKind::CharLit(_)
            | TokenKind::KwTrue
            | TokenKind::KwFalse
            | TokenKind::KwQbit
            | TokenKind::KwReturn
            | TokenKind::KwBreak
            | TokenKind::KwContinue
            | TokenKind::RParen
            | TokenKind::RBracket
            | TokenKind::RBrace
            | TokenKind::Gt
            | TokenKind::Question
    )
}

#[inline(always)]
fn suppresses_semi_before(kind: &TokenKind) -> bool {
    matches!(
        kind,
        TokenKind::LBrace
            | TokenKind::RBrace
            | TokenKind::RParen
            | TokenKind::RBracket
            | TokenKind::Comma
            | TokenKind::Dot
            | TokenKind::DotDot
            | TokenKind::DotDotEq
            | TokenKind::Semi
            | TokenKind::KwAs
            | TokenKind::KwElse
            | TokenKind::KwRequires
            | TokenKind::KwEnsures
            | TokenKind::Plus
            | TokenKind::AndAnd
            | TokenKind::OrOr
    )
}

/// Heuristic to distinguish a closure starting a new line (`|x| x + 1`, `|x: i64, y| ...`)
/// from a bitwise-OR continuation (`a\n  | b\n  | 8`, `a\n  | b |> f`, `a\n  | b + c | d`).
/// Returns `true` only when a matching single `|` (not `||`, `|>`, or `|=`) closes a
/// parameter-list-like sequence on the same line with no comments, quotes, or expr operators.
#[inline]
fn looks_like_closure_start(bytes: &[u8], after_pipe: usize) -> bool {
    let mut i = after_pipe;
    while i < bytes.len() {
        let b = bytes[i];
        match b {
            b'|' => return !matches!(bytes.get(i + 1), Some(b'|' | b'>' | b'=')),
            b' ' | b'\t' | b',' | b':' | b'&' | b'<' | b'>' | b'[' | b']' | b';' => i += 1,
            b if b.is_ascii_alphanumeric() || b == b'_' => i += 1,
            _ => return false,
        }
    }
    false
}

struct Lexer<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    line: u32,
    col: u32,
}

impl<'a> Lexer<'a> {
    #[inline]
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            // Some Windows editors put an invisible mark in front of a file.
            pos: if src.starts_with('\u{feff}') { 3 } else { 0 },
            line: 1,
            col: 1,
        }
    }

    #[inline(always)]
    fn bump_char(&mut self) -> Option<char> {
        let b = *self.bytes.get(self.pos)?;
        if b < 0x80 {
            self.pos += 1;
            if b == b'\n' {
                self.line += 1;
                self.col = 1;
            } else {
                self.col += 1;
            }
            Some(b as char)
        } else {
            let ch = self.src[self.pos..].chars().next()?;
            self.pos += ch.len_utf8();
            self.col += 1;
            Some(ch)
        }
    }

    #[inline(always)]
    fn skip_ws_and_comments(&mut self) -> Result<bool, LexError> {
        let bytes = self.bytes;
        let len = bytes.len();
        let mut p = self.pos;
        let mut line = self.line;
        let mut col = self.col;
        let mut saw_newline = false;

        while p < len {
            let b = bytes[p];
            if b == b' ' {
                let start = p;
                p += 1;
                while p < len && bytes[p] == b' ' {
                    p += 1;
                }
                col += (p - start) as u32;
                continue;
            }
            if b == b'\n' {
                saw_newline = true;
                line += 1;
                col = 1;
                p += 1;
                continue;
            }
            if (CHAR_LUT[b as usize] & WS_BIT) != 0 {
                col += 1;
                p += 1;
                continue;
            }

            if b == b'/' && p + 1 < len {
                let next = bytes[p + 1];
                if next == b'/' {
                    p += 2;
                    // Fast byte scan for newline
                    while p < len && bytes[p] != b'\n' {
                        p += 1;
                    }
                    if p < len {
                        saw_newline = true;
                        p += 1;
                        line += 1;
                        col = 1;
                    }
                    continue;
                } else if next == b'*' {
                    let start_line = line;
                    let start_col = col;
                    let start_off = p as u32;
                    p += 2;
                    col += 2;
                    let mut depth = 1usize;
                    while depth > 0 {
                        if p >= len {
                            self.pos = p;
                            self.line = line;
                            self.col = col;
                            return Err(LexError::UnterminatedBlockComment {
                                line: start_line,
                                col: start_col,
                                offset: start_off,
                            });
                        }
                        let c = bytes[p];
                        if c == b'/' && p + 1 < len && bytes[p + 1] == b'*' {
                            depth += 1;
                            p += 2;
                            col += 2;
                        } else if c == b'*' && p + 1 < len && bytes[p + 1] == b'/' {
                            depth -= 1;
                            p += 2;
                            col += 2;
                        } else if c == b'\n' {
                            saw_newline = true;
                            p += 1;
                            line += 1;
                            col = 1;
                        } else {
                            if (c & 0xC0) != 0x80 {
                                col += 1;
                            }
                            p += 1;
                        }
                    }
                    continue;
                }
            }

            break;
        }

        self.pos = p;
        self.line = line;
        self.col = col;
        Ok(saw_newline)
    }

    #[cold]
    fn lex_escape(&mut self) -> Result<char, LexError> {
        let line = self.line;
        let col = self.col;
        let offset = self.pos as u32;
        let ch = self.bump_char().ok_or(LexError::UnterminatedString {
            line,
            col,
            offset,
        })?;
        match ch {
            'n' => Ok('\n'),
            'r' => Ok('\r'),
            't' => Ok('\t'),
            '\\' => Ok('\\'),
            '"' => Ok('"'),
            '\'' => Ok('\''),
            '0' => Ok('\0'),
            'x' => {
                let mut val = 0u32;
                for _ in 0..2 {
                    let d = self.bump_char().ok_or(LexError::InvalidEscape {
                        ch: 'x',
                        line,
                        col,
                        offset,
                    })?;
                    let digit = d.to_digit(16).ok_or(LexError::InvalidEscape {
                        ch: d,
                        line,
                        col,
                        offset,
                    })?;
                    val = (val << 4) | digit;
                }
                char::from_u32(val).ok_or(LexError::InvalidEscape {
                    ch: 'x',
                    line,
                    col,
                    offset,
                })
            }
            'u' => {
                if self.bump_char() != Some('{') {
                    return Err(LexError::InvalidEscape {
                        ch: 'u',
                        line,
                        col,
                        offset,
                    });
                }
                let mut val = 0u32;
                let mut digits = 0usize;
                loop {
                    let c = self.bump_char().ok_or(LexError::InvalidEscape {
                        ch: 'u',
                        line,
                        col,
                        offset,
                    })?;
                    if c == '}' {
                        break;
                    }
                    let d = c.to_digit(16).ok_or(LexError::InvalidEscape {
                        ch: c,
                        line,
                        col,
                        offset,
                    })?;
                    digits += 1;
                    if digits > 6 {
                        return Err(LexError::InvalidEscape {
                            ch: c,
                            line,
                            col,
                            offset,
                        });
                    }
                    val = (val << 4) | d;
                }
                if digits == 0 {
                    return Err(LexError::InvalidEscape {
                        ch: 'u',
                        line,
                        col,
                        offset,
                    });
                }
                char::from_u32(val).ok_or(LexError::InvalidEscape {
                    ch: 'u',
                    line,
                    col,
                    offset,
                })
            }
            other => Err(LexError::InvalidEscape {
                ch: other,
                line,
                col,
                offset,
            }),
        }
    }

    fn lex_string(&mut self) -> Result<(TokenKind, String), LexError> {
        let start_pos = self.pos;
        let start_line = self.line;
        let start_col = self.col;
        let start_offset = self.pos as u32;

        let bytes = self.bytes;
        let len = bytes.len();
        let mut p = start_pos + 1; // skip opening '"'
        let mut line = start_line;
        let mut col = start_col + 1;
        let mut chunk_start = p;
        let mut out: Option<String> = None;

        while p < len {
            let b = bytes[p];
            if b == b'"' {
                let s = match out {
                    Some(mut buf) => {
                        buf.push_str(&self.src[chunk_start..p]);
                        buf
                    }
                    None => self.src[chunk_start..p].to_owned(),
                };
                p += 1;
                col += 1;
                self.pos = p;
                self.line = line;
                self.col = col;
                let raw = self.src[start_pos..p].to_owned();
                return Ok((TokenKind::StrLit(s), raw));
            }
            if b == b'\\' {
                let buf = out.get_or_insert_with(|| String::with_capacity(p - chunk_start + 8));
                buf.push_str(&self.src[chunk_start..p]);
                p += 1;
                col += 1;
                self.pos = p;
                self.line = line;
                self.col = col;
                let esc = self.lex_escape()?;
                buf.push(esc);
                p = self.pos;
                line = self.line;
                col = self.col;
                chunk_start = p;
                continue;
            }
            // Windows ends a line in a file with \r\n. In a text, a new line is the same everywhere.
            if b == b'\r' && bytes.get(p + 1) == Some(&b'\n') {
                out.get_or_insert_with(String::new).push_str(&self.src[chunk_start..p]);
                p += 1;
                chunk_start = p;
                continue;
            }
            if b == b'\n' {
                line += 1;
                col = 1;
            } else if (b & 0xC0) != 0x80 {
                col += 1;
            }
            p += 1;
        }

        self.pos = p;
        self.line = line;
        self.col = col;
        Err(LexError::UnterminatedString {
            line: start_line,
            col: start_col,
            offset: start_offset,
        })
    }

    fn lex_raw_string(&mut self) -> Result<(TokenKind, String), LexError> {
        let start_pos = self.pos;
        let start_line = self.line;
        let start_col = self.col;
        let start_offset = self.pos as u32;

        let bytes = self.bytes;
        let len = bytes.len();
        let mut p = start_pos + 2; // skip r"
        let mut line = start_line;
        let mut col = start_col + 2;
        let content_start = p;

        while p < len {
            let b = bytes[p];
            if b == b'"' {
                let s = self.src[content_start..p].replace("\r\n", "\n");
                p += 1;
                col += 1;
                self.pos = p;
                self.line = line;
                self.col = col;
                let raw = self.src[start_pos..p].to_owned();
                return Ok((TokenKind::StrLit(s), raw));
            }
            if b == b'\n' {
                line += 1;
                col = 1;
            } else if (b & 0xC0) != 0x80 {
                col += 1;
            }
            p += 1;
        }

        self.pos = p;
        self.line = line;
        self.col = col;
        Err(LexError::UnterminatedString {
            line: start_line,
            col: start_col,
            offset: start_offset,
        })
    }

    fn lex_byte_char(&mut self) -> Result<(TokenKind, String), LexError> {
        let start_pos = self.pos;
        let bytes = self.bytes;
        // Fast path for single unescaped ASCII byte literal like b'a'
        if start_pos + 3 < bytes.len() {
            let b2 = bytes[start_pos + 2];
            if b2 < 0x80
                && b2 != b'\\'
                && b2 != b'\''
                && b2 != b'\n'
                && b2 != b'\r'
                && bytes[start_pos + 3] == b'\''
            {
                self.pos = start_pos + 4;
                self.col += 4;
                let raw = self.src[start_pos..self.pos].to_owned();
                return Ok((
                    TokenKind::IntLit {
                        value: b2 as u128,
                        suffix: Some("u8".to_owned()),
                        raw: raw.clone(),
                    },
                    raw,
                ));
            }
        }

        let line = self.line;
        let col = self.col;
        let offset = self.pos as u32;
        self.bump_char(); // 'b'
        self.bump_char(); // opening '\''
        let byte_val: u8 = match self.bump_char() {
            Some('\'') => {
                return Err(LexError::InvalidCharLiteral {
                    reason: "empty byte literal".to_string(),
                    line,
                    col,
                    offset,
                });
            }
            Some('\\') => {
                let esc_line = self.line;
                let esc_col = self.col;
                let esc_offset = self.pos as u32;
                match self.bump_char() {
                    Some('n') => b'\n',
                    Some('r') => b'\r',
                    Some('t') => b'\t',
                    Some('\\') => b'\\',
                    Some('\'') => b'\'',
                    Some('"') => b'"',
                    Some('0') => 0u8,
                    Some('x') => {
                        let mut val = 0u32;
                        for _ in 0..2 {
                            let d = self.bump_char().ok_or(LexError::InvalidEscape {
                                ch: 'x',
                                line: esc_line,
                                col: esc_col,
                                offset: esc_offset,
                            })?;
                            let digit = d.to_digit(16).ok_or(LexError::InvalidEscape {
                                ch: d,
                                line: esc_line,
                                col: esc_col,
                                offset: esc_offset,
                            })?;
                            val = (val << 4) | digit;
                        }
                        if val > 0x7F {
                            return Err(LexError::InvalidCharLiteral {
                                reason: format!(
                                    "non-ASCII byte literal escape `\\x{val:02x}` (must be <= 0x7F)"
                                ),
                                line,
                                col,
                                offset,
                            });
                        }
                        val as u8
                    }
                    Some(other) => {
                        return Err(LexError::InvalidEscape {
                            ch: other,
                            line: esc_line,
                            col: esc_col,
                            offset: esc_offset,
                        });
                    }
                    None => {
                        return Err(LexError::UnterminatedChar {
                            line,
                            col,
                            offset,
                        });
                    }
                }
            }
            Some('\n') | Some('\r') | None => {
                return Err(LexError::UnterminatedChar {
                    line,
                    col,
                    offset,
                });
            }
            Some(c) => {
                if (c as u32) > 0x7F {
                    return Err(LexError::InvalidCharLiteral {
                        reason: "non-ASCII character in byte literal".to_string(),
                        line,
                        col,
                        offset,
                    });
                }
                c as u8
            }
        };
        match self.bump_char() {
            Some('\'') => {
                let raw = self.src[start_pos..self.pos].to_owned();
                Ok((
                    TokenKind::IntLit {
                        value: byte_val as u128,
                        suffix: Some("u8".to_owned()),
                        raw: raw.clone(),
                    },
                    raw,
                ))
            }
            Some('\n') | Some('\r') | None => Err(LexError::UnterminatedChar {
                line,
                col,
                offset,
            }),
            Some(_) => Err(LexError::InvalidCharLiteral {
                reason: "too many characters in byte literal".to_string(),
                line,
                col,
                offset,
            }),
        }
    }

    fn lex_char(&mut self) -> Result<(TokenKind, String), LexError> {
        let start_pos = self.pos;
        let bytes = self.bytes;
        // Fast path for single unescaped ASCII char literal like 'a'
        if start_pos + 2 < bytes.len() {
            let b1 = bytes[start_pos + 1];
            if b1 < 0x80
                && b1 != b'\\'
                && b1 != b'\''
                && b1 != b'\n'
                && bytes[start_pos + 2] == b'\''
            {
                self.pos = start_pos + 3;
                self.col += 3;
                let raw = self.src[start_pos..self.pos].to_owned();
                return Ok((TokenKind::CharLit(b1 as char), raw));
            }
        }

        let line = self.line;
        let col = self.col;
        let offset = self.pos as u32;
        self.bump_char(); // opening '\''
        let ch = match self.bump_char() {
            Some('\'') => {
                return Err(LexError::InvalidCharLiteral {
                    reason: "empty character literal".to_string(),
                    line,
                    col,
                    offset,
                });
            }
            Some('\\') => self.lex_escape()?,
            Some('\n') | None => {
                return Err(LexError::UnterminatedChar {
                    line,
                    col,
                    offset,
                });
            }
            Some(c) => c,
        };
        match self.bump_char() {
            Some('\'') => {
                let raw = self.src[start_pos..self.pos].to_owned();
                Ok((TokenKind::CharLit(ch), raw))
            }
            Some(_) => Err(LexError::InvalidCharLiteral {
                reason: "too many characters in character literal".to_string(),
                line,
                col,
                offset,
            }),
            None => Err(LexError::UnterminatedChar {
                line,
                col,
                offset,
            }),
        }
    }

    fn lex_number(&mut self) -> Result<(TokenKind, String), LexError> {
        let start_pos = self.pos;
        let line = self.line;
        let col = self.col;
        let offset = start_pos as u32;
        let bytes = self.bytes;
        let len = bytes.len();

        // Hex, octal, or binary integer literal
        if bytes[start_pos] == b'0' && start_pos + 1 < len {
            let b1 = bytes[start_pos + 1];
            if matches!(b1, b'x' | b'X' | b'o' | b'O' | b'b' | b'B') {
                let (radix, mask) = if b1 == b'x' || b1 == b'X' {
                    (16u32, HEX_NUM_CONT_BIT)
                } else if b1 == b'o' || b1 == b'O' {
                    (8u32, OCT_NUM_CONT_BIT)
                } else {
                    (2u32, BIN_NUM_CONT_BIT)
                };
                let digits_start = start_pos + 2;
                let mut p = digits_start;
                let mut has_underscore = false;
                let mut has_digit = false;
                while p < len {
                    let b = bytes[p];
                    if (CHAR_LUT[b as usize] & mask) != 0 {
                        if b == b'_' {
                            has_underscore = true;
                        } else {
                            has_digit = true;
                        }
                        p += 1;
                    } else {
                        break;
                    }
                }
                let digits_end = p;
                self.col += (p - start_pos) as u32;
                self.pos = p;

                if radix == 8 && matches!(bytes.get(p).copied(), Some(b'8' | b'9')) {
                    let bad_ch = bytes[p] as char;
                    let raw = self.src[start_pos..=p].to_owned();
                    return Err(LexError::InvalidNumber {
                        raw,
                        reason: format!("invalid digit '{bad_ch}' in octal literal"),
                        line,
                        col,
                        offset,
                    });
                }

                if !has_digit {
                    let raw = self.src[start_pos..self.pos].to_owned();
                    return Err(LexError::InvalidNumber {
                        raw,
                        reason: "missing digits after radix prefix".to_string(),
                        line,
                        col,
                        offset,
                    });
                }

                let suffix = self.lex_num_suffix();
                let raw = self.src[start_pos..self.pos].to_owned();

                let value = if !has_underscore {
                    u128::from_str_radix(&self.src[digits_start..digits_end], radix)
                } else {
                    let slice = &bytes[digits_start..digits_end];
                    if slice.len() <= 160 {
                        let mut buf = [0u8; 160];
                        let mut n = 0;
                        for &b in slice {
                            if b != b'_' {
                                buf[n] = b;
                                n += 1;
                            }
                        }
                        let s = std::str::from_utf8(&buf[..n]).unwrap();
                        u128::from_str_radix(s, radix)
                    } else {
                        let digits: String = self.src[digits_start..digits_end]
                            .chars()
                            .filter(|&c| c != '_')
                            .collect();
                        u128::from_str_radix(&digits, radix)
                    }
                }
                .map_err(|e| LexError::InvalidNumber {
                    raw: raw.clone(),
                    reason: e.to_string(),
                    line,
                    col,
                    offset,
                })?;

                return Ok((
                    TokenKind::IntLit {
                        value,
                        suffix,
                        raw: raw.clone(),
                    },
                    raw,
                ));
            }
        }

        // Decimal integer or float
        let mut p = start_pos;
        let mut has_underscore = false;
        let mut int_val: u128 = 0;
        let mut int_overflow = false;
        while p < len {
            let b = bytes[p];
            if (CHAR_LUT[b as usize] & DEC_NUM_CONT_BIT) != 0 {
                if b == b'_' {
                    has_underscore = true;
                } else if !int_overflow {
                    match int_val
                        .checked_mul(10)
                        .and_then(|v| v.checked_add((b - b'0') as u128))
                    {
                        Some(v) => int_val = v,
                        None => int_overflow = true,
                    }
                }
                p += 1;
            } else {
                break;
            }
        }

        let mut is_float = false;
        if p + 1 < len && bytes[p] == b'.' && (CHAR_LUT[bytes[p + 1] as usize] & DIGIT_BIT) != 0 {
            is_float = true;
            p += 1; // '.'
            while p < len {
                let b = bytes[p];
                if (CHAR_LUT[b as usize] & DEC_NUM_CONT_BIT) != 0 {
                    if b == b'_' {
                        has_underscore = true;
                    }
                    p += 1;
                } else {
                    break;
                }
            }
        }

        if p < len && matches!(bytes[p], b'e' | b'E') {
            is_float = true;
            p += 1;
            if p < len && matches!(bytes[p], b'+' | b'-') {
                p += 1;
            }
            let mut has_exp_digit = false;
            while p < len {
                let b = bytes[p];
                if (CHAR_LUT[b as usize] & DEC_NUM_CONT_BIT) != 0 {
                    if b == b'_' {
                        has_underscore = true;
                    } else {
                        has_exp_digit = true;
                    }
                    p += 1;
                } else {
                    break;
                }
            }
            if !has_exp_digit {
                self.col += (p - start_pos) as u32;
                self.pos = p;
                let raw = self.src[start_pos..p].to_owned();
                return Err(LexError::InvalidNumber {
                    raw,
                    reason: "expected exponent digits".to_string(),
                    line,
                    col,
                    offset,
                });
            }
        }

        let num_end = p;
        self.col += (p - start_pos) as u32;
        self.pos = p;

        let suffix = self.lex_num_suffix();
        let raw = self.src[start_pos..self.pos].to_owned();
        if matches!(suffix.as_deref(), Some("f16" | "f32" | "f64")) {
            is_float = true;
        }

        if is_float {
            let value = if !has_underscore {
                self.src[start_pos..num_end].parse::<f64>()
            } else {
                let slice = &bytes[start_pos..num_end];
                if slice.len() <= 64 {
                    let mut buf = [0u8; 64];
                    let mut n = 0;
                    for &b in slice {
                        if b != b'_' {
                            buf[n] = b;
                            n += 1;
                        }
                    }
                    let s = std::str::from_utf8(&buf[..n]).unwrap();
                    s.parse::<f64>()
                } else {
                    let cleaned: String = self.src[start_pos..num_end]
                        .chars()
                        .filter(|&c| c != '_')
                        .collect();
                    cleaned.parse::<f64>()
                }
            }
            .map_err(|e| LexError::InvalidNumber {
                raw: raw.clone(),
                reason: e.to_string(),
                line,
                col,
                offset,
            })?;

            Ok((
                TokenKind::FloatLit {
                    value,
                    suffix,
                    raw: raw.clone(),
                },
                raw,
            ))
        } else if !int_overflow {
            Ok((
                TokenKind::IntLit {
                    value: int_val,
                    suffix,
                    raw: raw.clone(),
                },
                raw,
            ))
        } else {
            let cleaned: String = self.src[start_pos..num_end]
                .chars()
                .filter(|&c| c != '_')
                .collect();
            let value = cleaned.parse::<u128>().map_err(|e| LexError::InvalidNumber {
                raw: raw.clone(),
                reason: e.to_string(),
                line,
                col,
                offset,
            })?;
            Ok((
                TokenKind::IntLit {
                    value,
                    suffix,
                    raw: raw.clone(),
                },
                raw,
            ))
        }
    }

    #[inline(always)]
    fn lex_num_suffix(&mut self) -> Option<String> {
        let bytes = self.bytes;
        let len = bytes.len();
        let start = self.pos;
        if start < len && (CHAR_LUT[bytes[start] as usize] & IDENT_START_BIT) != 0 {
            let mut p = start + 1;
            while p < len && (CHAR_LUT[bytes[p] as usize] & IDENT_CONT_BIT) != 0 {
                p += 1;
            }
            self.col += (p - start) as u32;
            self.pos = p;
            Some(self.src[start..p].to_owned())
        } else {
            None
        }
    }
}

/// Tokenizes `src` according to the Phase lexical rules in `docs/GRAMMAR.md`,
/// including nested block comments, literals, `>>` splitting inside generic/type lists,
/// and Go-style / attribute-aware `SEMI` insertion.
pub fn tokenize(file_id: u32, src: &str) -> Result<Vec<Token>, LexError> {
    let mut lexer = Lexer::new(src);
    let mut tokens: Vec<Token> = Vec::with_capacity(src.len() / 3 + 8);
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut brace_depth = 0usize;
    let mut attr_state = AttrState::None;
    let mut last_info: Option<LastTokenInfo> = None;

    // Generic/type `<...>` tracking for `>>` splitting per docs/GRAMMAR.md
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum GenericCtx {
        None,
        ExpectGenericKeywordLt, // after qreg, tensor, mps, alloc
        SawDeclKw,              // after type, struct, enum, fn
        ExpectDeclLt,           // after (type|struct|enum|fn) IDENT
        SawTypeAliasHeader,     // inside `type IDENT <...>` before `=`
        InType,                 // inside type expression
        SawAs,                  // after `as`, next `(` starts type
    }
    let mut gctx = GenericCtx::None;
    let mut fn_param_paren: Option<usize> = None;
    let mut as_type_paren: Vec<usize> = Vec::new();
    let mut struct_enum_brace: Vec<usize> = Vec::new();
    let mut angle_stack: Vec<(usize, usize)> = Vec::new();
    let mut pending_split_gt: Option<Span> = None;

    let bytes = src.as_bytes();
    let len = bytes.len();

    loop {
        let (mut kind, mut span, mut lexeme, saw_newline) = if let Some(pspan) =
            pending_split_gt.take()
        {
            (TokenKind::Gt, pspan, ">".to_owned(), false)
        } else {
            let saw_newline = lexer.skip_ws_and_comments()?;
            let start_pos = lexer.pos;
            if start_pos >= len {
                // Check trailing newline before EOF
                let trailing_ws = saw_newline
                    || src.ends_with('\n')
                    || tokens
                        .last()
                        .is_some_and(|t| src[t.span.end as usize..].contains('\n'));
                if trailing_ws && paren_depth == 0 && bracket_depth == 0 {
                    if let Some(last) = last_info {
                        if last.triggers_semi && !last.completes_attr {
                            tokens.push(Token {
                                kind: TokenKind::Semi,
                                span: Span::new(
                                    file_id,
                                    last.span.end,
                                    last.span.end,
                                    last.span.line,
                                    last.span.col,
                                ),
                                lexeme: ";".to_owned(),
                                is_auto_semi: true,
                            });
                        }
                    }
                }
                break;
            }

            let start = start_pos as u32;
            let line = lexer.line;
            let col = lexer.col;
            let b = bytes[start_pos];
            let cls = CHAR_LUT[b as usize];

            let (kind, lexeme) = if (cls & IDENT_START_BIT) != 0 {
                if b == b'b' && start_pos + 1 < len && bytes[start_pos + 1] == b'\'' {
                    lexer.lex_byte_char()?
                } else if b == b'r' && start_pos + 1 < len && bytes[start_pos + 1] == b'"' {
                    lexer.lex_raw_string()?
                } else {
                    let mut p = start_pos + 1;
                    while p < len && (CHAR_LUT[bytes[p] as usize] & IDENT_CONT_BIT) != 0 {
                        p += 1;
                    }
                    lexer.pos = p;
                    lexer.col = col + (p - start_pos) as u32;
                    let word = &src[start_pos..p];
                    let kind = if b >= b'_' {
                        keyword_or_ident(word)
                    } else {
                        TokenKind::Ident(word.to_owned())
                    };
                    (kind, word.to_owned())
                }
            } else if (cls & DIGIT_BIT) != 0 {
                lexer.lex_number()?
            } else if b == b'"' {
                lexer.lex_string()?
            } else if b == b'\'' {
                lexer.lex_char()?
            } else {
                let next = if start_pos + 1 < len {
                    bytes[start_pos + 1]
                } else {
                    0
                };
                match b {
                    b'(' => {
                        lexer.pos = start_pos + 1;
                        lexer.col = col + 1;
                        (TokenKind::LParen, "(".to_owned())
                    }
                    b')' => {
                        lexer.pos = start_pos + 1;
                        lexer.col = col + 1;
                        (TokenKind::RParen, ")".to_owned())
                    }
                    b'{' => {
                        lexer.pos = start_pos + 1;
                        lexer.col = col + 1;
                        (TokenKind::LBrace, "{".to_owned())
                    }
                    b'}' => {
                        lexer.pos = start_pos + 1;
                        lexer.col = col + 1;
                        (TokenKind::RBrace, "}".to_owned())
                    }
                    b'[' => {
                        lexer.pos = start_pos + 1;
                        lexer.col = col + 1;
                        (TokenKind::LBracket, "[".to_owned())
                    }
                    b']' => {
                        lexer.pos = start_pos + 1;
                        lexer.col = col + 1;
                        (TokenKind::RBracket, "]".to_owned())
                    }
                    b',' => {
                        lexer.pos = start_pos + 1;
                        lexer.col = col + 1;
                        (TokenKind::Comma, ",".to_owned())
                    }
                    b';' => {
                        lexer.pos = start_pos + 1;
                        lexer.col = col + 1;
                        (TokenKind::Semi, ";".to_owned())
                    }
                    b'#' => {
                        lexer.pos = start_pos + 1;
                        lexer.col = col + 1;
                        (TokenKind::Hash, "#".to_owned())
                    }
                    b'@' => {
                        lexer.pos = start_pos + 1;
                        lexer.col = col + 1;
                        (TokenKind::At, "@".to_owned())
                    }
                    b'%' => {
                        if next == b'=' {
                            lexer.pos = start_pos + 2;
                            lexer.col = col + 2;
                            (TokenKind::PercentEq, "%=".to_owned())
                        } else {
                            lexer.pos = start_pos + 1;
                            lexer.col = col + 1;
                            (TokenKind::Percent, "%".to_owned())
                        }
                    }
                    b'^' => {
                        if next == b'=' {
                            lexer.pos = start_pos + 2;
                            lexer.col = col + 2;
                            (TokenKind::CaretEq, "^=".to_owned())
                        } else {
                            lexer.pos = start_pos + 1;
                            lexer.col = col + 1;
                            (TokenKind::Caret, "^".to_owned())
                        }
                    }
                    b'-' => match next {
                        b'>' => {
                            lexer.pos = start_pos + 2;
                            lexer.col = col + 2;
                            (TokenKind::Arrow, "->".to_owned())
                        }
                        b'=' => {
                            lexer.pos = start_pos + 2;
                            lexer.col = col + 2;
                            (TokenKind::MinusEq, "-=".to_owned())
                        }
                        _ => {
                            lexer.pos = start_pos + 1;
                            lexer.col = col + 1;
                            (TokenKind::Minus, "-".to_owned())
                        }
                    },
                    b'=' => match next {
                        b'>' => {
                            lexer.pos = start_pos + 2;
                            lexer.col = col + 2;
                            (TokenKind::FatArrow, "=>".to_owned())
                        }
                        b'=' => {
                            lexer.pos = start_pos + 2;
                            lexer.col = col + 2;
                            (TokenKind::EqEq, "==".to_owned())
                        }
                        _ => {
                            lexer.pos = start_pos + 1;
                            lexer.col = col + 1;
                            (TokenKind::Eq, "=".to_owned())
                        }
                    },
                    b'.' => {
                        if next == b'.' {
                            if start_pos + 2 < len && bytes[start_pos + 2] == b'=' {
                                lexer.pos = start_pos + 3;
                                lexer.col = col + 3;
                                (TokenKind::DotDotEq, "..=".to_owned())
                            } else {
                                lexer.pos = start_pos + 2;
                                lexer.col = col + 2;
                                (TokenKind::DotDot, "..".to_owned())
                            }
                        } else {
                            lexer.pos = start_pos + 1;
                            lexer.col = col + 1;
                            (TokenKind::Dot, ".".to_owned())
                        }
                    }
                    b':' => {
                        if next == b':' {
                            lexer.pos = start_pos + 2;
                            lexer.col = col + 2;
                            (TokenKind::ColonColon, "::".to_owned())
                        } else {
                            lexer.pos = start_pos + 1;
                            lexer.col = col + 1;
                            (TokenKind::Colon, ":".to_owned())
                        }
                    }
                    b'+' => {
                        if next == b'=' {
                            lexer.pos = start_pos + 2;
                            lexer.col = col + 2;
                            (TokenKind::PlusEq, "+=".to_owned())
                        } else {
                            lexer.pos = start_pos + 1;
                            lexer.col = col + 1;
                            (TokenKind::Plus, "+".to_owned())
                        }
                    }
                    b'*' => {
                        if next == b'=' {
                            lexer.pos = start_pos + 2;
                            lexer.col = col + 2;
                            (TokenKind::StarEq, "*=".to_owned())
                        } else {
                            lexer.pos = start_pos + 1;
                            lexer.col = col + 1;
                            (TokenKind::Star, "*".to_owned())
                        }
                    }
                    b'/' => {
                        if next == b'=' {
                            lexer.pos = start_pos + 2;
                            lexer.col = col + 2;
                            (TokenKind::SlashEq, "/=".to_owned())
                        } else {
                            lexer.pos = start_pos + 1;
                            lexer.col = col + 1;
                            (TokenKind::Slash, "/".to_owned())
                        }
                    }
                    b'|' => match next {
                        b'|' => {
                            lexer.pos = start_pos + 2;
                            lexer.col = col + 2;
                            (TokenKind::OrOr, "||".to_owned())
                        }
                        b'>' => {
                            lexer.pos = start_pos + 2;
                            lexer.col = col + 2;
                            let pipe_kind = TokenKind::Pipe;
                            (pipe_kind, "|>".to_owned())
                        }
                        b'=' => {
                            lexer.pos = start_pos + 2;
                            lexer.col = col + 2;
                            (TokenKind::PipeEq, "|=".to_owned())
                        }
                        _ => {
                            lexer.pos = start_pos + 1;
                            lexer.col = col + 1;
                            (TokenKind::Pipe, "|".to_owned())
                        }
                    },
                    b'&' => {
                        if next == b'&' {
                            lexer.pos = start_pos + 2;
                            lexer.col = col + 2;
                            (TokenKind::AndAnd, "&&".to_owned())
                        } else if next == b'=' {
                            lexer.pos = start_pos + 2;
                            lexer.col = col + 2;
                            (TokenKind::AmpEq, "&=".to_owned())
                        } else {
                            lexer.pos = start_pos + 1;
                            lexer.col = col + 1;
                            (TokenKind::Amp, "&".to_owned())
                        }
                    }
                    b'!' => {
                        if next == b'=' {
                            lexer.pos = start_pos + 2;
                            lexer.col = col + 2;
                            (TokenKind::Neq, "!=".to_owned())
                        } else {
                            lexer.pos = start_pos + 1;
                            lexer.col = col + 1;
                            (TokenKind::Bang, "!".to_owned())
                        }
                    }
                    b'~' => {
                        lexer.pos = start_pos + 1;
                        lexer.col = col + 1;
                        (TokenKind::Bang, "~".to_owned())
                    }
                    b'?' => {
                        lexer.pos = start_pos + 1;
                        lexer.col = col + 1;
                        (TokenKind::Question, "?".to_owned())
                    }
                    b'<' => match next {
                        b'=' => {
                            lexer.pos = start_pos + 2;
                            lexer.col = col + 2;
                            (TokenKind::Le, "<=".to_owned())
                        }
                        b'<' => {
                            if bytes.get(start_pos + 2).copied() == Some(b'=') {
                                lexer.pos = start_pos + 3;
                                lexer.col = col + 3;
                                (TokenKind::LShiftEq, "<<=".to_owned())
                            } else {
                                lexer.pos = start_pos + 2;
                                lexer.col = col + 2;
                                (TokenKind::LShift, "<<".to_owned())
                            }
                        }
                        _ => {
                            lexer.pos = start_pos + 1;
                            lexer.col = col + 1;
                            (TokenKind::Lt, "<".to_owned())
                        }
                    },
                    b'>' => match next {
                        b'=' => {
                            lexer.pos = start_pos + 2;
                            lexer.col = col + 2;
                            (TokenKind::Ge, ">=".to_owned())
                        }
                        b'>' => {
                            if bytes.get(start_pos + 2).copied() == Some(b'=') {
                                lexer.pos = start_pos + 3;
                                lexer.col = col + 3;
                                (TokenKind::RShiftEq, ">>=".to_owned())
                            } else {
                                lexer.pos = start_pos + 2;
                                lexer.col = col + 2;
                                (TokenKind::RShift, ">>".to_owned())
                            }
                        }
                        _ => {
                            lexer.pos = start_pos + 1;
                            lexer.col = col + 1;
                            (TokenKind::Gt, ">".to_owned())
                        }
                    },
                    _ => {
                        let ch = lexer.bump_char().unwrap();
                        return Err(LexError::UnexpectedChar {
                            ch,
                            line,
                            col,
                            offset: start,
                        });
                    }
                }
            };

            let span = Span::new(file_id, start, lexer.pos as u32, line, col);
            (kind, span, lexeme, saw_newline)
        };

        // Split `>>` (`RShift`) inside `<...>` generic/type lists when at the matching ()/[] depth.
        if !angle_stack.is_empty() && kind == TokenKind::RShift {
            if let Some(&(bp, bb)) = angle_stack.last() {
                if paren_depth == bp && bracket_depth == bb {
                    pending_split_gt = Some(Span::new(
                        span.file_id,
                        span.start + 1,
                        span.end,
                        span.line,
                        span.col + 1,
                    ));
                    span.end = span.start + 1;
                    kind = TokenKind::Gt;
                    lexeme.truncate(1);
                }
            }
        }

        // Insert SEMI before `tok` if newline separated from eligible previous token.
        if saw_newline && paren_depth == 0 && bracket_depth == 0 {
            if let Some(last) = last_info {
                if last.triggers_semi
                    && !last.completes_attr
                    && !suppresses_semi_before(&kind)
                    && !(kind == TokenKind::Pipe
                        && (lexeme == "|>" || !looks_like_closure_start(lexer.bytes, span.end as usize)))
                {
                    let semi_span = Span::new(
                        file_id,
                        last.span.end,
                        last.span.end,
                        last.span.line,
                        last.span.col,
                    );
                    tokens.push(Token {
                        kind: TokenKind::Semi,
                        span: semi_span,
                        lexeme: ";".to_owned(),
                        is_auto_semi: true,
                    });
                    attr_state = AttrState::None;
                    if angle_stack.is_empty() {
                        gctx = GenericCtx::None;
                    }
                }
            }
        }

        // Update generic/type context & angle_stack
        if let Some(&(bp, bb)) = angle_stack.last() {
            if paren_depth == bp && bracket_depth == bb {
                match &kind {
                    TokenKind::Lt => angle_stack.push((paren_depth, bracket_depth)),
                    TokenKind::Gt => {
                        angle_stack.pop();
                    }
                    _ => {}
                }
            }
        } else if kind == TokenKind::Lt
            && matches!(
                gctx,
                GenericCtx::ExpectGenericKeywordLt
                    | GenericCtx::ExpectDeclLt
                    | GenericCtx::InType
            )
        {
            angle_stack.push((paren_depth, bracket_depth));
        }

        // Transition generic context state
        if gctx == GenericCtx::SawAs
            && !matches!(kind, TokenKind::LParen | TokenKind::Star | TokenKind::KwMut)
        {
            gctx = GenericCtx::None;
        }
        match &kind {
            TokenKind::KwQreg | TokenKind::KwTensor | TokenKind::KwMps | TokenKind::KwAlloc => {
                gctx = GenericCtx::ExpectGenericKeywordLt;
            }
            TokenKind::KwType => {
                gctx = GenericCtx::SawDeclKw;
            }
            TokenKind::KwStruct | TokenKind::KwTable | TokenKind::KwEnum => {
                gctx = GenericCtx::SawDeclKw;
                struct_enum_brace.push(brace_depth);
            }
            TokenKind::KwFn => {
                gctx = GenericCtx::SawDeclKw;
                fn_param_paren = Some(paren_depth);
            }
            TokenKind::KwQkernel => {
                fn_param_paren = Some(paren_depth);
            }
            TokenKind::Ident(_) => {
                if gctx == GenericCtx::SawDeclKw {
                    if tokens.last().is_some_and(|t| t.kind == TokenKind::KwType) {
                        gctx = GenericCtx::SawTypeAliasHeader;
                    } else {
                        gctx = GenericCtx::ExpectDeclLt;
                    }
                } else if gctx == GenericCtx::ExpectDeclLt {
                    gctx = GenericCtx::None;
                }
            }
            TokenKind::Lt if gctx == GenericCtx::SawTypeAliasHeader => {
                angle_stack.push((paren_depth, bracket_depth));
            }
            TokenKind::Eq if gctx == GenericCtx::SawTypeAliasHeader => {
                gctx = GenericCtx::InType;
            }
            TokenKind::Arrow => {
                gctx = GenericCtx::InType;
            }
            TokenKind::KwAs => {
                gctx = GenericCtx::SawAs;
            }
            TokenKind::LParen if gctx == GenericCtx::SawAs => {
                gctx = GenericCtx::InType;
                as_type_paren.push(paren_depth);
            }
            TokenKind::Colon => {
                let in_fn_params = fn_param_paren == Some(paren_depth.saturating_sub(1))
                    || paren_depth == 0;
                let in_struct_enum = struct_enum_brace
                    .last()
                    .is_some_and(|&bd| brace_depth == bd + 1);
                if paren_depth == 0 || in_fn_params || in_struct_enum {
                    gctx = GenericCtx::InType;
                }
            }
            TokenKind::Eq
            | TokenKind::Semi
            | TokenKind::LBrace
            | TokenKind::KwRequires
            | TokenKind::KwEnsures
            | TokenKind::KwIn
                if angle_stack.is_empty() =>
            {
                gctx = GenericCtx::None;
            }
            TokenKind::Comma if angle_stack.is_empty() && paren_depth > 0 => {
                if fn_param_paren.is_some_and(|fp| paren_depth == fp + 1) {
                    gctx = GenericCtx::None;
                }
            }
            TokenKind::RParen if angle_stack.is_empty() => {
                if fn_param_paren.is_some_and(|fp| paren_depth == fp + 1) {
                    fn_param_paren = None;
                }
                if as_type_paren
                    .last()
                    .is_some_and(|&ap| paren_depth == ap + 1)
                {
                    as_type_paren.pop();
                    if as_type_paren.is_empty() {
                        gctx = GenericCtx::None;
                    }
                }
                if gctx == GenericCtx::InType && paren_depth == 0 {
                    gctx = GenericCtx::None;
                }
            }
            TokenKind::RBrace if angle_stack.is_empty() => {
                if struct_enum_brace
                    .last()
                    .is_some_and(|&bd| brace_depth == bd + 1)
                {
                    struct_enum_brace.pop();
                }
                gctx = GenericCtx::None;
            }
            _ => {
                if gctx == GenericCtx::ExpectGenericKeywordLt && kind != TokenKind::Lt {
                    gctx = GenericCtx::None;
                }
            }
        }

        // Update delimiter nesting & attribute completion state.
        let mut completes_attr = false;
        match &kind {
            TokenKind::LParen => {
                if attr_state == AttrState::SawAttrIdent {
                    attr_state = AttrState::InAttrArgs {
                        target_paren_depth: paren_depth,
                    };
                }
                paren_depth += 1;
            }
            TokenKind::RParen => {
                paren_depth = paren_depth.saturating_sub(1);
                if let AttrState::InAttrArgs { target_paren_depth } = attr_state {
                    if paren_depth == target_paren_depth {
                        completes_attr = true;
                        attr_state = AttrState::None;
                    }
                }
            }
            TokenKind::LBracket => {
                bracket_depth += 1;
                if attr_state == AttrState::SawAttrIdent {
                    attr_state = AttrState::None;
                }
            }
            TokenKind::RBracket => {
                bracket_depth = bracket_depth.saturating_sub(1);
            }
            TokenKind::LBrace => {
                brace_depth += 1;
            }
            TokenKind::RBrace => {
                brace_depth = brace_depth.saturating_sub(1);
            }
            TokenKind::Hash => {
                attr_state = AttrState::SawHash;
            }
            TokenKind::Ident(_) | TokenKind::KwMps | TokenKind::KwSoa
                if attr_state == AttrState::SawHash =>
            {
                completes_attr = true;
                attr_state = AttrState::SawAttrIdent;
            }
            _ => {
                if !matches!(attr_state, AttrState::InAttrArgs { .. }) {
                    attr_state = AttrState::None;
                }
            }
        }

        last_info = Some(LastTokenInfo {
            triggers_semi: triggers_semi(&kind),
            completes_attr,
            span,
        });
        tokens.push(Token {
            kind,
            span,
            lexeme,
            is_auto_semi: false,
        });
    }

    Ok(tokens)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(src: &str) -> Vec<TokenKind> {
        tokenize(0, src)
            .expect("lex ok")
            .into_iter()
            .map(|t| t.kind)
            .collect()
    }

    #[test]
    fn the_mark_notepad_puts_in_front_of_a_file_is_stepped_over() {
        assert_eq!(kinds("\u{feff}let a = 1\n"), kinds("let a = 1\n"));
    }

    #[test]
    fn a_new_line_inside_a_text_is_the_same_in_a_windows_file() {
        for src in ["\"a\nb\\tc\n\"", "r\"a\nb\n\""] {
            assert_eq!(kinds(src), kinds(&src.replace('\n', "\r\n")), "{src}");
        }
        // A \\r that was asked for stays.
        assert_eq!(kinds("\"a\\r\\n\"")[0], TokenKind::StrLit("a\r\n".to_string()));
    }

    #[test]
    fn test_keywords_and_operators() {
        let ks = kinds(
            "fn qkernel let mut lin aff copy region alloc in par for reduce while if else match return break continue struct enum type const pub use mod extern as requires ensures invariant assert unsafe tensor mps qreg qbit true false contract || && -> => .. ..= :: += -= *= /= << >> == != <= >=",
        );
        assert_eq!(ks[0], TokenKind::KwFn);
        assert_eq!(ks[1], TokenKind::KwQkernel);
        assert!(ks.contains(&TokenKind::KwContract));
        assert!(ks.contains(&TokenKind::OrOr));
        assert!(ks.contains(&TokenKind::DotDotEq));
        assert!(ks.contains(&TokenKind::RShift));
    }

    #[test]
    fn test_literals_and_ranges() {
        let ks = kinds("0..a.len 0..=10 0xFF_u64 0b1010_i32 0.0f32 1.5e-2 'a' '\\n' \"hi\\t\"");
        assert_eq!(
            ks,
            vec![
                TokenKind::IntLit {
                    value: 0,
                    suffix: None,
                    raw: "0".into()
                },
                TokenKind::DotDot,
                TokenKind::Ident("a".into()),
                TokenKind::Dot,
                TokenKind::Ident("len".into()),
                TokenKind::IntLit {
                    value: 0,
                    suffix: None,
                    raw: "0".into()
                },
                TokenKind::DotDotEq,
                TokenKind::IntLit {
                    value: 10,
                    suffix: None,
                    raw: "10".into()
                },
                TokenKind::IntLit {
                    value: 255,
                    suffix: Some("u64".into()),
                    raw: "0xFF_u64".into()
                },
                TokenKind::IntLit {
                    value: 10,
                    suffix: Some("i32".into()),
                    raw: "0b1010_i32".into()
                },
                TokenKind::FloatLit {
                    value: 0.0,
                    suffix: Some("f32".into()),
                    raw: "0.0f32".into()
                },
                TokenKind::FloatLit {
                    value: 0.015,
                    suffix: None,
                    raw: "1.5e-2".into()
                },
                TokenKind::CharLit('a'),
                TokenKind::CharLit('\n'),
                TokenKind::StrLit("hi\t".into()),
            ]
        );
    }

    #[test]
    fn test_nested_block_comments_and_line_comments() {
        let ks = kinds("let a = 1 // comment\n/* outer /* inner */ outer */ let b = 2\n");
        assert_eq!(
            ks,
            vec![
                TokenKind::KwLet,
                TokenKind::Ident("a".into()),
                TokenKind::Eq,
                TokenKind::IntLit {
                    value: 1,
                    suffix: None,
                    raw: "1".into()
                },
                TokenKind::Semi,
                TokenKind::KwLet,
                TokenKind::Ident("b".into()),
                TokenKind::Eq,
                TokenKind::IntLit {
                    value: 2,
                    suffix: None,
                    raw: "2".into()
                },
                TokenKind::Semi,
            ]
        );
    }

    #[test]
    fn test_semi_insertion_triggers_and_suppression() {
        // Attributes suppress SEMI
        let attr_ks = kinds("#gpu\n#tile(64, 64)\npub fn f() {}");
        assert!(!attr_ks.contains(&TokenKind::Semi));

        // qbit and > trigger SEMI
        let q_ks = kinds("type Q = qreg<4>\ntype B = qbit\nfn f() {}");
        assert_eq!(
            q_ks.iter().filter(|k| **k == TokenKind::Semi).count(),
            2
        );

        // CHAR_LIT triggers SEMI
        let c_ks = kinds("let c = 'a'\nreturn c\n");
        assert_eq!(
            c_ks.iter().filter(|k| **k == TokenKind::Semi).count(),
            2
        );

        // else, requires, ensures, { suppress SEMI
        let ctrl_ks = kinds("fn f() -> f64\nrequires x > 0\n{\nif a {\n1\n}\nelse {\n2\n}\n}");
        assert_eq!(
            ctrl_ks.iter().filter(|k| **k == TokenKind::Semi).count(),
            0
        );

        // Inside () and [], newlines do NOT insert SEMI
        let paren_ks = kinds("foo(\na,\nb\n)");
        assert!(!paren_ks.contains(&TokenKind::Semi));
    }

    #[test]
    fn test_lex_all_five_examples() {
        let files = [
            include_str!("../../../examples/side_by_side/01_parallel_reduce/phase.ph"),
            include_str!("../../../examples/side_by_side/02_matmul_tile/phase.ph"),
            include_str!("../../../examples/side_by_side/03_graph_pagerank/phase.ph"),
            include_str!("../../../examples/side_by_side/04_mps_autodiff/phase.ph"),
            include_str!("../../../examples/side_by_side/05_vqe_hybrid/phase.ph"),
        ];
        for (idx, src) in files.iter().enumerate() {
            let toks = tokenize(idx as u32, src).expect("example lexes cleanly");
            assert!(!toks.is_empty());
        }
    }

    #[test]
    fn test_unterminated_comment_error() {
        assert!(matches!(
            tokenize(0, "/* outer /* inner */"),
            Err(LexError::UnterminatedBlockComment { .. })
        ));
    }

    #[test]
    fn test_binary_rshift_does_not_emit_semi_while_generic_splits() {
        let bin_ks = kinds("let x = a >>\n b\n");
        // Only the final `\n` after `b` emits Semi, NOT after `>>`!
        assert_eq!(bin_ks.iter().filter(|k| **k == TokenKind::Semi).count(), 1);
        assert!(bin_ks.contains(&TokenKind::RShift));

        let gen_ks = kinds("type Nested = Vec<qreg<2>>\ntype Next = i32\n");
        assert_eq!(gen_ks.iter().filter(|k| **k == TokenKind::Semi).count(), 2);
        assert!(!gen_ks.contains(&TokenKind::RShift));
    }

    #[test]
    fn test_tilde_bitwise_not_lexing() {
        let toks = tokenize(0, "~x & ~(a | b)").expect("~ lexes cleanly");
        assert_eq!(toks[0].kind, TokenKind::Bang);
        assert_eq!(toks[0].lexeme, "~");
        assert_eq!(toks[1].kind, TokenKind::Ident("x".into()));
        assert_eq!(toks[2].kind, TokenKind::Amp);
        assert_eq!(toks[3].kind, TokenKind::Bang);
        assert_eq!(toks[3].lexeme, "~");
        assert_eq!(toks[4].kind, TokenKind::LParen);

        // ~= must NOT merge into Neq (!=)
        let neq_toks = tokenize(0, "~= 1").expect("~= lexes as separate tokens");
        assert_eq!(neq_toks[0].kind, TokenKind::Bang);
        assert_eq!(neq_toks[0].lexeme, "~");
        assert_eq!(neq_toks[1].kind, TokenKind::Eq);

        // ~ does not trigger ASI before newline
        let nl_ks = kinds("let x = ~\n1\n");
        assert_eq!(nl_ks.iter().filter(|k| **k == TokenKind::Semi).count(), 1);
    }

    #[test]
    fn test_byte_literals_normal_and_escapes() {
        let src = r"b'a' b' ' b'0' b'\n' b'\r' b'\t' b'\\' b'\'' b'\0' b'\x1b' b'\x7f'";
        let ks = kinds(src);
        let expected: Vec<(u64, &str)> = vec![
            (b'a' as u64, "b'a'"),
            (b' ' as u64, "b' '"),
            (b'0' as u64, "b'0'"),
            (b'\n' as u64, r"b'\n'"),
            (b'\r' as u64, r"b'\r'"),
            (b'\t' as u64, r"b'\t'"),
            (b'\\' as u64, r"b'\\'"),
            (b'\'' as u64, r"b'\''"),
            (0u64, r"b'\0'"),
            (0x1bu64, r"b'\x1b'"),
            (0x7fu64, r"b'\x7f'"),
        ];
        assert_eq!(ks.len(), expected.len());
        for (tok, (val, raw)) in ks.iter().zip(expected.iter()) {
            assert_eq!(
                tok,
                &TokenKind::IntLit {
                    value: u128::from(*val),
                    suffix: Some("u8".into()),
                    raw: (*raw).into(),
                }
            );
        }

        // Byte literals trigger ASI at newline just like other literals
        let asi_ks = kinds("let c = b' '\nreturn c\n");
        assert_eq!(asi_ks.iter().filter(|k| **k == TokenKind::Semi).count(), 2);

        // Regular identifiers starting with 'b' remain untouched
        let id_ks = kinds("let b = 1\nlet byte = b + 2\n");
        assert!(id_ks.contains(&TokenKind::Ident("b".into())));
        assert!(id_ks.contains(&TokenKind::Ident("byte".into())));
    }

    #[test]
    fn test_byte_literals_fail_closed() {
        // Empty byte literal
        assert!(matches!(
            tokenize(0, "b''"),
            Err(LexError::InvalidCharLiteral { .. })
        ));
        // Multi-char byte literal
        assert!(matches!(
            tokenize(0, "b'ab'"),
            Err(LexError::InvalidCharLiteral { .. })
        ));
        // Multi-char after escape
        assert!(matches!(
            tokenize(0, r"b'\nx'"),
            Err(LexError::InvalidCharLiteral { .. })
        ));
        // Non-ASCII hex escape b'\xc3' and b'\x80'
        assert!(matches!(
            tokenize(0, r"b'\xc3'"),
            Err(LexError::InvalidCharLiteral { .. })
        ));
        assert!(matches!(
            tokenize(0, r"b'\x80'"),
            Err(LexError::InvalidCharLiteral { .. })
        ));
        // Raw non-ASCII UTF-8 character
        assert!(matches!(
            tokenize(0, "b'\u{00e9}'"),
            Err(LexError::InvalidCharLiteral { .. })
        ));
        // Unicode escape rejected in byte literal
        assert!(matches!(
            tokenize(0, r"b'\u{41}'"),
            Err(LexError::InvalidEscape { ch: 'u', .. })
        ));
        // Unterminated byte literals
        assert!(matches!(
            tokenize(0, "b'a"),
            Err(LexError::UnterminatedChar { .. })
        ));
        assert!(matches!(
            tokenize(0, "b'"),
            Err(LexError::UnterminatedChar { .. })
        ));
        assert!(matches!(
            tokenize(0, "b'a\n'"),
            Err(LexError::UnterminatedChar { .. })
        ));
    }

    #[test]
    fn test_multiline_and_or_plus_suppress_semi() {
        let and_ks = kinds("let ok = a\n  && b\n  && c\n");
        assert_eq!(
            and_ks.iter().filter(|k| **k == TokenKind::Semi).count(),
            1
        );

        let or_ks = kinds("let ok = a\n  || b\n  || c\n");
        assert_eq!(
            or_ks.iter().filter(|k| **k == TokenKind::Semi).count(),
            1
        );

        let plus_ks = kinds("let sum = x\n  + y\n  + z\n");
        assert_eq!(
            plus_ks.iter().filter(|k| **k == TokenKind::Semi).count(),
            1
        );

        // Multiline requires clause with leading &&
        let req_ks = kinds("fn f(a: i64, b: i64) -> i64\n  requires a > 0\n  && b > 0\n{\n  a + b\n}\n");
        assert_eq!(
            req_ks.iter().filter(|k| **k == TokenKind::Semi).count(),
            1
        );
    }

    #[test]
    fn test_octal_literals_and_invalid_fail_closed() {
        let toks = tokenize(0, "0o100644u32 0o755 0O7_5_5i64 0o0").expect("octal literals lex");
        assert!(matches!(
            &toks[0].kind,
            TokenKind::IntLit { value: 0o100644, suffix: Some(s), .. } if s == "u32"
        ));
        assert!(matches!(
            &toks[1].kind,
            TokenKind::IntLit { value: 0o755, suffix: None, .. }
        ));
        assert!(matches!(
            &toks[2].kind,
            TokenKind::IntLit { value: 0o755, suffix: Some(s), .. } if s == "i64"
        ));
        assert!(matches!(
            &toks[3].kind,
            TokenKind::IntLit { value: 0, suffix: None, .. }
        ));

        for bad in ["0o", "0O", "0o_", "0o8", "0o9", "0o78", "0o19"] {
            assert!(
                matches!(tokenize(0, bad), Err(LexError::InvalidNumber { .. })),
                "expected InvalidNumber for {bad:?}"
            );
        }
    }

    #[test]
    fn test_pipe_caret_rshift_percent_eq_lexing() {
        let toks = tokenize(0, "a |= b\nc ^= d\ne >>= 1\nf %= 3\n").expect("ops2 lex cleanly");
        assert_eq!(toks[1].kind, TokenKind::PipeEq);
        assert_eq!(toks[1].lexeme, "|=");
        assert_eq!(toks[5].kind, TokenKind::CaretEq);
        assert_eq!(toks[5].lexeme, "^=");
        assert_eq!(toks[9].kind, TokenKind::RShiftEq);
        assert_eq!(toks[9].lexeme, ">>=");
        assert_eq!(toks[13].kind, TokenKind::PercentEq);
        assert_eq!(toks[13].lexeme, "%=");

        // Neighboring tokens stay distinct
        let sep = tokenize(0, "a |> b || c >> d ^ e % f").expect("neighbors lex cleanly");
        assert_eq!(sep[1].lexeme, "|>");
        assert_eq!(sep[3].kind, TokenKind::OrOr);
        assert_eq!(sep[5].kind, TokenKind::RShift);
        assert_eq!(sep[7].kind, TokenKind::Caret);
        assert_eq!(sep[9].kind, TokenKind::Percent);
    }

    #[test]
    fn test_amp_eq_and_lshift_eq_and_byte_char_lexing() {
        let toks = tokenize(0, "x &= 3\ny <<= 2\nb'A'\n").expect("ops lex cleanly");
        assert_eq!(toks[1].kind, TokenKind::AmpEq);
        assert_eq!(toks[1].lexeme, "&=");
        assert_eq!(toks[5].kind, TokenKind::LShiftEq);
        assert_eq!(toks[5].lexeme, "<<=");
        assert!(matches!(toks[8].kind, TokenKind::IntLit { value: 65, .. }));
    }

    #[test]
    fn test_multiline_as_range_and_pipe_suppress_semi() {
        let as_ks = kinds("let x = a as i32\n  as i64\nx\n");
        assert_eq!(
            as_ks.iter().filter(|k| **k == TokenKind::Semi).count(),
            2
        );

        let range_ks = kinds("for i in 0\n  ..b { s += i }\n");
        assert_eq!(
            range_ks.iter().filter(|k| **k == TokenKind::Semi).count(),
            1
        );

        let range_eq_ks = kinds("for i in 0\n  ..=b { s += i }\n");
        assert_eq!(
            range_eq_ks.iter().filter(|k| **k == TokenKind::Semi).count(),
            1
        );

        let pipe_ks = kinds("let x = a\n  | b\n  | 8\nx\n");
        assert_eq!(
            pipe_ks.iter().filter(|k| **k == TokenKind::Semi).count(),
            2
        );

        // Bitwise-OR continuations that contain |>, |=, comments, strings, chars, or expr ops MUST suppress ASI
        for src in [
            "a\n  | b |> f\n",
            "a\n  | b |= c\n",
            "a\n  | b // x | y\n",
            "a\n  | b /* | */\n",
            "a\n  | f(\"x|y\")\n",
            "a\n  | '|'\n",
            "a\n  | b + c | d\n",
        ] {
            let ks = kinds(src);
            assert_eq!(
                ks.iter().filter(|k| **k == TokenKind::Semi).count(),
                1,
                "expected ASI suppressed before | in: {src:?}"
            );
        }

        // Closures on a new line MUST still receive ASI after the previous statement
        for src in [
            "let a = 1\n|x| x + 1\n",
            "let a = 1\n|x: i64| { x + 1 }\n",
            "let a = 1\n|x: i64, y: i64| x + y\n",
        ] {
            let ks = kinds(src);
            assert_eq!(
                ks.iter().filter(|k| **k == TokenKind::Semi).count(),
                2,
                "expected ASI inserted before closure in: {src:?}"
            );
        }
    }

    #[test]
    fn test_pipe_operator_lexing_and_multiline_asi() {
        let toks = tokenize(0, "a |> f |> g(2)").expect("|> lexes cleanly");
        assert_eq!(toks[0].kind, TokenKind::Ident("a".into()));
        assert_eq!(toks[1].kind, TokenKind::Pipe);
        assert_eq!(toks[1].lexeme, "|>");
        assert_eq!(toks[2].kind, TokenKind::Ident("f".into()));
        assert_eq!(toks[3].kind, TokenKind::Pipe);
        assert_eq!(toks[3].lexeme, "|>");

        // Multiline leading |> suppresses ASI before |>
        let ml = tokenize(0, "let y = x\n  |> f\n  |> g(2)\nlet z = y\n")
            .expect("multiline |> lexes cleanly");
        assert_eq!(
            ml.iter().filter(|t| t.kind == TokenKind::Semi).count(),
            2
        );
        assert_eq!(
            ml.iter()
                .filter(|t| t.kind == TokenKind::Pipe && t.lexeme == "|>")
                .count(),
            2
        );

        // Trailing |> before newline also does not emit ASI
        let trail = tokenize(0, "let y = x |>\n  f\n").expect("trailing |> lexes cleanly");
        assert_eq!(
            trail.iter().filter(|t| t.kind == TokenKind::Semi).count(),
            1
        );

        // Single | closure on a new line STILL receives ASI after previous statement
        let cls = tokenize(0, "let a = 1\n|x| x + 1\n").expect("newline closure lexes cleanly");
        assert_eq!(
            cls.iter().filter(|t| t.kind == TokenKind::Semi).count(),
            2
        );

        // Spaced `| >` stays separate Pipe and Gt, `||>` stays OrOr then Gt, `|x| > 0` intact
        let spaced = tokenize(0, "a | > b").expect("spaced | > lexes");
        assert_eq!(spaced[1].kind, TokenKind::Pipe);
        assert_eq!(spaced[1].lexeme, "|");
        assert_eq!(spaced[2].kind, TokenKind::Gt);

        let or_gt = tokenize(0, "||>").expect("||> lexes as OrOr + Gt");
        assert_eq!(or_gt[0].kind, TokenKind::OrOr);
        assert_eq!(or_gt[1].kind, TokenKind::Gt);

        let pipe_closure = tokenize(0, "x |> |v| v + 1").expect("x |> |v| v + 1 lexes");
        assert_eq!(pipe_closure[1].lexeme, "|>");
        assert_eq!(pipe_closure[2].lexeme, "|");
        assert_eq!(pipe_closure[3].kind, TokenKind::Ident("v".into()));
        assert_eq!(pipe_closure[4].lexeme, "|");
    }

    #[test]
    fn test_saw_as_does_not_leak_into_rshift_and_preserves_cast_types() {
        // Reproducer from apps/phase_compress/compress.ph:10-15
        let repro = "fn f(g: &[u8], a: usize, k: i64, mut v: i64) {\n  let x = (g[a] as i64) & ((1 << k) - 1)\n  while a * 8 < k {\n    v = v >> 8\n  }\n}\n";
        let ks = kinds(repro);
        assert_eq!(
            ks.iter().filter(|k| **k == TokenKind::RShift).count(),
            1,
            "v >> 8 must remain RShift after (g[a] as i64) & ((1 << k) - 1)"
        );
        assert_eq!(
            ks.iter().filter(|k| **k == TokenKind::Gt).count(),
            0,
            "v >> 8 must not split into Gt, Gt"
        );

        // Pointer casts to scalar types also must not leak SawAs into later parens
        let ptr_scalar = "let p = (x as *mut u8) & ((1 << k) - 1)\nwhile a < k {\n  v = v >> 8\n}\n";
        let pks = kinds(ptr_scalar);
        assert_eq!(pks.iter().filter(|k| **k == TokenKind::RShift).count(), 1);
        assert_eq!(pks.iter().filter(|k| **k == TokenKind::Gt).count(), 0);

        // Valid parenthesized cast types with nested generics still split `>>`, then reset on `)`
        let paren_cast = "let y = (x as (Vec<Option<i32>>))\nif a < b {\n  v = v >> 8\n}\n";
        let cks = kinds(paren_cast);
        assert_eq!(cks.iter().filter(|k| **k == TokenKind::Gt).count(), 2);
        assert_eq!(cks.iter().filter(|k| **k == TokenKind::RShift).count(), 1);

        // Valid pointer-to-parenthesized generic cast type still splits `>>`, then resets on `)`
        let ptr_paren = "let y = x as *mut (Vec<Option<i32>>)\nif a < b { v = v >> 8 }\n";
        let ppks = kinds(ptr_paren);
        assert_eq!(ppks.iter().filter(|k| **k == TokenKind::Gt).count(), 2);
        assert_eq!(ppks.iter().filter(|k| **k == TokenKind::RShift).count(), 1);

        // Parenthesized cast inside a call argument resets on its matching `)`
        let in_call = "foo(x as (Vec<Option<i32>>), a < b && (v >> 8) == 0)\n";
        let icks = kinds(in_call);
        assert_eq!(icks.iter().filter(|k| **k == TokenKind::Gt).count(), 2);
        assert_eq!(icks.iter().filter(|k| **k == TokenKind::RShift).count(), 1);

        // Tuple cast `as (T, U)` followed by `<` and `>>`
        let tuple_cast = "let t = x as (i64, u64)\nif a < b { v = v >> 8 }\n";
        let tks = kinds(tuple_cast);
        assert_eq!(tks.iter().filter(|k| **k == TokenKind::RShift).count(), 1);
        assert_eq!(tks.iter().filter(|k| **k == TokenKind::Gt).count(), 0);

        // `as Fn(...)` (non-`(` after `as`) resets SawAs and never leaks InType
        let fn_cast = "let f = x as Fn(i32)\nif a < b { v = v >> 8 }\n";
        let fks = kinds(fn_cast);
        assert_eq!(fks.iter().filter(|k| **k == TokenKind::RShift).count(), 1);
        assert_eq!(fks.iter().filter(|k| **k == TokenKind::Gt).count(), 0);
    }

    #[test]
    fn wide_u128_and_i128_literals_and_overflow_fail_closed() {
        let expect_int = |src: &str, expected_val: u128, expected_suffix: Option<&str>| {
            let toks = tokenize(0, src).unwrap_or_else(|e| panic!("failed to lex `{src}`: {e:?}"));
            match &toks[0].kind {
                TokenKind::IntLit { value, suffix, .. } => {
                    assert_eq!(*value, expected_val, "value mismatch for `{src}`");
                    assert_eq!(suffix.as_deref(), expected_suffix, "suffix mismatch for `{src}`");
                }
                other => panic!("expected IntLit for `{src}`, got {other:?}"),
            }
        };

        // Full 128-bit hex with underscores
        expect_int(
            "0xFFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFFu128",
            u128::MAX,
            Some("u128"),
        );
        // i128::MAX decimal
        expect_int(
            "170141183460469231731687303715884105727i128",
            i128::MAX as u128,
            Some("i128"),
        );
        // |i128::MIN| decimal (negated in HIR/codegen)
        expect_int(
            "170141183460469231731687303715884105728i128",
            1u128 << 127,
            Some("i128"),
        );
        // Full 128-bit binary with underscores (159 chars total including 0b and underscores)
        expect_int(
            "0b1111_1111_1111_1111_1111_1111_1111_1111_1111_1111_1111_1111_1111_1111_1111_1111_1111_1111_1111_1111_1111_1111_1111_1111_1111_1111_1111_1111_1111_1111_1111_1111u128",
            u128::MAX,
            Some("u128"),
        );
        // Full 128-bit octal
        expect_int(
            "0o3777777777777777777777777777777777777777777u128",
            u128::MAX,
            Some("u128"),
        );
        // Above u64::MAX
        expect_int("0x1_0000_0000_0000_0000", (u64::MAX as u128) + 1, None);

        // Overflow past u128::MAX must fail closed
        for bad in [
            "340282366920938463463374607431768211456",
            "340282366920938463463374607431768211456u128",
            "0x1_0000_0000_0000_0000_0000_0000_0000_0000u128",
            "0o4000000000000000000000000000000000000000000u128",
            "0b1_0000_0000_0000_0000_0000_0000_0000_0000_0000_0000_0000_0000_0000_0000_0000_0000_0000_0000_0000_0000_0000_0000_0000_0000_0000_0000_0000_0000_0000_0000_0000_0000u128",
        ] {
            assert!(
                tokenize(0, bad).is_err(),
                "expected overflow lex error for `{bad}`"
            );
        }
    }
}
