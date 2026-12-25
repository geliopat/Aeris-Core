//! Hand-rolled RE2-subset regular expressions for GEOSITE lists.
//!
//! Why hand-rolled (D-40): the owner's `GeoSite.dat` corpus carries 367
//! regex patterns in full RE2 syntax; promoting a regex crate from the
//! dev-dependency tree into the runtime graph would be a disproportionate
//! dependency-policy change for that volume, so the subset below is a
//! clean-room implementation verified against the corpus (env-gated test).
//!
//! # Semantics (reference parity)
//!
//! The reference (`Mihomo af0c8cd6`, `component/geodata/strmatcher`)
//! compiles each pattern with Go's `regexp` and matches with
//! `MatchString` — an unanchored, case-sensitive leftmost search. This
//! matcher reproduces exactly that: every start offset is tried, matching
//! is case-sensitive, and the result is existence-only (no captures).
//!
//! # Supported subset
//!
//! - literals and escaped punctuation (`\.` `\\` `\+` …);
//! - `.` (any character except `\n`, RE2 default);
//! - anchors `^` (start of text) and `$` (end of text — Go semantics: no
//!   match before a trailing newline);
//! - character classes `[...]`: leading `^` negation, ranges `a-z`,
//!   shortcuts `\d \D \w \W \s \S` (ASCII sets, RE2 default — uppercase
//!   letters are the complement member), control escapes
//!   (`\n \r \t \f \v \a`), escaped punctuation, `]` as first char is a
//!   literal, `-` literal when adjacent to `]`;
//! - groups `(...)` and alternation `|` (including empty branches);
//! - quantifiers `* + ? {m} {m,} {m,n}`, greedy (default) and lazy (`?`
//!   suffix); counts capped at [`MAX_REPEAT_UNROLL`] (compile-time reject);
//! - patterns longer than [`MAX_PATTERN_LEN`] or nested deeper than
//!   [`MAX_PARSE_DEPTH`] are rejected.
//!
//! # Rejected at compile time (fail-closed, documented divergences)
//!
//! RE2 features outside the subset fail [`Regex::new`] instead of loading:
//! inline flags / lookaround / named & non-capturing groups (`(?...)`),
//! word boundaries (`\b \B`), anchors (`\A \z`), quoted runs (`\Q...\E`),
//! hex/unicode/octal escapes (`\x \u \U \p \0...`), backreferences
//! (`\1`-`\9`), POSIX classes (`[[:alpha:]]`), ranges whose endpoints are
//! class shortcuts, repeat bodies that can match empty (e.g. `(a|)*` —
//! such bodies loop forever under backtracking), `min > max` bounds, and
//! counts beyond the unroll cap. The reference would accept some of these;
//! a geodata file using them fails activation loudly instead of matching
//! silently-wrong — the corpus (367 patterns) is fully inside the subset
//! (verified by the env-gated corpus test).
//!
//! # Runtime bounds
//!
//! Matching is backtracking (not RE2's NFA simulation). Two guards bound
//! the worst case: a total step budget of [`STEP_BUDGET`] across the whole
//! search and a recursion-depth cap of [`MAX_VM_DEPTH`]. Exhausting either
//! yields "no match" (the rule simply does not fire; routing falls through
//! to the next rule). Legitimate corpus patterns on domain-length inputs
//! stay far below both caps.

use std::cell::Cell;

/// Total backtracking steps allowed per `is_match` call (across all start
/// offsets). Domain-length inputs with corpus patterns need orders of
/// magnitude less; exceeding the budget means a pathological pattern.
const STEP_BUDGET: u32 = 65_536;

/// Maximum recursion depth of the matching VM (stack-overflow guard; VM
/// frames are a few hundred bytes, so 1024 stays well inside the default
/// thread stack). Legitimate patterns nest far below this; exhausting it
/// yields "no match".
const MAX_VM_DEPTH: usize = 1_024;

/// Maximum pattern length accepted by the parser.
const MAX_PATTERN_LEN: usize = 4_096;

/// Maximum group/alternative nesting depth accepted by the parser.
const MAX_PARSE_DEPTH: usize = 128;

/// Maximum iterations a bounded repeat may demand (unroll cap).
const MAX_REPEAT_UNROLL: u32 = 1_024;

/// Compile-time failure of a pattern outside the supported subset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegexError {
    /// A construct RE2 knows but the Aeris subset does not (see the module
    /// docs for the full list).
    Unsupported(&'static str),
    /// A backslash followed by a character that is neither a supported
    /// escape nor escapable punctuation (includes `\1`-`\9`
    /// backreferences and the `\b \B \A \z \x \u \p` RE2 forms).
    BadEscape(char),
    /// `(` without a closing `)`.
    UnclosedGroup,
    /// `[` without a closing `]`.
    UnclosedClass,
    /// A character-class range with an out-of-order endpoint or a class
    /// shortcut as a range endpoint.
    BadClassRange,
    /// A quantifier with no atom to repeat (e.g. a leading `*` or `a**`).
    MissingRepeatArgument,
    /// A repeat body that can match the empty string (e.g. `(a|)*`).
    EmptyRepeatBody,
    /// `{m,n}` with `m > n`.
    BadRepeatBounds { min: u32, max: u32 },
    /// A repeat count beyond the unroll cap.
    RepeatTooLarge,
    /// The pattern exceeds [`MAX_PATTERN_LEN`] characters.
    PatternTooLong,
    /// Group/alternative nesting exceeds [`MAX_PARSE_DEPTH`].
    NestingTooDeep,
    /// The pattern ended mid-token (trailing backslash, dangling escape).
    UnexpectedEnd,
}

impl std::fmt::Display for RegexError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unsupported(what) => write!(f, "regex: unsupported construct: {what}"),
            Self::BadEscape(c) => write!(f, "regex: invalid escape sequence \\{c}"),
            Self::UnclosedGroup => write!(f, "regex: missing closing )"),
            Self::UnclosedClass => write!(f, "regex: missing closing ]"),
            Self::BadClassRange => write!(f, "regex: invalid character class range"),
            Self::MissingRepeatArgument => write!(f, "regex: missing repeat argument"),
            Self::EmptyRepeatBody => write!(f, "regex: repeat body can match empty string"),
            Self::BadRepeatBounds { min, max } => {
                write!(f, "regex: repeat bounds {min}..{max} are out of order")
            }
            Self::RepeatTooLarge => write!(f, "regex: repeat count exceeds the unroll cap"),
            Self::PatternTooLong => write!(f, "regex: pattern exceeds the length cap"),
            Self::NestingTooDeep => write!(f, "regex: nesting exceeds the depth cap"),
            Self::UnexpectedEnd => write!(f, "regex: pattern ended mid-token"),
        }
    }
}

impl std::error::Error for RegexError {}

/// A compiled regular expression (existence-only matching, no captures).
#[derive(Debug, Clone)]
pub struct Regex {
    pattern: String,
    program: Vec<Inst>,
    classes: Vec<ClassSpec>,
}

/// One instruction of the compiled program (Thompson-style, backtracked).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Inst {
    /// Match one literal character.
    Char(char),
    /// `.` — any character except `\n`.
    Any,
    /// Character class by index into the class table.
    Class(u16),
    /// `^` — start of text.
    Start,
    /// `$` — end of text (Go semantics).
    End,
    /// Priority choice: try the first target, then the second.
    Split(usize, usize),
    /// Unconditional jump.
    Jmp(usize),
    /// Dead end: this thread of control dies. The last alternation split
    /// falls through to it — reaching `Fail` means every branch failed.
    Fail,
    /// Whole-pattern success.
    Match,
}

/// One character-class member: an inclusive range, or a shortcut set
/// (`\d \w \s`) evaluated as a whole — possibly complemented (`\D \W \S`).
/// A complement cannot be decomposed into union-of-members semantics (the
/// complement of a union of ranges is an intersection), hence the dedicated
/// variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClassMember {
    In(char, char),
    /// Shortcut kind (lowercase `'d' | 'w' | 's'`) plus the complement flag
    /// contributed by an uppercase letter in the source pattern.
    Shortcut(char, bool),
}

impl ClassMember {
    fn contains(self, c: char) -> bool {
        match self {
            Self::In(lo, hi) => c >= lo && c <= hi,
            Self::Shortcut(kind, negated) => in_shortcut(kind, c) != negated,
        }
    }
}

/// A character class: members plus the optional leading-`^` negation.
/// Membership = (any member contains) XOR negated.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ClassSpec {
    members: Vec<ClassMember>,
    negated: bool,
}

impl ClassSpec {
    fn contains(&self, c: char) -> bool {
        let inside = self.members.iter().any(|&m| m.contains(c));
        inside != self.negated
    }
}

/// Membership test for a base shortcut set (RE2 defaults: `\w` is
/// ASCII-only, `\s` is the Perl whitespace set). `kind` is lowercase.
fn in_shortcut(kind: char, c: char) -> bool {
    match kind {
        'd' => c.is_ascii_digit(),
        'w' => c.is_ascii_alphanumeric() || c == '_',
        's' => matches!(c, '\t' | '\n' | '\u{C}' | '\r' | ' '),
        // Defensive: members are only built via `shortcut_members`, which
        // lowercases the d/w/s vocabulary, so this arm cannot fire.
        _ => false,
    }
}

/// Build the member for a shortcut class letter: `\d` → plain set, `\D` →
/// complement (and likewise for `w`/`s`).
fn shortcut_members(kind: char) -> Vec<ClassMember> {
    let base = kind.to_ascii_lowercase();
    vec![ClassMember::Shortcut(base, kind.is_uppercase())]
}

/// AST node (parser output, before compilation to instructions).
#[derive(Debug, Clone)]
enum Ast {
    /// One or more alternation branches.
    Alt(Vec<Ast>),
    /// Concatenation (possibly empty).
    Seq(Vec<Ast>),
    /// Bounded/unbounded repetition.
    Rep {
        inner: Box<Ast>,
        min: u32,
        max: Option<u32>,
        greedy: bool,
    },
    /// Literal character.
    Lit(char),
    /// `.`
    Dot,
    /// Character class.
    Class(ClassSpec),
    /// `^`
    Start,
    /// `$`
    End,
    /// Capturing group (captures are irrelevant for existence matching).
    Group(Box<Ast>),
}

impl Regex {
    /// Compiles `pattern` into the supported subset. See the module docs
    /// for the accepted/rejected constructs.
    pub fn new(pattern: &str) -> Result<Self, RegexError> {
        if pattern.chars().count() > MAX_PATTERN_LEN {
            return Err(RegexError::PatternTooLong);
        }
        let chars: Vec<char> = pattern.chars().collect();
        let mut parser = Parser {
            chars: &chars,
            pos: 0,
            depth: 0,
        };
        let ast = parser.parse_alt()?;
        if parser.pos != chars.len() {
            // A stray `)` at top level (parse_seq stops there); Go reports
            // this shape as a missing closing paren.
            return Err(RegexError::UnclosedGroup);
        }
        let mut compiler = Compiler {
            program: Vec::new(),
            classes: Vec::new(),
        };
        compiler.compile_ast(&ast)?;
        compiler.program.push(Inst::Match);
        Ok(Self {
            pattern: pattern.to_owned(),
            program: compiler.program,
            classes: compiler.classes,
        })
    }

    /// The original pattern text.
    pub fn pattern(&self) -> &str {
        &self.pattern
    }

    /// Whether any substring of `input` matches (Go `MatchString`
    /// semantics: unanchored leftmost search, case-sensitive).
    pub fn is_match(&self, input: &str) -> bool {
        let chars: Vec<char> = input.chars().collect();
        let mut budget = Cell::new(STEP_BUDGET);
        (0..=chars.len()).any(|start| self.run(0, start, 0, &chars, &mut budget).is_some())
    }

    /// Backtracking VM step: the program continuation from `pc` must match
    /// `input[pos..]`. Returns the end offset on success.
    fn run(
        &self,
        pc: usize,
        pos: usize,
        depth: usize,
        input: &[char],
        budget: &mut Cell<u32>,
    ) -> Option<usize> {
        if depth > MAX_VM_DEPTH {
            return None;
        }
        let remaining = budget.get();
        if remaining == 0 {
            return None;
        }
        budget.set(remaining - 1);
        match self.program[pc] {
            Inst::Match => Some(pos),
            Inst::Char(c) => {
                if input.get(pos) == Some(&c) {
                    self.run(pc + 1, pos + 1, depth + 1, input, budget)
                } else {
                    None
                }
            }
            Inst::Any => match input.get(pos) {
                Some(&ch) if ch != '\n' => self.run(pc + 1, pos + 1, depth + 1, input, budget),
                _ => None,
            },
            Inst::Class(idx) => {
                let class = &self.classes[usize::from(idx)];
                match input.get(pos) {
                    Some(&ch) if class.contains(ch) => {
                        self.run(pc + 1, pos + 1, depth + 1, input, budget)
                    }
                    _ => None,
                }
            }
            Inst::Start => {
                if pos == 0 {
                    self.run(pc + 1, pos, depth + 1, input, budget)
                } else {
                    None
                }
            }
            Inst::End => {
                if pos == input.len() {
                    self.run(pc + 1, pos, depth + 1, input, budget)
                } else {
                    None
                }
            }
            Inst::Split(a, b) => self
                .run(a, pos, depth + 1, input, budget)
                .or_else(|| self.run(b, pos, depth + 1, input, budget)),
            Inst::Jmp(t) => self.run(t, pos, depth + 1, input, budget),
            Inst::Fail => None,
        }
    }
}

// ---------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------

struct Parser<'a> {
    chars: &'a [char],
    pos: usize,
    depth: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn peek_at(&self, offset: usize) -> Option<char> {
        self.chars.get(self.pos + offset).copied()
    }

    fn bump(&mut self) -> Option<char> {
        let c = self.peek();
        if c.is_some() {
            self.pos += 1;
        }
        c
    }

    /// `alt := seq ('|' seq)*`
    fn parse_alt(&mut self) -> Result<Ast, RegexError> {
        self.depth += 1;
        if self.depth > MAX_PARSE_DEPTH {
            self.depth -= 1;
            return Err(RegexError::NestingTooDeep);
        }
        let result = self.parse_alt_inner();
        self.depth -= 1;
        result
    }

    fn parse_alt_inner(&mut self) -> Result<Ast, RegexError> {
        let mut branches = vec![self.parse_seq()?];
        while self.peek() == Some('|') {
            self.bump();
            branches.push(self.parse_seq()?);
        }
        if branches.len() == 1 {
            Ok(branches.pop().expect("one branch"))
        } else {
            Ok(Ast::Alt(branches))
        }
    }

    /// `seq := rep*`
    fn parse_seq(&mut self) -> Result<Ast, RegexError> {
        let mut items = Vec::new();
        while let Some(c) = self.peek() {
            if c == '|' || c == ')' {
                break;
            }
            items.push(self.parse_rep()?);
        }
        if items.len() == 1 {
            Ok(items.pop().expect("one item"))
        } else {
            Ok(Ast::Seq(items))
        }
    }

    /// `rep := atom quantifier?`
    fn parse_rep(&mut self) -> Result<Ast, RegexError> {
        let atom = self.parse_atom()?;
        match self.parse_quantifier()? {
            Some((min, max, greedy)) => Ok(Ast::Rep {
                inner: Box::new(atom),
                min,
                max,
                greedy,
            }),
            None => Ok(atom),
        }
    }

    /// Parses `* + ? {m} {m,} {m,n}` plus the optional lazy `?` suffix.
    /// A malformed `{...}` is left untouched (the brace becomes a literal,
    /// Go/PCRE behavior). Returns `None` when no quantifier follows.
    fn parse_quantifier(&mut self) -> Result<Option<(u32, Option<u32>, bool)>, RegexError> {
        let bounds = match self.peek() {
            Some('*') => {
                self.bump();
                Some((0, None))
            }
            Some('+') => {
                self.bump();
                Some((1, None))
            }
            Some('?') => {
                self.bump();
                Some((0, Some(1)))
            }
            Some('{') => self.parse_brace_repeat()?,
            _ => None,
        };
        let Some((min, max)) = bounds else {
            return Ok(None);
        };
        let mut greedy = true;
        if self.peek() == Some('?') {
            self.bump();
            greedy = false;
        }
        self.validate_repeat_bounds(min, max)?;
        Ok(Some((min, max, greedy)))
    }

    /// `{m}` / `{m,}` / `{m,n}` after `{`; restores the position and
    /// returns `Ok(None)` for a malformed construct.
    fn parse_brace_repeat(&mut self) -> Result<Option<(u32, Option<u32>)>, RegexError> {
        debug_assert_eq!(self.peek(), Some('{'));
        let save = self.pos;
        self.bump(); // '{'
        let min = match self.parse_digit_run() {
            Some(digits) => digits,
            None => {
                self.pos = save;
                return Ok(None);
            }
        };
        let max = if self.peek() == Some(',') {
            self.bump();
            match self.peek() {
                Some('}') => None,
                Some(c) if c.is_ascii_digit() => match self.parse_digit_run() {
                    Some(digits) => Some(digits),
                    // Defensive: the digit guard above guarantees the run
                    // consumes at least one digit, so `None` cannot fire.
                    None => {
                        self.pos = save;
                        return Ok(None);
                    }
                },
                _ => {
                    self.pos = save;
                    return Ok(None);
                }
            }
        } else {
            match self.peek() {
                Some('}') => Some(min),
                _ => {
                    self.pos = save;
                    return Ok(None);
                }
            }
        };
        // The closing `}` terminates the construct. A malformed tail (e.g.
        // `a{2x`) restores the position so the brace stays literal
        // (Go/PCRE behavior for `{` without a well-formed bound).
        if self.bump() != Some('}') {
            self.pos = save;
            return Ok(None);
        }
        Ok(Some((min, max)))
    }

    /// A run of ASCII digits with saturation (oversized counts are
    /// rejected by the bounds check).
    fn parse_digit_run(&mut self) -> Option<u32> {
        let mut value: u64 = 0;
        let mut any = false;
        while let Some(c) = self.peek() {
            if !c.is_ascii_digit() {
                break;
            }
            self.bump();
            any = true;
            value = value
                .saturating_mul(10)
                .saturating_add(u64::from(c as u8 - b'0'));
        }
        if any {
            Some(u32::try_from(value).unwrap_or(u32::MAX))
        } else {
            None
        }
    }

    fn validate_repeat_bounds(&self, min: u32, max: Option<u32>) -> Result<(), RegexError> {
        if min > MAX_REPEAT_UNROLL {
            return Err(RegexError::RepeatTooLarge);
        }
        if let Some(max) = max {
            if min > max {
                return Err(RegexError::BadRepeatBounds { min, max });
            }
            if max - min > MAX_REPEAT_UNROLL {
                return Err(RegexError::RepeatTooLarge);
            }
        }
        Ok(())
    }

    fn parse_atom(&mut self) -> Result<Ast, RegexError> {
        let c = self.peek().ok_or(RegexError::UnexpectedEnd)?;
        match c {
            '(' => {
                self.bump();
                if self.peek() == Some('?') {
                    return Err(RegexError::Unsupported(
                        "inline flags, lookaround, named/non-capturing groups",
                    ));
                }
                let inner = self.parse_alt()?;
                if self.bump() != Some(')') {
                    return Err(RegexError::UnclosedGroup);
                }
                Ok(Ast::Group(Box::new(inner)))
            }
            '[' => {
                self.bump();
                self.parse_class()
            }
            '.' => {
                self.bump();
                Ok(Ast::Dot)
            }
            '^' => {
                self.bump();
                Ok(Ast::Start)
            }
            '$' => {
                self.bump();
                Ok(Ast::End)
            }
            // A quantifier where an atom belongs (`*a`, `a**`): nothing to
            // repeat — Go rejects these too.
            '*' | '+' | '?' => Err(RegexError::MissingRepeatArgument),
            _ => {
                self.bump();
                if c == '\\' {
                    self.parse_escape()
                } else {
                    Ok(Ast::Lit(c))
                }
            }
        }
    }

    /// Escape sequence after a backslash (the backslash is consumed).
    fn parse_escape(&mut self) -> Result<Ast, RegexError> {
        let c = self.bump().ok_or(RegexError::UnexpectedEnd)?;
        match c {
            'd' | 'D' | 'w' | 'W' | 's' | 'S' => Ok(Ast::Class(ClassSpec {
                members: shortcut_members(c),
                negated: false,
            })),
            'n' => Ok(Ast::Lit('\n')),
            'r' => Ok(Ast::Lit('\r')),
            't' => Ok(Ast::Lit('\t')),
            'f' => Ok(Ast::Lit('\u{C}')),
            'v' => Ok(Ast::Lit('\u{B}')),
            'a' => Ok(Ast::Lit('\u{7}')),
            // Escaped punctuation is a literal; anything else after a
            // backslash is invalid (includes backreferences and the RE2
            // forms outside the subset: \b \B \A \z \Q \E \x \u \U \p).
            c if !c.is_ascii_alphanumeric() => Ok(Ast::Lit(c)),
            _ => Err(RegexError::BadEscape(c)),
        }
    }

    /// Character class body after `[` (the `[` is consumed).
    fn parse_class(&mut self) -> Result<Ast, RegexError> {
        let negated = if self.peek() == Some('^') {
            self.bump();
            true
        } else {
            false
        };
        let mut members: Vec<ClassMember> = Vec::new();
        let mut first = true;
        loop {
            let c = self.peek().ok_or(RegexError::UnclosedClass)?;
            if c == ']' {
                if first {
                    // `]` as the first character is a literal (POSIX rule);
                    // only the very first position counts, so clear the flag.
                    self.bump();
                    members.push(ClassMember::In(']', ']'));
                    first = false;
                    continue;
                }
                self.bump();
                break;
            }
            if c == '[' && self.peek_at(1) == Some(':') {
                return Err(RegexError::Unsupported("POSIX character class"));
            }
            // A class shortcut is a standalone member (it cannot anchor a
            // range).
            if c == '\\' && matches!(self.peek_at(1), Some('d' | 'D' | 'w' | 'W' | 's' | 'S')) {
                let kind = self.peek_at(1).expect("checked above");
                self.bump();
                self.bump();
                members.extend(shortcut_members(kind));
                if self.peek() == Some('-') && self.peek_at(1).is_some_and(|n| n != ']') {
                    return Err(RegexError::BadClassRange);
                }
                first = false;
                continue;
            }
            let lo = self.parse_class_char()?;
            if self.peek() == Some('-') && self.peek_at(1).is_some_and(|n| n != ']') {
                self.bump(); // '-'
                let hi = self.parse_class_char()?;
                if hi < lo {
                    return Err(RegexError::BadClassRange);
                }
                members.push(ClassMember::In(lo, hi));
            } else {
                members.push(ClassMember::In(lo, lo));
            }
            first = false;
        }
        Ok(Ast::Class(ClassSpec { members, negated }))
    }

    /// One character inside `[...]`: an escape resolving to a character or
    /// a literal character. Class shortcuts are rejected (they are handled
    /// as standalone members by the caller).
    fn parse_class_char(&mut self) -> Result<char, RegexError> {
        let c = self.bump().ok_or(RegexError::UnclosedClass)?;
        if c != '\\' {
            return Ok(c);
        }
        let e = self.bump().ok_or(RegexError::UnclosedClass)?;
        match e {
            'd' | 'D' | 'w' | 'W' | 's' | 'S' => Err(RegexError::BadClassRange),
            'n' => Ok('\n'),
            'r' => Ok('\r'),
            't' => Ok('\t'),
            'f' => Ok('\u{C}'),
            'v' => Ok('\u{B}'),
            'a' => Ok('\u{7}'),
            e if !e.is_ascii_alphanumeric() => Ok(e),
            _ => Err(RegexError::BadEscape(e)),
        }
    }
}

/// Whether an AST node can match the empty string (repeat-body guard).
fn can_be_empty(ast: &Ast) -> bool {
    match ast {
        Ast::Alt(branches) => branches.iter().any(can_be_empty),
        Ast::Seq(items) => items.iter().all(can_be_empty),
        Ast::Rep { min, inner, .. } => *min == 0 || can_be_empty(inner),
        Ast::Lit(_) | Ast::Dot | Ast::Class(_) => false,
        Ast::Start | Ast::End => true,
        Ast::Group(inner) => can_be_empty(inner),
    }
}

// ---------------------------------------------------------------------------
// Compiler (AST → instruction program)
// ---------------------------------------------------------------------------

struct Compiler {
    program: Vec<Inst>,
    classes: Vec<ClassSpec>,
}

impl Compiler {
    fn compile_ast(&mut self, ast: &Ast) -> Result<(), RegexError> {
        match ast {
            Ast::Seq(items) => {
                for item in items {
                    self.compile_ast(item)?;
                }
                Ok(())
            }
            Ast::Alt(branches) => self.compile_alt(branches),
            Ast::Rep {
                inner,
                min,
                max,
                greedy,
            } => self.compile_rep(inner, *min, *max, *greedy),
            Ast::Lit(c) => {
                self.program.push(Inst::Char(*c));
                Ok(())
            }
            Ast::Dot => {
                self.program.push(Inst::Any);
                Ok(())
            }
            Ast::Class(class) => {
                // Defensive: MAX_PATTERN_LEN caps the class count per
                // pattern far below u16::MAX, so the cast cannot fail.
                let idx = u16::try_from(self.classes.len())
                    .map_err(|_| RegexError::Unsupported("character class table overflow"))?;
                self.classes.push(class.clone());
                self.program.push(Inst::Class(idx));
                Ok(())
            }
            Ast::Start => {
                self.program.push(Inst::Start);
                Ok(())
            }
            Ast::End => {
                self.program.push(Inst::End);
                Ok(())
            }
            Ast::Group(inner) => self.compile_ast(inner),
        }
    }

    /// Alternation as a chain of priority splits — one split guarding each
    /// branch: `SPLIT_i: (branch_i, SPLIT_{i+1})`, and after every branch a
    /// jump to the end so a successful branch skips the remaining ones. The
    /// last split's second target is a [`Inst::Fail`] dead end: reaching it
    /// means every branch failed, and the thread must die — falling through
    /// to the continuation instead would turn a failed alternation into a
    /// spurious match at the current position.
    fn compile_alt(&mut self, branches: &[Ast]) -> Result<(), RegexError> {
        if branches.len() == 1 {
            // Defensive: `parse_alt_inner` only builds `Ast::Alt` for two
            // or more branches; a single branch is returned unwrapped.
            return self.compile_ast(&branches[0]);
        }
        let n = branches.len();
        let mut split_positions = Vec::with_capacity(n);
        let mut branch_starts = Vec::with_capacity(n);
        let mut jump_positions = Vec::with_capacity(n);
        for branch in branches {
            split_positions.push(self.program.len());
            self.program.push(Inst::Split(0, 0));
            branch_starts.push(self.program.len());
            self.compile_ast(branch)?;
            jump_positions.push(self.program.len());
            self.program.push(Inst::Jmp(0));
        }
        let fail = self.program.len();
        self.program.push(Inst::Fail);
        let end = self.program.len();
        for i in 0..n {
            let second = if i + 1 < n {
                split_positions[i + 1]
            } else {
                fail
            };
            self.program[split_positions[i]] = Inst::Split(branch_starts[i], second);
            self.program[jump_positions[i]] = Inst::Jmp(end);
        }
        Ok(())
    }

    /// Repetition: `min` mandatory body copies, then either a loop
    /// (unbounded `max`) or a chain of optional copies (bounded `max`).
    /// Bodies that can match empty are rejected up front, so every
    /// iteration consumes at least one character and loops terminate.
    fn compile_rep(
        &mut self,
        inner: &Ast,
        min: u32,
        max: Option<u32>,
        greedy: bool,
    ) -> Result<(), RegexError> {
        if can_be_empty(inner) {
            return Err(RegexError::EmptyRepeatBody);
        }
        let min = usize::try_from(min).unwrap_or(usize::MAX);
        for _ in 0..min {
            self.compile_ast(inner)?;
        }
        match max {
            None => {
                // LOOP: Split(body, exit); body; Jmp(LOOP). Greedy prefers
                // the body, lazy prefers the exit.
                let loop_pos = self.program.len();
                self.program.push(Inst::Split(0, 0));
                let body_start = loop_pos + 1;
                self.compile_ast(inner)?;
                self.program.push(Inst::Jmp(loop_pos));
                let exit = self.program.len();
                self.program[loop_pos] = if greedy {
                    Inst::Split(body_start, exit)
                } else {
                    Inst::Split(exit, body_start)
                };
                Ok(())
            }
            Some(max) => {
                let max = usize::try_from(max).unwrap_or(usize::MAX);
                // One optional copy per iteration beyond `min`, chained:
                // SPLIT_j: (body_j, next_j); body_j falls through to the
                // next split; the last split skips to the exit.
                let mut split_positions = Vec::with_capacity(max - min);
                for _ in min..max {
                    split_positions.push(self.program.len());
                    self.program.push(Inst::Split(0, 0));
                    self.compile_ast(inner)?;
                }
                let end = self.program.len();
                for (j, &split_pos) in split_positions.iter().enumerate() {
                    let body_start = split_pos + 1;
                    let next = if j + 1 < split_positions.len() {
                        split_positions[j + 1]
                    } else {
                        end
                    };
                    self.program[split_pos] = if greedy {
                        Inst::Split(body_start, next)
                    } else {
                        Inst::Split(next, body_start)
                    };
                }
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn matches(pattern: &str, input: &str) -> bool {
        Regex::new(pattern).expect("compile").is_match(input)
    }

    fn rejects(pattern: &str) -> RegexError {
        Regex::new(pattern).expect_err("must reject")
    }

    #[test]
    fn literals_anchors_and_search() {
        assert!(matches("foo", "xfooy"));
        assert!(!matches("foo", "fod"));
        assert!(matches("^foo$", "foo"));
        assert!(!matches("^foo$", "foobar"));
        assert!(!matches("^foo$", "barfoo"));
        assert!(matches("bar$", "foobar"));
        assert!(matches("^bar", "barfoo"));
    }

    #[test]
    fn dot_excludes_newline() {
        assert!(matches("a.b", "a b"));
        assert!(matches("a.b", "a-b"));
        assert!(!matches("a.b", "a\nb"));
        assert!(matches(".", "x"));
        assert!(!matches(".", "\n"));
    }

    #[test]
    fn empty_pattern_matches_everything() {
        assert!(matches("", "anything"));
        assert!(matches("", ""));
    }

    #[test]
    fn case_sensitivity() {
        assert!(!matches("ABC", "abc"));
        assert!(matches("ABC", "ABCx"));
        assert!(matches("[a-z]+", "abc"));
        assert!(!matches("[a-z]+", "ABC"));
    }

    #[test]
    fn character_classes() {
        // Unanchored search: "abca" contains "abc"; anchored form rejects
        // "abd" (the `d` falls outside the class).
        assert!(matches("[a-c]+", "abca"));
        assert!(matches("^[a-c]+$", "abc"));
        assert!(!matches("^[a-c]+$", "abd"));
        assert!(matches("[^0-9]", "x"));
        assert!(!matches("[^0-9]", "5"));
        assert!(matches(r"\d\d\d", "123"));
        assert!(!matches(r"\d\d\d", "12a"));
        assert!(matches(r"\D", "x"));
        assert!(!matches(r"\D", "7"));
        assert!(matches(r"\w+", "a_1"));
        assert!(matches(r"\S+", "x"));
        assert!(!matches(r"\S+", " "));
        assert!(matches(r"\s", "a b"));
    }

    #[test]
    fn class_edge_cases() {
        // `]` first is a literal; `-` adjacent to `]` is a literal.
        assert!(matches("[]]", "]"));
        assert!(!matches("[]]", "x"));
        assert!(matches("[a-]", "-"));
        assert!(matches("[a-]", "a"));
        // Shortcut members inside classes, including complements.
        assert!(matches(r"[\d]", "5"));
        assert!(!matches(r"[\d]", "x"));
        assert!(matches(r"[\D]", "x"));
        assert!(!matches(r"[\D]", "5"));
        assert!(matches(r"[a\d]", "a"));
        assert!(matches(r"[a\d]", "7"));
        // Negated class with a complement member: matches only digits.
        assert!(matches(r"[^a\D]", "5"));
        assert!(!matches(r"[^a\D]", "b"));
    }

    #[test]
    fn groups_and_alternation() {
        assert!(matches("(com|net)", "xcom"));
        assert!(matches("(com|net)$", "xnet"));
        assert!(!matches("(com|net)$", "xorg"));
        assert!(matches(r"(^|\.)example\.com$", "example.com"));
        assert!(matches(r"(^|\.)example\.com$", "a.example.com"));
        assert!(!matches(r"(^|\.)example\.com$", "notexample.com"));
        // Empty alternation branch.
        assert!(matches("(a|)", "xb"));
    }

    #[test]
    fn quantifiers() {
        assert!(!matches("a+", ""));
        assert!(matches("ab*c", "ac"));
        assert!(matches("ab*c", "abc"));
        assert!(matches("ab?c", "ac"));
        assert!(matches(r"\w{5}", "abcde"));
        assert!(!matches(r"\w{5}", "abcd"));
        assert!(matches("[a-z]{2,6}", "ab"));
        assert!(matches("[a-z]{2,6}", "abcdef"));
        assert!(matches("[a-z]{2,}", "abcdefg"));
        assert!(matches(r"\d{2,}", "12345"));
        assert!(!matches(r"\d{3,}", "12"));
        // Lazy quantifiers (existence semantics).
        assert!(matches(r"[0-9]{2}?", "12"));
        assert!(!matches(r"[0-9]{2}?", "1"));
        assert!(matches("a+?", "a"));
    }

    #[test]
    fn escaped_punctuation() {
        assert!(matches(r"\.", "a.b"));
        assert!(!matches(r"\.", "a b"));
        assert!(matches(r"\+", "a+b"));
        assert!(matches(r"\(", "(x)"));
        assert!(matches(r"\\", "x\\y"));
        assert!(!matches(r"\\", "xy"));
    }

    #[test]
    fn control_escapes() {
        let tabbed = "a\tb";
        assert!(Regex::new(r"\t").expect("compile").is_match(tabbed));
        assert!(!Regex::new(r"\t").expect("compile").is_match("a b"));
        assert!(Regex::new(r"\n").expect("compile").is_match("a\nb"));
    }

    #[test]
    fn corpus_patterns() {
        // Real patterns from the owner's GeoSite.dat (single-backslash
        // form as stored in the proto).
        let google =
            Regex::new(r"^r+[0-9]+(---|\.)sn-(2x3|ni5|j5o)\w{5}\.googlevideo\.com$").unwrap();
        assert!(google.is_match("r42.sn-2x3f7g9h.googlevideo.com"));
        assert!(!google.is_match("r42.sn-2x3f7g9.googlevideo.com")); // \w{5} needs five
        assert!(!google.is_match("r42.sn-9x9f7g9h.googlevideo.com"));

        let doufuru = Regex::new(r"(^|\.)doufuru[0-9]{2}?\.xyz$").unwrap();
        assert!(doufuru.is_match("doufuru12.xyz"));
        assert!(doufuru.is_match("cdn.doufuru12.xyz"));
        assert!(!doufuru.is_match("doufuru1.xyz"));
        assert!(!doufuru.is_match("doufuru1234567.xyz"));

        let ookla =
            Regex::new(r"^speed\.(coe|open)\.ad\.[a-z]{2,6}\.prod\.hosts\.ooklaserver\.net$")
                .unwrap();
        assert!(ookla.is_match("speed.coe.ad.ab.prod.hosts.ooklaserver.net"));
        assert!(ookla.is_match("speed.open.ad.abcdef.prod.hosts.ooklaserver.net"));
        assert!(!ookla.is_match("speed.coe.ad.abcdefg.prod.hosts.ooklaserver.net"));

        let awsdns = Regex::new(r".+\.awsdns-cn-[0-9][a-e0-9]\.cn$").unwrap();
        assert!(awsdns.is_match("x.awsdns-cn-1a.cn"));
        assert!(!awsdns.is_match("x.awsdns-cn-1z.cn"));

        let mihayo = Regex::new(r"^.+-mihayo\.akamaized\.net$").unwrap();
        assert!(mihayo.is_match("x-mihayo.akamaized.net"));
        assert!(!mihayo.is_match("-mihayo.akamaized.net")); // .+ needs one char

        let private = Regex::new(r"^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$").unwrap();
        assert!(private.is_match("a"));
        assert!(private.is_match("abc-123"));
        assert!(!private.is_match("A"));
        assert!(!private.is_match("-abc"));
    }

    #[test]
    fn rejects_unsupported_constructs() {
        assert_eq!(
            rejects("(?i)a"),
            RegexError::Unsupported("inline flags, lookaround, named/non-capturing groups")
        );
        assert!(matches!(rejects("(?:a)"), RegexError::Unsupported(_)));
        assert!(matches!(rejects("(?<x>a)"), RegexError::Unsupported(_)));
        assert!(matches!(rejects(r"\1"), RegexError::BadEscape('1')));
        assert!(matches!(rejects(r"\b"), RegexError::BadEscape('b')));
        assert!(matches!(rejects(r"\x41"), RegexError::BadEscape('x')));
        assert!(matches!(
            rejects("[[:alpha:]]"),
            RegexError::Unsupported("POSIX character class")
        ));
        assert_eq!(rejects("[z-a]"), RegexError::BadClassRange);
        assert_eq!(rejects(r"[0-\d]"), RegexError::BadClassRange);
        assert_eq!(
            rejects("a{2,1}"),
            RegexError::BadRepeatBounds { min: 2, max: 1 }
        );
        assert_eq!(rejects("a{99999}"), RegexError::RepeatTooLarge);
        assert_eq!(rejects("a{1,100000}"), RegexError::RepeatTooLarge);
        assert_eq!(rejects("*a"), RegexError::MissingRepeatArgument);
        assert_eq!(rejects("a**"), RegexError::MissingRepeatArgument);
        assert_eq!(rejects("(a|)*"), RegexError::EmptyRepeatBody);
        assert_eq!(rejects("(^|$)+"), RegexError::EmptyRepeatBody);
        assert_eq!(rejects("[a"), RegexError::UnclosedClass);
        assert_eq!(rejects("(a"), RegexError::UnclosedGroup);
        assert_eq!(rejects("a)"), RegexError::UnclosedGroup);
        assert_eq!(rejects("a\\"), RegexError::UnexpectedEnd);
    }

    #[test]
    fn malformed_brace_is_literal() {
        assert!(matches("a{", "a{"));
        assert!(matches("a{2", "a{2"));
        assert!(matches("a{,}", "a{,}"));
    }

    #[test]
    fn pathological_pattern_terminates_without_match() {
        // Exponential backtracking shape; the step budget must cut it off
        // quickly with "no match" instead of hanging.
        let re = Regex::new("(a|a)*c").expect("compile");
        let input = "a".repeat(40);
        assert!(!re.is_match(&input));
    }

    #[test]
    fn pattern_length_cap() {
        let long = "a".repeat(MAX_PATTERN_LEN + 1);
        let err = Regex::new(&long).expect_err("too long");
        assert_eq!(err, RegexError::PatternTooLong);
        let ok = "a".repeat(MAX_PATTERN_LEN);
        assert!(Regex::new(&ok).is_ok());
    }

    #[test]
    fn pattern_accessor_roundtrips() {
        let re = Regex::new(r"^a\.b$").unwrap();
        assert_eq!(re.pattern(), r"^a\.b$");
    }

    #[test]
    fn regex_error_display_parity() {
        // Every RegexError arm renders a stable diagnostics message.
        assert_eq!(
            RegexError::Unsupported("lookaround").to_string(),
            "regex: unsupported construct: lookaround"
        );
        assert_eq!(
            RegexError::BadEscape('q').to_string(),
            "regex: invalid escape sequence \\q"
        );
        assert_eq!(
            RegexError::UnclosedGroup.to_string(),
            "regex: missing closing )"
        );
        assert_eq!(
            RegexError::UnclosedClass.to_string(),
            "regex: missing closing ]"
        );
        assert_eq!(
            RegexError::BadClassRange.to_string(),
            "regex: invalid character class range"
        );
        assert_eq!(
            RegexError::MissingRepeatArgument.to_string(),
            "regex: missing repeat argument"
        );
        assert_eq!(
            RegexError::EmptyRepeatBody.to_string(),
            "regex: repeat body can match empty string"
        );
        assert_eq!(
            RegexError::BadRepeatBounds { min: 2, max: 1 }.to_string(),
            "regex: repeat bounds 2..1 are out of order"
        );
        assert_eq!(
            RegexError::RepeatTooLarge.to_string(),
            "regex: repeat count exceeds the unroll cap"
        );
        assert_eq!(
            RegexError::PatternTooLong.to_string(),
            "regex: pattern exceeds the length cap"
        );
        assert_eq!(
            RegexError::NestingTooDeep.to_string(),
            "regex: nesting exceeds the depth cap"
        );
        assert_eq!(
            RegexError::UnexpectedEnd.to_string(),
            "regex: pattern ended mid-token"
        );
    }

    #[test]
    fn control_escape_extensions() {
        // The remaining control escapes beyond \t and \n.
        assert!(matches(r"\r", "a\rb"));
        assert!(matches(r"\f", "a\u{C}b"));
        assert!(matches(r"\v", "a\u{B}b"));
        assert!(matches(r"\a", "a\u{7}b"));
        // Each binds its own character only.
        assert!(!matches(r"\r", "a\tb"));
        assert!(!matches(r"\v", "a\u{C}b"));
    }

    #[test]
    fn class_escape_members() {
        // Escaped control characters inside a character class.
        let class = r"[\n\r\t\f\v\a]";
        for ch in ['\n', '\r', '\t', '\u{C}', '\u{B}', '\u{7}'] {
            assert!(matches(class, &ch.to_string()), "escape {ch:?}");
        }
        assert!(!matches(class, "x"));
        // A punctuation escape is a literal class member.
        assert!(matches(r"[\-]", "-"));
        assert!(!matches(r"[\-]", "x"));
        // An alphanumeric escape inside a class is invalid.
        assert_eq!(rejects(r"[\q]"), RegexError::BadEscape('q'));
    }

    #[test]
    fn shortcut_followed_by_dash_rejected() {
        // A class shortcut cannot anchor a range (the reference rejects
        // `[0-\d]`; the shortcut side is symmetric).
        assert_eq!(rejects(r"[\d-x]"), RegexError::BadClassRange);
        assert_eq!(rejects(r"[\w-x]"), RegexError::BadClassRange);
    }

    #[test]
    fn brace_repeat_malformed_tails() {
        // `{m,x}` (non-digit after the comma) and `{m,nx}` (bad tail after
        // the digit run) both leave the brace literal (Go/PCRE behavior).
        assert!(matches("a{2,x}", "a{2,x}"));
        assert!(matches("a{2,3x", "a{2,3x}"));
        // The literal forms do not match the quantifier interpretation.
        assert!(!matches("a{2,x}", "aa"));
    }

    #[test]
    fn lazy_bounded_repeat_respects_minimum() {
        // Lazy bounded `{m,n}?`: existence semantics still require `min`
        // copies; the lazy split order only changes preference.
        assert!(matches("a{1,3}?", "a"));
        assert!(matches("a{1,3}?", "aaa"));
        assert!(!matches("a{1,3}?", ""));
        assert!(matches("a{2,3}?", "aaa"));
    }

    #[test]
    fn vm_depth_guard_fails_closed() {
        // A literal longer than the VM depth cap cannot be walked without
        // tripping the guard: the match fails closed instead of risking
        // unbounded recursion (documented divergence from Go, which
        // handles such patterns natively).
        let literal = "a".repeat(MAX_VM_DEPTH + 76);
        let re = Regex::new(&literal).expect("compile");
        assert!(!re.is_match(&literal));
        // Just under the cap the same shape still matches.
        let short = "a".repeat(MAX_VM_DEPTH - 24);
        let re = Regex::new(&short).expect("compile");
        assert!(re.is_match(&short));
    }

    #[test]
    fn parse_nesting_depth_guard() {
        // Group nesting beyond the parse depth cap fails closed; nesting
        // within the cap compiles and matches.
        let deep = format!(
            "{}a{}",
            "(".repeat(MAX_PARSE_DEPTH + 80),
            ")".repeat(MAX_PARSE_DEPTH + 80)
        );
        assert_eq!(rejects(&deep), RegexError::NestingTooDeep);
        let shallow = format!("{}a{}", "(".repeat(100), ")".repeat(100));
        assert!(matches(&shallow, "a"));
    }
}
