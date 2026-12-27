//! Pure-Rust linear-time Thompson NFA regex matcher for JSON Schema `pattern`.

use std::collections::HashSet;

#[derive(Clone)]
enum CharMatcher {
    Any,
    Literal(char),
    Digit(bool),
    Word(bool),
    Space(bool),
    Class {
        negated: bool,
        ranges: Vec<(char, char)>,
    },
}

impl CharMatcher {
    fn matches(&self, c: char) -> bool {
        match self {
            CharMatcher::Any => c != '\n',
            CharMatcher::Literal(lit) => c == *lit,
            CharMatcher::Digit(neg) => c.is_ascii_digit() ^ neg,
            CharMatcher::Word(neg) => (c.is_ascii_alphanumeric() || c == '_') ^ neg,
            CharMatcher::Space(neg) => c.is_whitespace() ^ neg,
            CharMatcher::Class { negated, ranges } => {
                let hit = ranges.iter().any(|&(lo, hi)| c >= lo && c <= hi);
                hit ^ negated
            }
        }
    }
}

#[derive(Clone)]
enum NfaState {
    Match(CharMatcher, usize),
    Split(usize, usize),
    AnchorStart(usize),
    AnchorEnd(usize),
    Accept,
}

#[derive(Clone)]
enum RegexAst {
    Empty,
    Atom(CharMatcher),
    AnchorStart,
    AnchorEnd,
    Seq(Vec<RegexAst>),
    Alt(Vec<RegexAst>),
    Repeat {
        inner: Box<RegexAst>,
        min: usize,
        max: Option<usize>,
    },
}

fn parse_regex(pat: &str) -> Result<RegexAst, ()> {
    let chars: Vec<char> = pat.chars().collect();
    let mut pos = 0;
    parse_re_alt(&chars, &mut pos)
}

fn parse_re_alt(chars: &[char], pos: &mut usize) -> Result<RegexAst, ()> {
    let mut branches = vec![parse_re_seq(chars, pos)?];
    while *pos < chars.len() && chars[*pos] == '|' {
        *pos += 1;
        branches.push(parse_re_seq(chars, pos)?);
    }
    if branches.len() == 1 {
        Ok(branches.remove(0))
    } else {
        Ok(RegexAst::Alt(branches))
    }
}

fn parse_re_seq(chars: &[char], pos: &mut usize) -> Result<RegexAst, ()> {
    let mut items = Vec::new();
    while *pos < chars.len() && chars[*pos] != '|' && chars[*pos] != ')' {
        let mut atom = parse_re_atom(chars, pos)?;
        if *pos < chars.len() {
            atom = apply_quantifier(atom, chars, pos);
        }
        items.push(atom);
    }
    if items.is_empty() {
        Ok(RegexAst::Empty)
    } else if items.len() == 1 {
        Ok(items.remove(0))
    } else {
        Ok(RegexAst::Seq(items))
    }
}

fn apply_quantifier(atom: RegexAst, chars: &[char], pos: &mut usize) -> RegexAst {
    match chars[*pos] {
        '*' => {
            *pos += 1;
            if *pos < chars.len() && chars[*pos] == '?' {
                *pos += 1;
            }
            RegexAst::Repeat {
                inner: Box::new(atom),
                min: 0,
                max: None,
            }
        }
        '+' => {
            *pos += 1;
            if *pos < chars.len() && chars[*pos] == '?' {
                *pos += 1;
            }
            RegexAst::Repeat {
                inner: Box::new(atom),
                min: 1,
                max: None,
            }
        }
        '?' => {
            *pos += 1;
            RegexAst::Repeat {
                inner: Box::new(atom),
                min: 0,
                max: Some(1),
            }
        }
        '{' => {
            if let Some((min, max, new_pos)) = try_parse_brace_quantifier(chars, *pos) {
                *pos = new_pos;
                RegexAst::Repeat {
                    inner: Box::new(atom),
                    min,
                    max,
                }
            } else {
                atom
            }
        }
        _ => atom,
    }
}

fn try_parse_brace_quantifier(
    chars: &[char],
    start: usize,
) -> Option<(usize, Option<usize>, usize)> {
    let mut i = start + 1;
    let num1_start = i;
    while i < chars.len() && chars[i].is_ascii_digit() {
        i += 1;
    }
    if i == num1_start {
        return None;
    }
    let min: usize = chars[num1_start..i]
        .iter()
        .collect::<String>()
        .parse()
        .ok()?;
    if min > 64 {
        return None;
    }
    if i < chars.len() && chars[i] == '}' {
        return Some((min, Some(min), i + 1));
    }
    if i < chars.len() && chars[i] == ',' {
        i += 1;
        if i < chars.len() && chars[i] == '}' {
            return Some((min, None, i + 1));
        }
        let num2_start = i;
        while i < chars.len() && chars[i].is_ascii_digit() {
            i += 1;
        }
        if i < chars.len() && chars[i] == '}' && i > num2_start {
            let max: usize = chars[num2_start..i]
                .iter()
                .collect::<String>()
                .parse()
                .ok()?;
            if max >= min && max <= 64 {
                return Some((min, Some(max), i + 1));
            }
        }
    }
    None
}

fn parse_re_atom(chars: &[char], pos: &mut usize) -> Result<RegexAst, ()> {
    match chars[*pos] {
        '^' => {
            *pos += 1;
            Ok(RegexAst::AnchorStart)
        }
        '$' => {
            *pos += 1;
            Ok(RegexAst::AnchorEnd)
        }
        '.' => {
            *pos += 1;
            Ok(RegexAst::Atom(CharMatcher::Any))
        }
        '(' => {
            *pos += 1;
            if *pos + 1 < chars.len() && chars[*pos] == '?' && chars[*pos + 1] == ':' {
                *pos += 2;
            }
            let inner = parse_re_alt(chars, pos)?;
            if *pos < chars.len() && chars[*pos] == ')' {
                *pos += 1;
            }
            Ok(inner)
        }
        '[' => Ok(parse_re_char_class(chars, pos)),
        '\\' => Ok(parse_re_escape(chars, pos)),
        other => {
            *pos += 1;
            Ok(RegexAst::Atom(CharMatcher::Literal(other)))
        }
    }
}

fn parse_re_char_class(chars: &[char], pos: &mut usize) -> RegexAst {
    *pos += 1;
    let negated = if *pos < chars.len() && chars[*pos] == '^' {
        *pos += 1;
        true
    } else {
        false
    };
    let mut ranges = Vec::new();
    while *pos < chars.len() && chars[*pos] != ']' {
        let lo = next_class_char(chars, pos);
        if *pos + 1 < chars.len() && chars[*pos] == '-' && chars[*pos + 1] != ']' {
            *pos += 1;
            let hi = next_class_char(chars, pos);
            ranges.push((lo, hi));
        } else {
            ranges.push((lo, lo));
        }
    }
    if *pos < chars.len() && chars[*pos] == ']' {
        *pos += 1;
    }
    RegexAst::Atom(CharMatcher::Class { negated, ranges })
}

fn next_class_char(chars: &[char], pos: &mut usize) -> char {
    if chars[*pos] == '\\' && *pos + 1 < chars.len() {
        *pos += 2;
        chars[*pos - 1]
    } else {
        let ch = chars[*pos];
        *pos += 1;
        ch
    }
}

fn parse_re_escape(chars: &[char], pos: &mut usize) -> RegexAst {
    *pos += 1;
    if *pos >= chars.len() {
        return RegexAst::Atom(CharMatcher::Literal('\\'));
    }
    let esc = chars[*pos];
    *pos += 1;
    let m = match esc {
        'd' => CharMatcher::Digit(false),
        'D' => CharMatcher::Digit(true),
        'w' => CharMatcher::Word(false),
        'W' => CharMatcher::Word(true),
        's' => CharMatcher::Space(false),
        'S' => CharMatcher::Space(true),
        'n' => CharMatcher::Literal('\n'),
        'r' => CharMatcher::Literal('\r'),
        't' => CharMatcher::Literal('\t'),
        other => CharMatcher::Literal(other),
    };
    RegexAst::Atom(m)
}

fn compile_ast(ast: &RegexAst, states: &mut Vec<NfaState>, next: usize) -> usize {
    match ast {
        RegexAst::Empty => next,
        RegexAst::Atom(m) => push_state(states, NfaState::Match(m.clone(), next)),
        RegexAst::AnchorStart => push_state(states, NfaState::AnchorStart(next)),
        RegexAst::AnchorEnd => push_state(states, NfaState::AnchorEnd(next)),
        RegexAst::Seq(items) => {
            let mut cur_next = next;
            for item in items.iter().rev() {
                cur_next = compile_ast(item, states, cur_next);
            }
            cur_next
        }
        RegexAst::Alt(branches) => {
            if branches.is_empty() {
                return next;
            }
            let mut cur = compile_ast(&branches[branches.len() - 1], states, next);
            for b in branches[..branches.len() - 1].iter().rev() {
                let lhs = compile_ast(b, states, next);
                cur = push_state(states, NfaState::Split(lhs, cur));
            }
            cur
        }
        RegexAst::Repeat { inner, min, max } => compile_repeat(inner, *min, *max, states, next),
    }
}

fn push_state(states: &mut Vec<NfaState>, state: NfaState) -> usize {
    let id = states.len();
    states.push(state);
    id
}

fn compile_repeat(
    inner: &RegexAst,
    min: usize,
    max: Option<usize>,
    states: &mut Vec<NfaState>,
    next: usize,
) -> usize {
    let mut cur_next = next;
    match max {
        None => {
            let split_id = push_state(states, NfaState::Split(0, cur_next));
            let body_start = compile_ast(inner, states, split_id);
            states[split_id] = NfaState::Split(body_start, cur_next);
            cur_next = split_id;
        }
        Some(m) => {
            for _ in 0..m.saturating_sub(min) {
                let body = compile_ast(inner, states, cur_next);
                cur_next = push_state(states, NfaState::Split(body, cur_next));
            }
        }
    }
    for _ in 0..min {
        cur_next = compile_ast(inner, states, cur_next);
    }
    cur_next
}

/// Linear-time Thompson NFA regex search (JSON Schema `pattern` is unanchored unless `^`/`$` are used).
pub fn regex_is_match(pattern: &str, text: &str) -> bool {
    let Ok(ast) = parse_regex(pattern) else {
        return text.contains(pattern);
    };
    let mut states = vec![NfaState::Accept];
    let start = compile_ast(&ast, &mut states, 0);
    let chars: Vec<char> = text.chars().collect();
    let n = chars.len();

    let add_eps = |init: usize, pos: usize, out: &mut HashSet<usize>| {
        let mut stack = vec![init];
        while let Some(s) = stack.pop() {
            if !out.insert(s) {
                continue;
            }
            match &states[s] {
                NfaState::Split(a, b) => {
                    stack.push(*a);
                    stack.push(*b);
                }
                NfaState::AnchorStart(nxt) if pos == 0 => stack.push(*nxt),
                NfaState::AnchorEnd(nxt) if pos == n => stack.push(*nxt),
                _ => {}
            }
        }
    };

    let mut active = HashSet::new();
    for (pos, &ch) in chars.iter().enumerate() {
        add_eps(start, pos, &mut active);
        if active.contains(&0) {
            return true;
        }
        let mut next_active = HashSet::new();
        for &s in &active {
            if let NfaState::Match(ref m, nxt) = states[s] {
                if m.matches(ch) {
                    add_eps(nxt, pos + 1, &mut next_active);
                }
            }
        }
        active = next_active;
    }
    add_eps(start, n, &mut active);
    active.contains(&0)
}
