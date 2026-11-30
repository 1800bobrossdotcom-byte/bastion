// Refused calls: reads every source file and refuses three things.
//
//   1. A secret compared with == or !=. Those stop at the first differing
//      byte, so the time taken says how much of a guess was right. Secrets are
//      compared with crypto::ct_eq.
//   2. A random generator other than the operating system's (thread_rng,
//      SmallRng, a seeded generator, rand::random, fastrand). Every key, token
//      and secret comes from crypto::os_random or OsRng.
//   3. A secret written to a log or the terminal. Logs get copied, attached to
//      bug reports and kept.
//
// A line may be let through only by a comment that BEGINS `// OK: <reason>`.
// An exemption matched anywhere in a comment (`/* ... // OK: x */`, or
// `// note // OK: x`) would let any line excuse itself; the tests below plant
// both and check they don't count. (The same pattern is in Palantir's
// go-nobadfuncs, which matches "// OK: " anywhere; this check was written
// again from its idea, not its code.)

use std::fs;
use std::path::{Path, PathBuf};

const SECRET_WORDS: &[&str] = &["secret", "token", "hmac", "signature", "sig_hex", "password", "bearer", "sealed_key"];
const BAD_RNG: &[&str] = &["thread_rng(", "SmallRng", "seed_from_u64(", "rand::random", "fastrand::", "StdRng::from_seed"];
const LOG_MACROS: &[&str] = &[
    "tracing::info!(", "tracing::warn!(", "tracing::debug!(", "tracing::error!(", "tracing::trace!(",
    "info!(", "warn!(", "debug!(", "error!(", "trace!(", "println!(", "eprintln!(", "print!(", "eprint!(",
];

/// The code on a line, its string literals' text and inline `{...}` arguments
/// separated out, and the comment after it, if any.
struct Line {
    code: String,       // outside string literals
    placeholders: Vec<String>, // `{name}` / `{name:?}` inside literals
    comment: Option<String>,   // from the first `//` outside a literal
}

fn split_line(line: &str) -> Line {
    let mut code = String::new();
    let mut placeholders = Vec::new();
    let mut comment = None;
    let chars: Vec<char> = line.chars().collect();
    let mut i = 0;
    let mut in_str = false;
    while i < chars.len() {
        let c = chars[i];
        if in_str {
            if c == '\\' {
                i += 2;
                continue;
            }
            if c == '"' {
                in_str = false;
                code.push('"');
            } else if c == '{' {
                let rest: String = chars[i + 1..].iter().collect();
                if let Some(end) = rest.find('}') {
                    placeholders.push(rest[..end].to_string());
                    i += end + 2;
                    continue;
                }
            }
            i += 1;
            continue;
        }
        if c == '"' {
            in_str = true;
            code.push('"');
        } else if c == '/' && chars.get(i + 1) == Some(&'*') {
            // A block comment is neither code nor an exemption, and a `//`
            // inside it isn't a line comment.
            let rest: String = chars[i + 2..].iter().collect();
            match rest.find("*/") {
                Some(end) => {
                    i += 2 + rest[..end].chars().count() + 2;
                    continue;
                }
                None => break,
            }
        } else if c == '/' && chars.get(i + 1) == Some(&'/') {
            comment = Some(chars[i..].iter().collect());
            break;
        } else if c == '\'' && chars.get(i + 2) == Some(&'\'') {
            // A char literal such as '"' or '{'.
            code.push_str("' '");
            i += 3;
            continue;
        } else {
            code.push(c);
        }
        i += 1;
    }
    Line { code, placeholders, comment }
}

/// Exempt only if the line's comment begins `// OK: ` and gives a reason.
fn exempt(l: &Line) -> bool {
    match &l.comment {
        Some(c) => c.strip_prefix("// OK: ").is_some_and(|r| !r.trim().is_empty()),
        None => false,
    }
}

fn names_a_secret(s: &str) -> bool {
    let s = s.to_ascii_lowercase();
    SECRET_WORDS.iter().any(|w| s.contains(w))
}

/// The expression just left or right of `at`: identifiers, paths, field
/// access and calls, with whatever is inside a call's brackets.
fn operand(code: &str, at: usize, left: bool) -> String {
    let ident = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '&' | '*' | ':' | '!');
    let (open, close) = if left { (')', '(') } else { ('(', ')') };
    let chars: Vec<char> = if left {
        code[..at].trim_end().chars().rev().collect()
    } else {
        code[at + 2..].trim_start().chars().collect()
    };
    let mut depth = 0i32;
    let mut out = Vec::new();
    for c in chars {
        if c == open {
            depth += 1;
        } else if c == close {
            if depth == 0 {
                break;
            }
            depth -= 1;
        } else if depth == 0 && !ident(c) {
            break;
        }
        out.push(c);
    }
    if left {
        out.reverse();
    }
    out.into_iter().collect()
}

fn check_line(line: &str) -> Vec<&'static str> {
    let l = split_line(line);
    if exempt(&l) {
        return vec![];
    }
    let mut found = vec![];
    for op in ["==", "!="] {
        let mut from = 0;
        while let Some(pos) = l.code[from..].find(op) {
            let at = from + pos;
            if names_a_secret(&operand(&l.code, at, true)) || names_a_secret(&operand(&l.code, at, false)) {
                found.push("a secret compared with == or != (use crypto::ct_eq)");
                break;
            }
            from = at + 2;
        }
    }
    if BAD_RNG.iter().any(|r| l.code.contains(r)) {
        found.push("a random generator other than the OS's (use crypto::os_random or OsRng)");
    }
    if LOG_MACROS.iter().any(|m| l.code.contains(m)) {
        let after_macro = LOG_MACROS.iter().filter_map(|m| l.code.find(m).map(|p| &l.code[p + m.len()..])).next().unwrap_or("");
        // Arguments after the format string, and inline `{...}` placeholders.
        let args = after_macro.rsplit_once('"').map(|(_, a)| a).unwrap_or(after_macro);
        if names_a_secret(args) || l.placeholders.iter().any(|p| names_a_secret(p)) {
            found.push("a secret written to a log or the terminal");
        }
    }
    found
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            rust_files(&p, out);
        } else if p.extension().and_then(|x| x.to_str()) == Some("rs") {
            out.push(p);
        }
    }
}

#[test]
fn no_refused_calls_in_the_agent() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = vec![];
    rust_files(&root.join("src"), &mut files);
    rust_files(&root.join("amsi-provider").join("src"), &mut files);
    assert!(files.len() > 20, "found only {} source files", files.len());
    let mut problems = vec![];
    for f in &files {
        let text = fs::read_to_string(f).unwrap();
        for (n, line) in text.lines().enumerate() {
            for why in check_line(line) {
                problems.push(format!("{}:{}: {}\n    {}", f.strip_prefix(root).unwrap().display(), n + 1, why, line.trim()));
            }
        }
    }
    assert!(problems.is_empty(), "refused calls:\n{}", problems.join("\n"));
}

// Planted: each rule says no, and the exemption is anchored.
#[test]
fn planted_examples_are_refused() {
    let refused = [
        r#"    if !connector.enabled || connector.secret != secret {"#,
        r#"    if token == expected {"#,
        r#"    let ok = hmac_tag(&k, name) == stored;"#,
        r#"    if stored == body.signature_hex { return Ok(()); }"#,
        r#"    rand::thread_rng().fill_bytes(&mut k);"#,
        r#"    let mut r = SmallRng::seed_from_u64(7);"#,
        r#"    let n: u8 = rand::random();"#,
        r#"    tracing::info!("API token: {}", cfg.token);"#,
        r#"    tracing::info!("token is {token}");"#,
        r#"    println!("secret={}", secret);"#,
        // An exemption that doesn't begin the comment doesn't count.
        r#"    if token == expected { /* nothing here says // OK: anything */"#,
        r#"    if token == expected { // note: // OK: anything"#,
        r#"    if token == expected { // OK:"#,
    ];
    for line in refused {
        assert!(!check_line(line).is_empty(), "should be refused: {line}");
    }
    let allowed = [
        r#"    if crate::crypto::ct_eq(a.as_bytes(), b.as_bytes()) {"#,
        r#"    if ev.severity == "alert" {"#,
        r#"    tracing::warn!("az CLI returned an empty access token");"#,
        r#"    tracing::info!("API token: in {}", path.display());"#,
        r#"    let k: [u8; 32] = crate::crypto::os_random();"#,
        r#"    if token.len() == 64 { // OK: a length isn't secret"#,
        r#"    // if token == expected (a comment, not code)"#,
    ];
    for line in allowed {
        assert!(check_line(line).is_empty(), "should be allowed: {line} -> {:?}", check_line(line));
    }
}
