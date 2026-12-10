//! Natural-language one-liner: `unpack 'unpack "a.exe" to "b.exe" as json'`.
//!
//! Translates a single free-form string (English or Chinese) into ordinary CLI
//! arguments, so every option keeps exactly one implementation.
use std::{ffi::OsString, path::Path};

/// Splits on whitespace, keeping `"..."` / `'...'` spans (and CJK quotes) as one token.
fn tokenize(input: &str) -> Vec<(String, bool)> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut quoted = false;
    for c in input.chars() {
        match quote {
            Some(q) if c == q || (q == '“' && c == '”') || (q == '「' && c == '」') => {
                quote = None;
            }
            Some(_) => current.push(c),
            None if matches!(c, '"' | '\'' | '“' | '「') => {
                quote = Some(c);
                quoted = true;
            }
            None if c.is_whitespace() || matches!(c, '，' | ',' | '；' | ';') => {
                if !current.is_empty() || quoted {
                    tokens.push((std::mem::take(&mut current), quoted));
                }
                quoted = false;
            }
            None => current.push(c),
        }
    }
    if !current.is_empty() || quoted {
        tokens.push((current, quoted));
    }
    tokens
}

/// CJK keywords that may be glued to a path without spaces, e.g. `解包a.exe到b.exe`.
const CJK_GLUE: &[&str] = &[
    "输出到",
    "保存到",
    "保存为",
    "另存为",
    "解包",
    "脱壳",
    "解压",
    "识别",
    "检测",
    "查看",
    "分析",
    "修复",
    "恢复",
    "强制",
    "覆盖",
    "输出",
    "格式",
    "的壳",
    "是什么壳",
    "什么壳",
    "到",
    "为",
    "用",
];

/// Splits glued CJK keywords off unquoted tokens.
fn split_cjk(tokens: Vec<(String, bool)>) -> Vec<(String, bool)> {
    let mut out = Vec::new();
    for (token, quoted) in tokens {
        if quoted || token.is_ascii() {
            out.push((token, quoted));
            continue;
        }
        let mut rest = token.as_str();
        let mut pending = String::new();
        while !rest.is_empty() {
            if let Some(k) = CJK_GLUE.iter().find(|k| rest.starts_with(**k)) {
                if !pending.is_empty() {
                    out.push((std::mem::take(&mut pending), false));
                }
                out.push(((*k).to_string(), false));
                rest = &rest[k.len()..];
            } else {
                let c = rest.chars().next().unwrap();
                pending.push(c);
                rest = &rest[c.len_utf8()..];
            }
        }
        if !pending.is_empty() {
            out.push((pending, false));
        }
    }
    out
}

fn looks_like_path(token: &str) -> bool {
    Path::new(token).exists()
        || token.contains(['/', '\\'])
        || token.rsplit_once('.').is_some_and(|(stem, ext)| {
            !stem.is_empty() && !ext.is_empty() && ext.chars().all(|c| c.is_ascii_alphanumeric())
        })
}

const DETECT: &[&str] = &[
    "detect",
    "inspect",
    "identify",
    "check",
    "scan",
    "what",
    "which",
    "analyze",
    "analyse",
    "识别",
    "检测",
    "查看",
    "分析",
    "什么壳",
    "是什么壳",
    "的壳",
];
const UNPACK: &[&str] = &[
    "unpack",
    "decompress",
    "extract",
    "unwrap",
    "解包",
    "脱壳",
    "解压",
];
const FORMATS_WORDS: &[&str] = &["formats", "supported", "支持哪些", "格式列表", "支持格式"];
const OUTPUT_WORDS: &[&str] = &[
    "to",
    "into",
    "-o",
    "output",
    "save",
    "输出到",
    "保存到",
    "保存为",
    "另存为",
    "输出",
    "到",
    "为",
];
const JSON_WORDS: &[&str] = &["json", "--json"];
const RECOVER_WORDS: &[&str] = &["recover", "recovery", "repair", "fix", "修复", "恢复"];
const FORCE_WORDS: &[&str] = &["force", "overwrite", "replace", "强制", "覆盖"];
const FILLER: &[&str] = &[
    "as",
    "in",
    "with",
    "the",
    "a",
    "an",
    "file",
    "please",
    "and",
    "using",
    "use",
    "format",
    "mode",
    "layers",
    "layer",
    "depth",
    "max",
    "of",
    "is",
    "packer",
    "it",
    "用",
    "格式",
    "层",
    "请",
    "并",
    "以",
    "文件",
    "max-depth",
];

/// Returns CLI arguments for a natural-language request, or `None` when nothing was understood.
pub fn parse(input: &str, known_formats: &[&str]) -> Option<Vec<OsString>> {
    let tokens = split_cjk(tokenize(input));
    let lower = |s: &str| s.to_lowercase();
    let mut command: Option<&str> = None;
    let (mut json, mut recover, mut force) = (false, false, false);
    let (mut format, mut depth): (Option<String>, Option<String>) = (None, None);
    let (mut input_path, mut output_path): (Option<String>, Option<String>) = (None, None);
    let mut expect_output = false;
    let mut understood = false;

    let mut i = 0;
    while i < tokens.len() {
        let (raw, quoted) = (&tokens[i].0, tokens[i].1);
        let word = lower(raw);
        let next = tokens.get(i + 1).map(|t| lower(&t.0));
        i += 1;
        if !quoted {
            if command.is_none() && DETECT.contains(&word.as_str()) {
                command = Some("detect");
                understood = true;
                continue;
            }
            if command.is_none() && UNPACK.contains(&word.as_str()) {
                command = Some("unpack");
                understood = true;
                continue;
            }
            if FORMATS_WORDS.contains(&word.as_str()) && input_path.is_none() {
                command = Some("formats");
                understood = true;
                continue;
            }
            if JSON_WORDS.contains(&word.as_str()) {
                json = true;
                understood = true;
                continue;
            }
            if RECOVER_WORDS.contains(&word.as_str()) {
                recover = true;
                understood = true;
                continue;
            }
            if FORCE_WORDS.contains(&word.as_str()) {
                force = true;
                understood = true;
                continue;
            }
            if input_path.is_some() && OUTPUT_WORDS.contains(&word.as_str()) {
                expect_output = true;
                continue;
            }
            if let Some(f) = known_formats.iter().find(|f| f.eq_ignore_ascii_case(&word)) {
                format = Some((*f).to_string());
                understood = true;
                continue;
            }
            // "depth 3", "3 layers", "3 层", "max-depth 3"
            if let Ok(n) = word.parse::<u32>() {
                if matches!(next.as_deref(), Some("layers" | "layer" | "层" | "levels"))
                    || i >= 2
                        && matches!(
                            lower(&tokens[i - 2].0).as_str(),
                            "depth" | "max-depth" | "深度"
                        )
                {
                    depth = Some(n.to_string());
                    understood = true;
                    continue;
                }
            }
            if let Some(n) = word.strip_suffix("层").and_then(|n| n.parse::<u32>().ok()) {
                depth = Some(n.to_string());
                understood = true;
                continue;
            }
            if FILLER.contains(&word.as_str()) || word == "深度" {
                continue;
            }
        }
        if quoted || looks_like_path(raw) {
            if input_path.is_none() && !expect_output {
                input_path = Some(raw.clone());
            } else if output_path.is_none() {
                output_path = Some(raw.clone());
                expect_output = false;
            }
            understood = true;
        }
    }

    if !understood {
        return None;
    }
    let command = command.unwrap_or(if input_path.is_some() {
        "unpack"
    } else {
        "help"
    });
    let mut args: Vec<OsString> = vec![command.into()];
    if command == "formats" || command == "help" {
        return Some(args);
    }
    if json {
        args.push("--json".into());
    }
    if command == "unpack" {
        if recover {
            args.push("--recover".into());
        }
        if force {
            args.push("--force".into());
        }
        if let Some(d) = depth {
            args.extend(["--depth".into(), d.into()]);
        }
    }
    if let Some(f) = format {
        args.extend(["--format".into(), f.into()]);
    }
    args.push("--".into());
    args.push(input_path?.into());
    if command == "unpack" {
        if let Some(o) = output_path {
            args.push(o.into());
        }
    }
    Some(args)
}

/// A single argument is a sentence when it has spaces and is not itself an existing path.
pub fn is_sentence(arg: &str) -> bool {
    arg.trim().contains(char::is_whitespace) && !Path::new(arg).exists()
}

#[cfg(test)]
mod tests {
    use super::*;

    const F: &[&str] = &["GZIP", "ZLIB", "XZ", "LZMA", "AP32", "UPX"];

    fn p(s: &str) -> Vec<String> {
        parse(s, F)
            .unwrap()
            .into_iter()
            .map(|a| a.into_string().unwrap())
            .collect()
    }

    #[test]
    fn english_sentences() {
        assert_eq!(
            p(r#"unpack "a b.exe" to "out.exe" as json"#),
            ["unpack", "--json", "--", "a b.exe", "out.exe"]
        );
        assert_eq!(
            p("detect app.exe as json"),
            ["detect", "--json", "--", "app.exe"]
        );
        assert_eq!(p("what packer is app.exe"), ["detect", "--", "app.exe"]);
        assert_eq!(
            p("unpack raw.bin as lzma into out.bin"),
            ["unpack", "--format", "LZMA", "--", "raw.bin", "out.bin"]
        );
        assert_eq!(
            p("recover old.exe to fixed.exe and overwrite"),
            [
                "unpack",
                "--recover",
                "--force",
                "--",
                "old.exe",
                "fixed.exe"
            ]
        );
        assert_eq!(
            p("unpack app.exe depth 2"),
            ["unpack", "--depth", "2", "--", "app.exe"]
        );
        assert_eq!(
            p("unpack app.exe 3 layers"),
            ["unpack", "--depth", "3", "--", "app.exe"]
        );
        assert_eq!(p("list supported formats"), ["formats"]);
    }

    #[test]
    fn chinese_sentences() {
        assert_eq!(
            p(r#"解包 "C:\样本\a.exe" 到 "C:\out\b.exe""#),
            ["unpack", "--", r"C:\样本\a.exe", r"C:\out\b.exe"]
        );
        assert_eq!(
            p("识别 app.exe json"),
            ["detect", "--json", "--", "app.exe"]
        );
        assert_eq!(p("app.exe是什么壳"), ["detect", "--", "app.exe"]);
        assert_eq!(p("解包a.exe到b.exe"), ["unpack", "--", "a.exe", "b.exe"]);
        assert_eq!(
            p("修复 old.exe 保存为 fixed.exe 强制覆盖"),
            [
                "unpack",
                "--recover",
                "--force",
                "--",
                "old.exe",
                "fixed.exe"
            ]
        );
        assert_eq!(
            p("解包 a.exe 最多 2层"),
            ["unpack", "--depth", "2", "--", "a.exe"]
        );
        assert_eq!(p("支持哪些 格式"), ["formats"]);
    }

    #[test]
    fn rejects_noise() {
        assert!(parse("hello there", F).is_none());
        assert!(parse("detect", F).is_none());
    }

    #[test]
    fn sentence_detection() {
        assert!(is_sentence("unpack a.exe"));
        assert!(!is_sentence("a.exe"));
    }
}
