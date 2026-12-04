//! Ported from ZAP SourceCodeDisclosureScanRule (pscanrulesBeta, Apache License 2.0).
//! Upstream: addOns/pscanrulesBeta/src/main/java/org/zaproxy/zap/extension/pscanrulesBeta/SourceCodeDisclosureScanRule.java
//!
//! ZAP's Java patterns are translated to `regex::bytes` in ASCII mode (`(?-u)`), run on the
//! raw body: there `\s` is Java's `[ \t\n\x0B\f\r]`, `(?i)` folds ASCII only (Java's
//! CASE_INSENSITIVE without UNICODE_CASE) and, with CRLF mode (`R`), `.` stops at `\r` and
//! `\n` as Java's does. Divergences, all at the edges:
//! - Java's `.`, `^` and `$` also treat U+0085, U+2028 and U+2029 as line terminators.
//! - Java's `$` without MULTILINE also matches before a final line terminator; `regex` has
//!   no look-ahead. After `\s*` the two agree (greedy `\s*` reaches the end), so those
//!   patterns use `\z`; the three that end in `.+?$` or `.*$` match an optional final
//!   terminator ([`EOL`]) and drop it from the evidence.
//! - Evidence is cut at [`EVIDENCE_LIMIT`] bytes (ZAP keeps the whole match, which for the
//!   greedy DOTALL patterns can be most of the body).

use std::sync::LazyLock;

use regex::bytes::{Regex, RegexSet};

use super::common::{is_css, is_font, is_image, is_javascript};
use crate::zap::{AlertDef, Confidence, Finding, Message, PassiveRule, Risk};

const SOLUTION: &str = "Ensure that application Source Code is not available with alternative extensions, and \
    ensure that source code is not present within other files or data deployed to the web server, or served by \
    the web server.";
const REFS: &[&str] = &["https://nhimg.org/twitter-breach"];
const TAGS: &[&str] = &["OWASP_2025_A02", "OWASP_2021_A05", "OWASP_2017_A06"];

/// ZAP names the alert and extends its description by the language; it sets no alert ref,
/// so every language's alert is `10099`.
macro_rules! language_alert {
    ($ident:ident, $lang:literal) => {
        static $ident: AlertDef = AlertDef {
            alert_ref: "10099",
            name: concat!("Source Code Disclosure - ", $lang),
            risk: Risk::Medium,
            confidence: Confidence::Medium,
            cwe: 540,
            wasc: 13,
            description: concat!(
                "Application Source Code was disclosed by the web server. - ",
                $lang
            ),
            solution: SOLUTION,
            references: REFS,
            tags: TAGS,
        };
    };
}

language_alert!(PHP, "PHP");
language_alert!(JSP, "JSP");
language_alert!(SERVLET, "Servlet");
language_alert!(JAVA, "Java");
language_alert!(ASP, "ASP");
language_alert!(ASP_NET, "ASP.NET");
language_alert!(C_SHARP, "C#");
language_alert!(VB_NET, "VB.NET");
language_alert!(SQL, "SQL");
language_alert!(PERL, "Perl");
language_alert!(OBJECTIVE_C, "Objective C");
language_alert!(C, "C");
language_alert!(CPP, "C++");
language_alert!(SHELL, "Shell Script");
language_alert!(NODE, "Node.js");
language_alert!(PYTHON, "Python");
language_alert!(RUBY, "Ruby");
language_alert!(COLD_FUSION, "Cold Fusion");
language_alert!(ACTIVE_VFP, "ActiveVFP");
language_alert!(PASCAL, "Pascal");
language_alert!(LATEX, "Latex");
language_alert!(ACTIONSCRIPT, "ActionScript 3.0");

static ALERTS: [&AlertDef; 22] = [
    &PHP,
    &JSP,
    &SERVLET,
    &JAVA,
    &ASP,
    &ASP_NET,
    &C_SHARP,
    &VB_NET,
    &SQL,
    &PERL,
    &OBJECTIVE_C,
    &C,
    &CPP,
    &SHELL,
    &NODE,
    &PYTHON,
    &RUBY,
    &COLD_FUSION,
    &ACTIVE_VFP,
    &PASCAL,
    &LATEX,
    &ACTIONSCRIPT,
];

/// Java's non-MULTILINE `$` after `.+?` or `.*`: the end, or a final line terminator.
macro_rules! eol {
    () => {
        r"(?:\r\n|\r|\n)?\z"
    };
}
const EOL: &str = eol!();

/// Longest evidence kept, in bytes.
const EVIDENCE_LIMIT: usize = 1024;

/// ZAP's patterns in its order (the first that matches wins): Java flags (`m` MULTILINE,
/// `s` DOTALL, `i` CASE_INSENSITIVE), pattern, language.
const PATTERNS: &[(&str, &str, &AlertDef)] = &[
    // PHP
    ("ms", r"<\?php\s*.+?;\s*\?>", &PHP),
    ("ms", r"<\?=\s*.+?\s*\?>", &PHP),
    ("", r"\$_POST\s*\[", &PHP),
    ("", r"\$_GET\s*\[", &PHP),
    ("ms", r"<\?php\s*.+?;", &PHP),
    // JSP
    ("ms", r"<%@\s*page\s+.+?%>", &JSP),
    ("ms", r"<%@\s*include.+?%>", &JSP),
    ("ms", r"<%@\s*taglib.+?%>", &JSP),
    ("ms", r"<jsp:directive\.page.+?>", &JSP),
    ("ms", r"<jsp:directive\.include.+?>", &JSP),
    ("ms", r"<jsp:directive\.taglib.+?>", &JSP),
    // Servlet
    (
        "",
        r"import\s+javax\.servlet\.http\.HttpServlet\s*;",
        &SERVLET,
    ),
    ("", r"import\s+javax\.servlet\.http\.\*\s*;", &SERVLET),
    ("msi", r#"@WebServlet\s*\(\s*"/[a-z0-9]+"\s*\)"#, &SERVLET),
    (
        "msi",
        r"public\s+class\s+[a-z0-9]+\s+extends\s+(javax\.servlet\.http\.)?HttpServlet",
        &SERVLET,
    ),
    (
        "msi",
        r"public\s+void\s+doGet\s*\(\s*HttpServletRequest\s+[a-z0-9]+\s*,\s*HttpServletResponse\s+[a-z0-9]+\s*\)",
        &SERVLET,
    ),
    (
        "msi",
        r"public\s+void\s+doPost\s*\(\s*HttpServletRequest\s+[a-z0-9]+\s*,\s*HttpServletResponse\s+[a-z0-9]+\s*\)",
        &SERVLET,
    ),
    // Java
    ("i", r"^package\s+[a-z0-9.]+;", &JAVA),
    ("i", r"^import\s+[a-z0-9.]+;", &JAVA),
    ("ms", r"class\s+[a-z0-9]+\s*\{.+\}", &JAVA),
    (
        "ms",
        r"public\s+static\s+void\s+main\s*\(\s*String\s+[a-z0-9]+\s*\[\s*\]\s*\)\s*\{",
        &JAVA,
    ),
    (
        "msi",
        r"public\s+static\s+void\s+main\s*\(\s*String\s*\[\s*\]\s*[a-z0-9]+\s*\)\s*\{",
        &JAVA,
    ),
    // ASP
    ("i", r"On\s+Error\s+Resume\s+Next", &ASP),
    ("i", r#"Server.CreateObject\s*\(\s*"[a-z0-9.]+"\s*\)"#, &ASP),
    ("i", r#"Request.QueryString\s*\(\s*"[a-z0-9]+"\s*\)"#, &ASP),
    ("i", r"If\s*\(\s*Err.Number\s*.+\)\s*Then", &ASP),
    ("i", r#"<%@\s+LANGUAGE\s*=\s*"VBSCRIPT"\s*%>"#, &ASP),
    // ASP.NET
    ("ms", r"<%@\s+Page.*?%>", &ASP_NET),
    ("ms", r#"<script\s+runat\s*=\s*""#, &ASP_NET),
    ("ms", r"<%Assembly.+?%>", &ASP_NET),
    ("ms", r"<%Control.+?%>", &ASP_NET),
    ("ms", r"<%Implements.+?%>", &ASP_NET),
    ("ms", r"<%MasterType.+?%>", &ASP_NET),
    ("ms", r"<%Master.+?%>", &ASP_NET),
    ("ms", r"<%Page.+?%>", &ASP_NET),
    ("ms", r"<%OutputCache.+?%>", &ASP_NET),
    ("ms", r"<%PreviousPageType.+?%>", &ASP_NET),
    ("ms", r"<%Reference.+?%>", &ASP_NET),
    ("ms", r"<%Register.+?%>", &ASP_NET),
    ("ms", r#"@RenderPage\s*\(\s*".*?"\)"#, &ASP_NET),
    ("ms", r"@RenderBody\s*\(\s*\)", &ASP_NET),
    ("ms", r#"@RenderSection\s*\(\s*".+?"\s*\)"#, &ASP_NET),
    ("ms", r#"Request\s*\[".+?"\]"#, &ASP_NET),
    ("ms", r"@foreach\s*", &ASP_NET),
    ("ms", r#"Database.Open\s*\(\s*""#, &ASP_NET),
    ("ms", r#"db.Query\s*\(\s*""#, &ASP_NET),
    ("ms", r"@switch\s*\(.+?\)\s*\{", &ASP_NET),
    ("", r"^\s*<asp:Menu", &ASP_NET),
    ("", r"^\s*<asp:TreeView", &ASP_NET),
    ("", r"^\s*<asp:SiteMapPath", &ASP_NET),
    // C#
    ("", r#"^<%@\s+Page\s+Language\s*=\s*"C#""#, &C_SHARP),
    ("", r"^using\s+System\s*;", &C_SHARP),
    ("mi", r"^namespace\s+[a-z.]+\s*\{", &C_SHARP),
    (
        "m",
        r"^static\s+void\s+Main\s*\(\s*string\s*\[\s*\]\s*[a-z0-9]+\s*\)",
        &C_SHARP,
    ),
    ("ms", r"@for\s*\(\s*var\s+", &C_SHARP),
    // Never reached: "@foreach\s*" (ASP.NET) above matches first, as in ZAP.
    ("ms", r"@foreach\s*\(\s*var\s+", &C_SHARP),
    // VB.NET
    ("", r"^Imports\s+System[a-zA-Z0-9.]*\s*\z", &VB_NET),
    ("mi", r"^dim\s+[a-z0-9]+\s*=", &VB_NET),
    (
        "mi",
        r"@for\s+[a-z0-9]+\s*=\s*[0-9]+\s+to\s+[0-9]+",
        &VB_NET,
    ),
    ("mi", r"@for\s+each\s+[a-z0-9]+\s+in\s+", &VB_NET),
    ("mi", r"@Select\s+Case", &VB_NET),
    // SQL
    (
        "msi",
        r#"select\s+[a-z0-9., "'()*]+\s+from\s+[a-z0-9._, ]+"#,
        &SQL,
    ),
    ("mi", r"select\s+@@[a-z]+", &SQL),
    ("mi", r"insert\s+into\s+[a-z0-9._]+\s+values\s*\(", &SQL),
    (
        "mi",
        r"insert\s+into\s+[a-z0-9._]+\s*\([a-z0-9_, \t]+\)\s+values\s*\(",
        &SQL,
    ),
    (
        "msi",
        r"insert\s+[a-z0-9._]+\s+\(.+?\)\s+values\s*\(.+?\)",
        &SQL,
    ),
    ("msi", r"insert\s+[a-z0-9._]+\s+values\s*\(.+?\)", &SQL),
    ("mi", r"insert\s+[a-z0-9._]+\s+select\s+", &SQL),
    ("mi", r"update\s+[a-z0-9._]+\s+set\s+", &SQL),
    ("mi", r"update\s+[a-z0-9._]+\s+[a-z0-9_]+\s+set\s+", &SQL),
    ("mi", r"delete\s+from\s+[a-z0-9._]+(\s+where\s+)?", &SQL),
    ("mi", r"truncate\s+table\s+[a-z0-9._]+", &SQL),
    ("mi", r"create\s+database\s+[a-z0-9._]+", &SQL),
    (
        "mi",
        r"create\s+table\s+(if\s+not\s+exists\s+)?[a-z0-9._]+\s*\([^)]+\)",
        &SQL,
    ),
    ("mi", r"create\s+view\s+[a-z0-9._]+", &SQL),
    (
        "mi",
        r"create\s+index\s+[a-z0-9._]+\s+on\s+[a-z0-9._]+\s*\(",
        &SQL,
    ),
    ("mi", r"create\s+procedure\s+[a-z0-9._]+", &SQL),
    ("mi", r"create\s+function\s+[a-z0-9._]+", &SQL),
    ("mi", r"drop\s+database\s+[a-z0-9._]+", &SQL),
    ("mi", r"drop\s+table\s+[a-z0-9._]+", &SQL),
    ("mi", r"drop\s+view\s+[a-z0-9._]+", &SQL),
    ("mi", r"drop\s+index\s+[a-z0-9._]+", &SQL),
    ("mi", r"drop\s+procedure\s+[a-z0-9._]+", &SQL),
    ("mi", r"drop\s+function\s+[a-z0-9._]+", &SQL),
    ("mi", r"grant\s+[a-z]+\s+on\s+[a-z0-9._]+\s+to\s+", &SQL),
    ("mi", r"revoke\s+[a-z0-9 (),]+\s+on\s+", &SQL),
    // Perl
    ("", r"^#!/usr/bin/perl", &PERL),
    ("", r"^use\s+strict\s*;\s*\z", &PERL),
    ("", r"^use\s+warnings\s*;\s*\z", &PERL),
    ("", r"^use\s+[A-Za-z:]+\s*;\s*\z", &PERL),
    ("mi", r"foreach\s+my\s+\$[a-z0-9]+\s*\(", &PERL),
    ("mi", r"^\s*my\s+\$[a-z0-9]+\s*", &PERL),
    ("mi", r"^\s*my\s+%[a-z0-9]+\s*", &PERL),
    ("mi", r"^\s*my\s+@[a-z0-9]+\s*", &PERL),
    ("mi", r"@[a-z0-9]+\s+[a-z0-9]+\s*=\s*\(", &PERL),
    ("i", r"\$#[a-z0-9]{4,}", &PERL),
    ("mi", r"\$[a-z0-9]+\s*\{'[a-z0-9]+'\}\s*=\s*", &PERL),
    ("", r#"die\s+".*?\$!.*?""#, &PERL),
    // Objective C
    ("m", r"^#\s+import\s+<[a-zA-Z0-9/.]+>", &OBJECTIVE_C),
    ("m", r#"^#\s+import\s+"[a-zA-Z0-9/.]+""#, &OBJECTIVE_C),
    (
        "",
        r"@interface\s*[a-zA-Z0-9]+\s*:\s*[a-zA-Z0-9]+\s*\{",
        &OBJECTIVE_C,
    ),
    ("", r"@implementation\s+[a-z]", &OBJECTIVE_C),
    (
        "",
        r"@interface\s+[a-zA-Z0-9]+\s*:\s*[a-zA-Z0-9]+\s*<[a-zA-Z0-9]+>",
        &OBJECTIVE_C,
    ),
    ("", r"@protocol\s+[a-zA-Z0-9]+", &OBJECTIVE_C),
    ("", r"@end\s*\z", &OBJECTIVE_C),
    ("", r"@synthesize", &OBJECTIVE_C),
    // C
    ("", r"#include\s+<[a-zA-Z0-9/]+\.h>", &C),
    ("", r#"#include\s+"[a-zA-Z0-9/]+\.h""#, &C),
    ("", concat!(r"#define\s+.+?", eol!()), &C),
    ("", concat!(r"#ifndef\s+.+?", eol!()), &C),
    ("", r"#endif\s*\z", &C),
    ("", r"\s*char\s*\*\*\s*[a-zA-Z0-9_]+\s*;", &C),
    // C++
    ("", r"#include\s+<iostream\.h>", &CPP),
    ("msi", r"^[a-z0-9]+::[a-z0-9]+\s*\(\s*\).*?\{.+?\}", &CPP),
    ("", r#"(std::)?cout\s*<<\s*".+?"\s*;"#, &CPP),
    // Shell Script
    ("", r"^#!/bin/[a-z]*sh", &SHELL),
    // Node.js
    ("", r"^#!/usr/bin/env\s+node", &NODE),
    // Python
    ("", concat!(r"#!/usr/bin/python.*", eol!()), &PYTHON),
    ("", r"#!/usr/bin/env\s+python", &PYTHON),
    (
        "i",
        r"^\s*def\s+[a-z0-9]+\s*\(\s*[a-z0-9]+\s*\)\s*:",
        &PYTHON,
    ),
    ("i", r"\s*for\s+[a-z0-9]+\s+in\s+[a-z0-9]+:", &PYTHON),
    ("i", r"^\s*try\s*:", &PYTHON),
    ("i", r"^\s*except\s*:", &PYTHON),
    ("i", r"^\s*def\s+main\s*\(\s*\)\s*:", &PYTHON),
    // Ruby
    ("i", r#"^\s*require\s+".+?"\s*\z"#, &RUBY),
    ("i", r"^\s*describe\s+[a-z0-9:]+\s+do", &RUBY),
    ("i", r"^\s*class\s+[a-z0-9]+\s+<\s*[a-z0-9:]+", &RUBY),
    ("msi", r"^\s*def\s+[a-z0-9]+\s*.+?^\s*end\s*$", &RUBY),
    ("i", r"@@active\s*=\s*", &RUBY),
    // Cold Fusion
    ("", r"<cfoutput", &COLD_FUSION),
    ("", r"<cfset", &COLD_FUSION),
    ("", r"<cfexecute", &COLD_FUSION),
    ("", r"<cfexit", &COLD_FUSION),
    ("", r"<cfcomponent", &COLD_FUSION),
    ("", r"<cffunction", &COLD_FUSION),
    ("", r"<cfreturn", &COLD_FUSION),
    ("", r"<cfargument", &COLD_FUSION),
    ("", r"<cfscript", &COLD_FUSION),
    ("", r"<cfloop", &COLD_FUSION),
    ("", r"<cfquery", &COLD_FUSION),
    ("", r"<cfqueryparam", &COLD_FUSION),
    ("", r"<cfdump", &COLD_FUSION),
    ("", r"<cfloop", &COLD_FUSION), // listed twice in ZAP
    ("", r"<cfif", &COLD_FUSION),
    ("", r"<cfelseif", &COLD_FUSION),
    ("", r"<cfelse", &COLD_FUSION),
    ("", r"writeOutput\s*\(", &COLD_FUSION),
    // Visual FoxPro / ActiveVFP
    (
        "msi",
        r#"oRequest\.querystring\s*\(\s*"[a-z0-9]+"\s*\)"#,
        &ACTIVE_VFP,
    ),
    (
        "msi",
        r"define\s+class\s+[a-z0-9]+\s+as\s+[a-z0-9]+",
        &ACTIVE_VFP,
    ),
    (
        "i",
        r"for\s+[a-z0-9]+\s*=\s*[0-9]+\s+to\s+[0-9]+.+?\s+endfor",
        &ACTIVE_VFP,
    ),
    ("msi", r"do\s+while\s+.+?\s+enddo", &ACTIVE_VFP),
    ("msi", r"if\s+.+?\s+endif", &ACTIVE_VFP),
    ("msi", r"do\s+case\s+case\s+.+?\s+endcase", &ACTIVE_VFP),
    ("msi", r"for\s+each\s+.+?\s+endfor", &ACTIVE_VFP),
    // Pascal
    ("msi", r"^program\s+[a-z0-9]+;.*?begin.+?end", &PASCAL),
    // Latex. ZAP's Java strings "\\documentclass", "\\begin" and "\\end" are the regex
    // escapes `\d` (a digit), `\b` (a word boundary) and `\e` (ESC), not a backslash; kept
    // as they behave in ZAP rather than as intended, since `\begin{...}` would flag every
    // page with TeX math. The ESC one never fires: control characters skip the body.
    ("mi", r"[0-9]ocumentclass\s*\{[a-z]+\}", &LATEX),
    ("mi", r"\begin\s*\{[a-z]+\}", &LATEX),
    ("mi", r"\x1Bnd\s*\{[a-z]+\}", &LATEX),
    // ActionScript 3
    (
        "msi",
        r"package\s+[a-z0-9.]+\s*\{(.*import\s+[a-z0-9.]+\s*;)?.+\}",
        &ACTIONSCRIPT,
    ),
];

/// The pattern as `regex` source: Java's flags, CRLF mode, ASCII only.
fn source(flags: &str, pattern: &str) -> String {
    format!("(?{flags}R-u){pattern}")
}

struct Patterns {
    /// First pass: which patterns match at all.
    set: RegexSet,
    regexes: Vec<Regex>,
}

static COMPILED: LazyLock<Patterns> = LazyLock::new(|| {
    let sources: Vec<String> = PATTERNS.iter().map(|(f, p, _)| source(f, p)).collect();
    Patterns {
        set: RegexSet::new(&sources).expect("source code patterns compile"),
        regexes: sources
            .iter()
            .map(|s| Regex::new(s).expect("source code pattern compiles"))
            .collect(),
    }
});

/// ResourceIdentificationUtils.responseContainsControlChars: a control character other
/// than Java's whitespace (`\t`, `\n`, `\x0B`, `\f`, `\r`, `\x1C`..`\x1F`).
fn contains_control_chars(body: &str) -> bool {
    body.chars()
        .any(|c| c.is_control() && !matches!(c, '\t'..='\r' | '\x1C'..='\x1F'))
}

/// The first of ZAP's patterns that matches `body`: its language and the matched text.
fn first_match(body: &[u8]) -> Option<(&'static AlertDef, String)> {
    let p = &*COMPILED;
    let i = p.set.matches(body).into_iter().next()?;
    let (_, src, def) = PATTERNS[i];
    let m = p.regexes[i].find(body)?;
    let mut bytes = m.as_bytes();
    if src.ends_with(EOL) {
        let trimmed = bytes.strip_suffix(b"\n").unwrap_or(bytes);
        bytes = trimmed.strip_suffix(b"\r").unwrap_or(trimmed);
    }
    let mut evidence = String::from_utf8_lossy(bytes).into_owned();
    if evidence.len() > EVIDENCE_LIMIT {
        let mut end = EVIDENCE_LIMIT;
        while !evidence.is_char_boundary(end) {
            end -= 1;
        }
        evidence.truncate(end);
    }
    Some((def, evidence))
}

pub struct SourceCodeDisclosure;

impl PassiveRule for SourceCodeDisclosure {
    fn id(&self) -> u32 {
        10099
    }

    fn name(&self) -> &'static str {
        "Source Code Disclosure"
    }

    fn alerts(&self) -> &'static [&'static AlertDef] {
        &ALERTS
    }

    fn scan(&self, msg: &Message, out: &mut Vec<Finding>) {
        if is_css(msg)
            || is_javascript(msg)
            || is_image(msg)
            || is_font(msg)
            || contains_control_chars(msg.body())
        {
            return;
        }
        // Like ZAP, any status: source code is not only served with 200.
        if let Some((def, evidence)) = first_match(msg.resp_body)
            && !evidence.is_empty()
        {
            out.push(def.raise("", evidence));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zap::util::testing::msg;

    const DESCRIPTION: &str = "Application Source Code was disclosed by the web server.";
    const CODE_SQL: &str = "insert into vulnerabilities values(";
    const CODE_PHP: &str = "<?php echo 'evils'; ?>";
    const CODE_PHP2: &str = "<?=something; ?>";
    const CODE_HTML: &str = "<p>Innocent HTML</p>";

    fn wrap(code: &str) -> String {
        format!("{CODE_HTML}{code}{CODE_HTML}")
    }

    fn scan_body(body: &str) -> Vec<Finding> {
        msg("https://www.example.com")
            .body(body)
            .scan(&SourceCodeDisclosure)
    }

    fn assert_alert(f: &[Finding], evidence: &str, lang: &str) {
        assert_eq!(f.len(), 1, "{f:?}");
        let f = &f[0];
        assert_eq!(f.evidence, evidence);
        assert_eq!(f.param, "");
        assert_eq!(f.other_info, "");
        assert_eq!(f.risk, Risk::Medium);
        assert_eq!(f.confidence, Confidence::Medium);
        assert_eq!(f.def.alert_ref, "10099");
        assert_eq!(f.def.name, format!("Source Code Disclosure - {lang}"));
        assert_eq!(f.def.description, format!("{DESCRIPTION} - {lang}"));
        assert_eq!((f.def.cwe, f.def.wasc), (540, 13));
        assert_eq!(f.def.references, REFS);
    }

    #[test]
    fn every_zap_pattern_is_ported_and_compiles() {
        // ZAP's static block puts 159 patterns (one of them twice).
        assert_eq!(PATTERNS.len(), 159);
        assert_eq!(COMPILED.regexes.len(), PATTERNS.len());
        assert_eq!(COMPILED.set.len(), PATTERNS.len());
        for (_, _, def) in PATTERNS {
            assert!(ALERTS.iter().any(|a| std::ptr::eq(*a, *def)));
        }
    }

    #[test]
    fn just_html_raises_nothing() {
        assert!(scan_body(CODE_HTML).is_empty());
        assert!(scan_body("").is_empty());
    }

    #[test]
    fn php_code_is_flagged() {
        for code in [CODE_PHP, CODE_PHP2] {
            assert_alert(&scan_body(&wrap(code)), code, "PHP");
        }
    }

    #[test]
    fn sql_code_is_flagged() {
        assert_alert(&scan_body(&wrap(CODE_SQL)), CODE_SQL, "SQL");
    }

    #[test]
    fn sql_and_php_raise_one_alert_the_first_pattern_wins() {
        let f = scan_body(&wrap(&format!("{CODE_SQL}{CODE_PHP}")));
        // PHP patterns come first in ZAP's list, whatever the order in the body.
        assert_alert(&f, CODE_PHP, "PHP");
    }

    #[test]
    fn css_javascript_fonts_and_images_are_skipped() {
        let body = wrap(CODE_PHP);
        let skip = |m: crate::zap::util::testing::M| m.scan(&SourceCodeDisclosure).is_empty();
        assert!(skip(
            msg("https://www.example.com/assets/styles.css").body(&body)
        ));
        assert!(skip(
            msg("https://www.example.com/assets/styles")
                .header("Content-Type", "text/css")
                .body(&body)
        ));
        assert!(skip(
            msg("https://www.example.com/assets/scripts")
                .header("Content-Type", "application/javascript")
                .body(&wrap(CODE_PHP2))
        ));
        let body = wrap(CODE_PHP2);
        for file in [
            "font.woff",
            "font.woff2",
            "font.ttf",
            "font.otf",
            "image.gif",
            "image.jpg",
            "image.png",
            "image.bmp",
        ] {
            assert!(skip(msg(&format!("http://example.com/{file}")).body(&body)));
        }
        for ct in [
            "font/ttf",
            "font/otf",
            "font/woff",
            "font/woff2",
            "image/gif",
            "image/jpeg",
            "image/png",
            "image/bmp",
        ] {
            assert!(skip(
                msg("http://example.com/x")
                    .header("Content-Type", ct)
                    .body(&body)
            ));
        }
    }

    #[test]
    fn control_characters_skip_the_response() {
        // ZAP's test body holds U+008A and U+008F (C1 controls).
        assert!(scan_body("<?=#:æ´\u{8a}\u{8f}Dü?>").is_empty());
        assert!(scan_body("<?=x\u{1}?>").is_empty());
        // Java counts \x1C..\x1F as whitespace.
        assert_alert(&scan_body("<?=x\u{1c}?>"), "<?=x\u{1c}?>", "PHP");
        assert_alert(&scan_body("<?=x\t\r\n?>"), "<?=x\t\r\n?>", "PHP");
    }

    #[test]
    fn any_status_and_content_type() {
        let f = msg("https://a.test/x.php")
            .status(500)
            .header("Content-Type", "text/plain")
            .body("$_POST [ 'a' ]")
            .scan(&SourceCodeDisclosure);
        assert_alert(&f, "$_POST [", "PHP");
    }

    #[test]
    fn languages() {
        let cases = [
            (
                "<% x %><%@ page import=\"java.util.*\" %>",
                "<%@ page import=\"java.util.*\" %>",
                "JSP",
            ),
            (
                "import javax.servlet.http.*;",
                "import javax.servlet.http.*;",
                "Servlet",
            ),
            (
                "@WebServlet(\"/Hello\")",
                "@WebServlet(\"/Hello\")",
                "Servlet",
            ),
            (
                "package com.example;\nclass",
                "package com.example;",
                "Java",
            ),
            ("On Error Resume Next", "On Error Resume Next", "ASP"),
            (
                "<%@ Page Language=\"C#\" %>",
                "<%@ Page Language=\"C#\" %>",
                "ASP.NET",
            ),
            ("using System;\nclass X", "using System;", "C#"),
            ("Imports System.Data\n", "Imports System.Data\n", "VB.NET"),
            ("x\nDim total = 1", "Dim total =", "VB.NET"),
            (
                "SELECT name, id FROM users",
                "SELECT name, id FROM users",
                "SQL",
            ),
            ("#!/usr/bin/perl\n", "#!/usr/bin/perl", "Perl"),
            ("use strict;\n", "use strict;\n", "Perl"),
            ("x\nmy $count = 0;", "my $count ", "Perl"),
            ("@implementation myView", "@implementation m", "Objective C"),
            ("#include <stdio.h>", "#include <stdio.h>", "C"),
            ("x\n#define MAX 10\r\n", "#define MAX 10", "C"),
            ("int a; std::cout << \"hi\";", "std::cout << \"hi\";", "C++"),
            ("#!/bin/bash\necho", "#!/bin/bash", "Shell Script"),
            ("#!/usr/bin/env node\n", "#!/usr/bin/env node", "Node.js"),
            ("x\n#!/usr/bin/python3\n", "#!/usr/bin/python3", "Python"),
            ("def main():\n  pass", "def main():", "Python"),
            ("require \"json\"\n", "require \"json\"\n", "Ruby"),
            ("<cfset x = 1>", "<cfset", "Cold Fusion"),
            (
                "DEFINE CLASS foo AS custom",
                "DEFINE CLASS foo AS custom",
                "ActiveVFP",
            ),
            (
                "program hello;\nbegin\nend.",
                "program hello;\nbegin\nend",
                "Pascal",
            ),
            ("1ocumentclass{article}", "1ocumentclass{article}", "Latex"),
            (
                "package foo {\n  public }",
                "package foo {\n  public }",
                "ActionScript 3.0",
            ),
        ];
        for (body, evidence, lang) in cases {
            let f = scan_body(body);
            assert!(!f.is_empty(), "{body:?}: no alert");
            assert_eq!(
                (f[0].evidence.as_str(), f[0].def.name),
                (
                    evidence,
                    format!("Source Code Disclosure - {lang}").as_str()
                ),
                "{body:?}"
            );
        }
    }

    #[test]
    fn java_anchors_and_classes() {
        // `^` without MULTILINE is the start of the body only.
        assert!(scan_body("x\npackage com.example;").is_empty());
        assert!(scan_body("text\nusing System;").is_empty());
        // `$` without MULTILINE: the end, or before a final terminator only.
        assert!(scan_body("#define MAX 10\nmore").is_empty());
        assert!(scan_body("#define MAX 10\n\n").is_empty());
        assert!(scan_body("@end\nx").is_empty());
        assert_alert(&scan_body("x @end \r\n"), "@end \r\n", "Objective C");
        // `.` stops at \r as Java's does.
        assert!(scan_body("x\n#define MAX\r10\n").is_empty());
        // Case-insensitive patterns fold ASCII only; the others are case-sensitive.
        assert!(scan_body("ON ERROR RESUME NEXT").len() == 1);
        assert!(scan_body("$_post[").is_empty());
        // `\s` is ASCII whitespace: a no-break space does not count.
        assert!(scan_body("On\u{a0}Error Resume Next").is_empty());
    }

    #[test]
    fn latex_escapes_behave_as_in_zap() {
        // "\\documentclass", "\\begin", "\\end" are `\d`, `\b`, `\e` in ZAP's regexes.
        assert!(scan_body(r"\documentclass{article}").is_empty());
        assert!(scan_body(r"\begin{document}").is_empty());
        assert!(scan_body(r"\end{document}").is_empty());
        assert_alert(&scan_body("x egin{doc}"), "egin{doc}", "Latex");
        // `\e` needs an ESC, a control character: ZAP skips such bodies, so it never fires.
        assert!(scan_body("\u{1b}nd{doc}").is_empty());
    }

    #[test]
    fn evidence_is_cut() {
        let body = format!("class a {{{}}}", "x".repeat(5000));
        let f = scan_body(&body);
        assert_eq!(f[0].def.name, "Source Code Disclosure - Java");
        assert_eq!(f[0].evidence.len(), EVIDENCE_LIMIT);
        assert!(body.starts_with(&f[0].evidence));
    }

    #[test]
    fn large_bodies_stay_fast() {
        let page = "<div class=\"item\"><a href=\"/p?id=1\">Product name</a> \
            <span>for each customer, if you select from our range</span></div>\n";
        let body = page.repeat((1 << 20) / page.len());
        let start = std::time::Instant::now();
        assert!(scan_body(&body).is_empty());
        let clean = start.elapsed();
        let body = format!("{body}<?php echo 1; ?>");
        assert_alert(&scan_body(&body), "<?php echo 1; ?>", "PHP");
        // Generous: debug build on a slow machine.
        assert!(
            start.elapsed() < std::time::Duration::from_secs(10),
            "{clean:?}, {:?}",
            start.elapsed()
        );
    }
}
