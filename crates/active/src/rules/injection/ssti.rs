//! Server-side template injection (reflected).
//!
//! Ported from OWASP ZAP's `SstiScanRule` and its `ssti` package (`TemplateFormat`,
//! `DjangoTemplateFormat`, `GoTemplateFormat`, `ReflectedSinkPoint`)
//! (zap-extensions `ascanrules`, plugin 90035, Apache-2.0) by way of
//! brainproxy's `scan/active/rules/params/ssti.rs` (Apache-2.0).
//!
//! Only the reflected sink is checked (ZAP's stored sinks come from the
//! persistent-XSS spider's source/sink database, which OxyTalon lacks).
//! Deviation: ZAP's LOW-strength "efficient scan" first compares response
//! similarity with a helper OxyTalon does not port; at LOW this rule runs the
//! same arithmetic search without the syntax-fixing prefixes.

use oxytalon_model::{Confidence, Severity};

use crate::policy::Strength;
use crate::probe::{BoxFuture, Response};
use crate::rule::{ActiveRule, AlertDef, Category, Cx, RuleScope};
use crate::util::rand_u64;
use crate::verify::{ComputeOp, Proof, ProofKind};

static ALERT: AlertDef = AlertDef {
    alert_ref: "90035",
    name: "Server Side Template Injection",
    severity: Severity::High,
    confidence: Confidence::High,
    cwe: 1336,
    wasc: 20,
    description: "When the user input is inserted in the template instead of being used as argument in rendering it is \
        evaluated by the template engine. Depending on the template engine it can lead to remote code execution.",
    solution: "Instead of inserting the user input in the template, use it as rendering argument.",
    references: &["https://portswigger.net/research/server-side-template-injection"],
};

static ALERTS: [&AlertDef; 1] = [&ALERT];

const DELIMITER: &str = "zj";
const WAYS_TO_FIX_CODE_SYNTAX: [&str; 4] = ["\"", "'", "1", ""];
const MIN: u32 = 1111;
const MAX: u32 = 9900;

#[derive(Clone, Copy, PartialEq, Debug)]
enum Engine {
    Generic,
    Django,
    Go,
}

#[derive(Clone, Copy, Debug)]
struct TemplateFormat {
    end_tag: &'static str,
    format: &'static str,
    engine: Engine,
}

const fn generic(end_tag: &'static str, format: &'static str) -> TemplateFormat {
    TemplateFormat {
        end_tag,
        format,
        engine: Engine::Generic,
    }
}

const TEMPLATE_FORMATS: [TemplateFormat; 14] = [
    generic(" ", " %d*%d "),
    generic("}", "{%d*%d}"),
    generic("}", "${%d*%d}"),
    generic("}", "#{%d*%d}"),
    generic("}", "{#%d*%d}"),
    generic("}", "{@%d*%d}"),
    generic("}}", "{{%d*%d}}"),
    generic("}}", "{{=%d*%d}}"),
    generic("%>", "<%=%d*%d%>"),
    generic(")${x}", "#set($x=%d*%d)${x}"),
    generic("}\"></p>", "<p th:text=\"${%d*%d}\"></p>"),
    generic(
        "}",
        "{@math key=\"%d\" method=\"multiply\" operand=\"%d\"/}",
    ),
    TemplateFormat {
        end_tag: "}}",
        format: "{{%d0|add:%d0}}",
        engine: Engine::Django,
    },
    TemplateFormat {
        end_tag: "}",
        format: "{{print \"%d\" \"%d\"}}",
        engine: Engine::Go,
    },
];

fn group_thousands(n: u64, sep: char) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(sep);
        }
        out.push(c);
    }
    out
}

impl TemplateFormat {
    fn render_test_and_result(&self, n1: u32, n2: u32) -> Vec<String> {
        let exploit =
            self.format
                .replacen("%d", &n1.to_string(), 1)
                .replacen("%d", &n2.to_string(), 1);
        let result: u64 = match self.engine {
            Engine::Generic => n1 as u64 * n2 as u64,
            Engine::Django => n1 as u64 * 10 + n2 as u64 * 10,
            Engine::Go => format!("{n1}{n2}").parse().unwrap_or(0),
        };
        vec![
            exploit,
            result.to_string(),
            group_thousands(result, ','),
            group_thousands(result, '.'),
        ]
    }

    /// The exploit with `{a}` and `{b}` where the two numbers go, for a
    /// [`Computed`](crate::verify::ProofKind::Computed) proof that the verifier
    /// fills with fresh numbers.
    fn exploit_template(&self) -> String {
        self.format
            .replacen("%d", "{a}", 1)
            .replacen("%d", "{b}", 1)
    }

    fn engine_specific_check(&self, output: &str, render_test: &str) -> bool {
        match self.engine {
            Engine::Go => {
                let stripped: String = render_test
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric())
                    .collect();
                !output.contains(&stripped)
            }
            _ => true,
        }
    }
}

/// On one line, the result between two delimiters.
fn delimited_result(output: &str, result: &str) -> bool {
    if result.is_empty() {
        return false;
    }
    output
        .split(['\n', '\r', '\u{85}', '\u{2028}', '\u{2029}'])
        .any(|line| {
            line.match_indices(result).any(|(p, _)| {
                line[..p].contains(DELIMITER) && line[p + result.len()..].contains(DELIMITER)
            })
        })
}

fn headers_as_string(resp: &Response) -> String {
    let mut s = String::new();
    for (k, v) in &resp.headers {
        s.push_str(&format!("{k}: {v}\r\n"));
    }
    s
}

fn sink_state(resp: &Response) -> String {
    format!("{}{}", resp.body_str(), headers_as_string(resp))
}

fn random_number() -> u32 {
    MIN + (rand_u64() % (MAX - MIN + 1) as u64) as u32
}

pub struct Ssti;

impl ActiveRule for Ssti {
    fn id(&self) -> &'static str {
        "active/ssti"
    }
    fn name(&self) -> &'static str {
        "Server Side Template Injection"
    }
    fn zap_plugin_id(&self) -> u32 {
        90035
    }
    fn cwe(&self) -> u32 {
        1336
    }
    fn wasc(&self) -> u32 {
        20
    }
    fn category(&self) -> Category {
        Category::Injection
    }
    fn alerts(&self) -> &'static [&'static AlertDef] {
        &ALERTS
    }
    fn scope(&self) -> RuleScope {
        RuleScope::Param
    }
    fn scan<'a>(&'a self, cx: &'a Cx<'a>) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let fix = matches!(cx.strength(), Strength::Insane);
            search_for_maths_execution(cx, fix).await;
        })
    }
}

async fn search_for_maths_execution(cx: &Cx<'_>, fix_syntax: bool) {
    let code_fix_prefixes: &[&str] = if fix_syntax {
        &WAYS_TO_FIX_CODE_SYNTAX
    } else {
        &[""]
    };
    for format in &TEMPLATE_FORMATS {
        let template_fixing_prefix = if fix_syntax { format.end_tag } else { "" };
        for code_fix_prefix in code_fix_prefixes {
            if cx.stopped() {
                return;
            }
            let values = format.render_test_and_result(random_number(), random_number());
            let render_test = format!(
                "{code_fix_prefix}{template_fixing_prefix}{DELIMITER}{}{DELIMITER}",
                values[0]
            );
            let Ok(resp) = cx.send_payload(&render_test).await else {
                continue;
            };
            let output = sink_state(&resp);
            for result in &values[1..] {
                if output.contains(result.as_str())
                    && delimited_result(&output, result)
                    && format.engine_specific_check(&output, &render_test)
                {
                    let other = format!("Proof found at render; content contains [{result}]");
                    let mut f = ALERT
                        .raise(Some(cx.point().label()), result.clone())
                        .payload(render_test.clone())
                        .other_info(other);
                    // A plain-arithmetic engine confirms with a fresh product the
                    // detector never sent; a mere reflection shows the expression,
                    // not the result. Django's ×10-and-add and Go's concatenation
                    // are not plain multiplies, so they keep the generic proof.
                    if format.engine == Engine::Generic {
                        let template = format!(
                            "{code_fix_prefix}{template_fixing_prefix}{DELIMITER}{}{DELIMITER}",
                            format.exploit_template()
                        );
                        f = f.proof(Proof::new(ProofKind::Computed {
                            template,
                            op: ComputeOp::Multiply,
                            delimiter: DELIMITER.into(),
                        }));
                    }
                    cx.report(f, &resp);
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::points::{PointKind, PointOptions, points};
    use crate::policy::Threshold;
    use crate::probe::FakeProbe;
    use crate::raw::target;

    fn html(body: &str) -> Response {
        Response::new(
            200,
            vec![("Content-Type".into(), "text/html".into())],
            body.as_bytes().to_vec(),
        )
    }

    async fn scan_rule(answer: impl Fn(&str) -> Response + Send + Sync + 'static) -> usize {
        let raw = b"GET /s?name=bob HTTP/1.1\r\nHost: h\r\n\r\n".to_vec();
        let pts = points(&raw, &PointOptions::default());
        let point = pts
            .into_iter()
            .find(|p| p.kind == PointKind::Query)
            .unwrap();
        let probe = FakeProbe::new(move |raw| {
            let t = target(raw);
            let v = t.split("name=").nth(1).unwrap_or("");
            Ok(answer(&crate::encode::url_decode(v)))
        });
        let cx = Cx::new(
            &probe,
            raw,
            html("ok"),
            Some(point),
            Strength::Medium,
            Threshold::Low,
        );
        Ssti.scan(&cx).await;
        cx.take_findings().len()
    }

    #[tokio::test]
    async fn arithmetic_evaluation_is_found() {
        // Vulnerable template engine: `{{a*b}}` is evaluated.
        let n = scan_rule(|v| {
            // Evaluate a bracketed `{{N*M}}` or `${N*M}` style product.
            let mut out = v.to_string();
            for open in ["{{", "${", "{"] {
                while let Some(i) = out.find(open) {
                    let close = if open == "{{" { "}}" } else { "}" };
                    let Some(j) = out[i..].find(close) else { break };
                    let inner = &out[i + open.len()..i + j];
                    if let Some((a, b)) = inner.split_once('*')
                        && let (Ok(a), Ok(b)) = (a.trim().parse::<u64>(), b.trim().parse::<u64>())
                    {
                        out = format!("{}{}{}", &out[..i], a * b, &out[i + j + close.len()..]);
                        continue;
                    }
                    break;
                }
            }
            html(&format!("<p>{out}</p>"))
        })
        .await;
        assert_eq!(n, 1);
    }

    #[tokio::test]
    async fn safe_app_is_quiet() {
        let n = scan_rule(|v| html(&format!("<p>{v}</p>"))).await;
        assert_eq!(n, 0);
    }

    #[test]
    fn render_tests_and_detection() {
        let r = TEMPLATE_FORMATS[6].render_test_and_result(2614, 1450);
        assert_eq!(r, ["{{2614*1450}}", "3790300", "3,790,300", "3.790.300"]);
        assert!(delimited_result("<h2>Hello zj3790300zj</h2>", "3790300"));
        assert!(!delimited_result("zj\n3790300\nzj", "3790300"));
    }
}
