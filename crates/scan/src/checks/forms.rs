//! Password input fields: autocomplete left on, and fields served over
//! plain HTTP. OxyTalon's own checks (the ZAP `pscanrules` password rule
//! 10012 covers autocomplete; this is a fresh implementation, not a port).

use oxytalon_model::{Confidence, Dedup, Issue, Location, Severity};

use super::Def;
use crate::zap::util::{Tag, tags};
use crate::{CheckInfo, Exchange, evidence};

pub(crate) const DEFS: &[Def] = &[
    Def {
        id: "password-autocomplete",
        name: "Password field allows autocomplete",
        severity: Severity::Low,
        confidence: Confidence::Medium,
        dedup: Dedup::Path,
        description: "A password input field does not turn off browser autocomplete, so the browser may offer to store the password and fill it in later. On a shared or public computer another user can then read or reuse the credentials.",
        remediation: "Set `autocomplete=\"off\"` (or `autocomplete=\"new-password\"`/`\"current-password\"` where a manager is wanted) on the password field, or on the form.",
        docs: "HTML responses with a body: a `<input type=\"password\">` field where neither the field nor its enclosing form sets `autocomplete=\"off\"`. One finding per path.",
        run: autocomplete,
    },
    Def {
        id: "password-field-cleartext",
        name: "Password field served over plain HTTP",
        severity: Severity::Medium,
        confidence: Confidence::High,
        dedup: Dedup::Path,
        description: "The page was served over plain HTTP and contains a password input. Credentials typed into it, and the page itself, can be read or altered by anyone on the network path.",
        remediation: "Serve pages that collect passwords only over HTTPS, and redirect HTTP to HTTPS.",
        docs: "HTTP (not HTTPS) HTML responses with a body containing a `<input type=\"password\">` field. One finding per path.",
        run: cleartext,
    },
];

/// Password input tags in the document.
fn password_inputs(ex: &Exchange<'_>) -> (String, Vec<Tag>) {
    let html = String::from_utf8_lossy(ex.response.body).into_owned();
    let found = tags(&html)
        .into_iter()
        .filter(|t| {
            t.name == "input"
                && t.attr("type")
                    .is_some_and(|v| v.eq_ignore_ascii_case("password"))
        })
        .collect();
    (html, found)
}

fn html_body(ex: &Exchange<'_>) -> bool {
    ex.has_content() && ex.response.is_html() && !ex.response.body.is_empty()
}

fn off(v: Option<&str>) -> bool {
    v.is_some_and(|v| v.eq_ignore_ascii_case("off"))
}

fn autocomplete(info: &CheckInfo, ex: &Exchange<'_>, out: &mut Vec<Issue>) {
    if !html_body(ex) {
        return;
    }
    let html = String::from_utf8_lossy(ex.response.body).into_owned();
    // Track the autocomplete state of the form each input sits in.
    let mut form_off = false;
    for t in tags(&html) {
        let is_password = t.name == "input"
            && t.attr("type")
                .is_some_and(|v| v.eq_ignore_ascii_case("password"));
        if t.name == "form" {
            form_off = off(t.attr("autocomplete"));
        } else if is_password && !form_off && !off(t.attr("autocomplete")) {
            let excerpt = html[t.start..t.end.min(html.len())].to_string();
            out.push(info.issue(
                "Password field allows autocomplete",
                evidence(Location::ResponseBody, Some((t.start, t.end)), &excerpt),
            ));
            return;
        }
    }
}

fn cleartext(info: &CheckInfo, ex: &Exchange<'_>, out: &mut Vec<Issue>) {
    if ex.https() || !html_body(ex) {
        return;
    }
    let (html, inputs) = password_inputs(ex);
    if let Some(t) = inputs.first() {
        let excerpt = html[t.start..t.end.min(html.len())].to_string();
        out.push(info.issue(
            "Password field served over plain HTTP",
            evidence(Location::ResponseBody, Some((t.start, t.end)), &excerpt),
        ));
    }
}

#[cfg(test)]
mod tests {
    use oxytalon_model::Scheme;

    use crate::testing::{fixture, https};

    const HTML: &str = "HTTP/1.1 200 OK\nContent-Type: text/html";

    #[test]
    fn autocomplete() {
        // Flagged: a bare password field.
        assert_eq!(
            https(HTML, "<form><input type=password name=pw></form>")
                .run("password-autocomplete")
                .len(),
            1
        );
        // Not flagged: autocomplete off on the field.
        assert!(
            https(HTML, "<form><input type=password autocomplete=off></form>")
                .run("password-autocomplete")
                .is_empty()
        );
        // Not flagged: autocomplete off on the form.
        assert!(
            https(
                HTML,
                "<form autocomplete=\"off\"><input type=password></form>"
            )
            .run("password-autocomplete")
            .is_empty()
        );
        // Not flagged: no password field.
        assert!(
            https(HTML, "<form><input type=text name=q></form>")
                .run("password-autocomplete")
                .is_empty()
        );
    }

    #[test]
    fn cleartext() {
        let http = |body: &str| fixture(Scheme::Http, "/login", "", HTML, body);
        assert_eq!(
            http("<form><input type=password></form>")
                .run("password-field-cleartext")
                .len(),
            1
        );
        // Over HTTPS: not flagged.
        assert!(
            https(HTML, "<form><input type=password></form>")
                .run("password-field-cleartext")
                .is_empty()
        );
        // No password field: not flagged.
        assert!(
            http("<form><input type=text></form>")
                .run("password-field-cleartext")
                .is_empty()
        );
    }
}
