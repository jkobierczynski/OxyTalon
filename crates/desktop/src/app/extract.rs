//! The "Define extract grep item" dialog (Burp-style): build a grep-extract
//! regex by selecting the value you want in a sample response. The dialog
//! takes the text just before and after the selection as start/end delimiters
//! and makes a `(?s)PREFIX(.*?)SUFFIX` regex whose group 1 is the extract —
//! the same thing the Fuzzer's grep rules already pull out (`oxytalon_fuzz`'s
//! `GrepKind::Regex`: group 1, else the whole match). "Add to grep" appends
//! the regex to the Settings tab's grep box and turns the box to regex mode.
//!
//! Desktop-only: the live preview runs `regex::bytes` in the client (the same
//! engine and 1 MiB size limit the daemon uses), nothing is sent.

use super::{App, GREEN, RED};

/// Longest extract kept per match (mirrors `oxytalon_fuzz::grep::MAX_EXTRACT`).
const MAX_EXTRACT: usize = 200;

/// State of the Define-extract dialog, held by the Fuzzer view.
pub(super) struct ExtractDialog {
    pub open: bool,
    /// A sample response to work from (pasted, or loaded from a result).
    sample: String,
    /// The last non-empty selection in the sample, as sorted char indices.
    sel: Option<(usize, usize)>,
    /// How many characters of context to take as each delimiter.
    delim: usize,
    /// The extract regex being built (editable).
    pattern: String,
}

impl Default for ExtractDialog {
    fn default() -> Self {
        ExtractDialog {
            open: false,
            sample: String::new(),
            sel: None,
            delim: 12,
            pattern: String::new(),
        }
    }
}

/// The byte offset of char `idx` in `s` (its length when past the end).
fn byte_at(s: &str, idx: usize) -> usize {
    s.char_indices().nth(idx).map_or(s.len(), |(b, _)| b)
}

/// The text just before `start` and just after `end`, up to `want` characters
/// each and never across a line break — the start and end delimiters.
fn delimiters(sample: &str, start: usize, end: usize, want: usize) -> (String, String) {
    let mut prefix: Vec<char> = Vec::new();
    for c in sample[..start].chars().rev() {
        if c == '\n' || c == '\r' || prefix.len() == want {
            break;
        }
        prefix.push(c);
    }
    prefix.reverse();
    let mut suffix = String::new();
    for c in sample[end..].chars() {
        if c == '\n' || c == '\r' || suffix.chars().count() == want {
            break;
        }
        suffix.push(c);
    }
    (prefix.into_iter().collect(), suffix)
}

/// An extract regex from the delimiters, or `None` when there is nothing to
/// anchor on (both delimiters empty).
///
/// With a closing delimiter the capture is a lazy `(?s)(.*?)SUFFIX`, which
/// stops at the first suffix (and may cross lines to reach it). Without one a
/// lazy `(.*?)` would match the empty string, so the capture instead takes the
/// rest of the line, `([^\r\n]+)` — the delimiters are built within one line,
/// so the value lives on that line too.
fn extract_regex(prefix: &str, suffix: &str) -> Option<String> {
    if prefix.is_empty() && suffix.is_empty() {
        return None;
    }
    if suffix.is_empty() {
        Some(format!(r"{}([^\r\n]+)", regex::escape(prefix)))
    } else {
        Some(format!(
            "(?s){}(.*?){}",
            regex::escape(prefix),
            regex::escape(suffix)
        ))
    }
}

/// Run the extract regex against the sample the way a grep rule would: the
/// first capture group, else the whole match, cut at [`MAX_EXTRACT`] bytes.
/// `Ok(None)` is no match; `Err` is a regex that will not compile.
fn preview(pattern: &str, sample: &str) -> Result<Option<String>, String> {
    if pattern.is_empty() {
        return Err("empty pattern".into());
    }
    let re = regex::bytes::RegexBuilder::new(pattern)
        .size_limit(1 << 20)
        .build()
        .map_err(|e| e.to_string())?;
    let hay = sample.as_bytes();
    let Some(c) = re.captures(hay) else {
        return Ok(None);
    };
    let Some(m) = c.get(1).or_else(|| c.get(0)) else {
        return Ok(None);
    };
    let b = m.as_bytes();
    Ok(Some(
        String::from_utf8_lossy(&b[..b.len().min(MAX_EXTRACT)]).into_owned(),
    ))
}

/// Append a regex grep line, turning the box to regex mode. Existing literal
/// lines are rewritten as case-insensitive escaped regexes so they keep
/// matching the same substrings they did as literals.
fn add_regex_line(grep: &mut String, regex_mode: &mut bool, pattern: &str) {
    if !*regex_mode {
        let kept: Vec<String> = grep
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(|l| format!("(?i){}", regex::escape(l)))
            .collect();
        *grep = kept.join("\n");
        *regex_mode = true;
    }
    if !grep.is_empty() && !grep.ends_with('\n') {
        grep.push('\n');
    }
    grep.push_str(pattern.trim());
}

impl App {
    /// Draw the Define-extract window when it is open (floating, so it shows on
    /// any sub-tab). Seeds its sample from the selected result's response the
    /// first time, builds an extract regex from a selection, and on "Add to
    /// grep" appends it to the current attack's grep box.
    pub(super) fn extract_dialog(&mut self, ctx: &egui::Context) {
        if !self.fuzzer.extract.open {
            return;
        }
        // The selected result's decoded response, for seeding and the Load
        // button (computed before the window to avoid a split borrow).
        let flow_sample: Option<String> = self
            .fuzzer
            .flow
            .as_ref()
            .and_then(|fl| fl.response.as_ref())
            .map(|m| {
                let bytes = super::message_bytes(&super::decoded_message(m.clone()));
                String::from_utf8_lossy(&bytes).into_owned()
            });
        if self.fuzzer.extract.sample.is_empty()
            && let Some(s) = &flow_sample
        {
            self.fuzzer.extract.sample = s.clone();
        }

        let mut window_open = true;
        let mut add: Option<String> = None;
        let mut cancel = false;
        egui::Window::new("Define extract grep item")
            .open(&mut window_open)
            .resizable(true)
            .default_width(560.0)
            .show(ctx, |ui| {
                let d = &mut self.fuzzer.extract;
                ui.label(
                    "Select the value to pull out of the sample response, then \"From \
                     selection\" to build the extract. Group 1 of the regex is extracted.",
                );
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(
                            flow_sample.is_some(),
                            egui::Button::new("Load selected result's response"),
                        )
                        .on_disabled_hover_text("Open a result in the Results tab first")
                        .clicked()
                        && let Some(s) = &flow_sample
                    {
                        d.sample = s.clone();
                        d.sel = None;
                    }
                    ui.add(
                        egui::DragValue::new(&mut d.delim)
                            .range(1..=64)
                            .prefix("delimiter chars: "),
                    )
                    .on_hover_text("How much text around the selection to use as the delimiters");
                });

                let out = egui::TextEdit::multiline(&mut d.sample)
                    .id_salt("extract-sample")
                    .desired_rows(8)
                    .desired_width(f32::INFINITY)
                    .hint_text("Paste a sample response, or load the selected result's")
                    .show(ui);
                if let Some(r) = out.cursor_range {
                    let [a, b] = r.sorted_cursors();
                    let (lo, hi) = (a.index.0, b.index.0);
                    if lo != hi {
                        d.sel = Some((lo, hi));
                    }
                }

                ui.horizontal(|ui| {
                    let can = d.sel.is_some_and(|(lo, hi)| lo != hi);
                    if ui
                        .add_enabled(can, egui::Button::new("From selection"))
                        .on_disabled_hover_text("Select the value in the sample above")
                        .clicked()
                        && let Some((lo, hi)) = d.sel
                    {
                        let (s, e) = (byte_at(&d.sample, lo), byte_at(&d.sample, hi));
                        let (p, suf) = delimiters(&d.sample, s, e, d.delim);
                        if let Some(rx) = extract_regex(&p, &suf) {
                            d.pattern = rx;
                        }
                    }
                });

                ui.label("Extract regex (group 1 is extracted):");
                ui.add(
                    egui::TextEdit::singleline(&mut d.pattern)
                        .desired_width(f32::INFINITY)
                        .hint_text("(?s)id=\"(.*?)\""),
                );

                match preview(&d.pattern, &d.sample) {
                    Ok(Some(v)) => {
                        ui.horizontal(|ui| {
                            ui.strong("Extracted:");
                            ui.add(egui::Label::new(
                                egui::RichText::new(v).monospace().color(GREEN),
                            ));
                        });
                    }
                    Ok(None) => {
                        ui.label(egui::RichText::new("No match in the sample").weak());
                    }
                    Err(e) if d.pattern.trim().is_empty() => {
                        let _ = e;
                        ui.label(egui::RichText::new("Build or type a regex above").weak());
                    }
                    Err(e) => {
                        ui.label(egui::RichText::new(format!("regex: {e}")).color(RED));
                    }
                }

                ui.separator();
                ui.horizontal(|ui| {
                    let ok = preview(&d.pattern, &d.sample).is_ok();
                    if ui
                        .add_enabled(ok, egui::Button::new("Add to grep"))
                        .on_hover_text("Append this regex to the Settings tab's grep box")
                        .clicked()
                    {
                        add = Some(d.pattern.clone());
                    }
                    if ui.button("Cancel").clicked() {
                        cancel = true;
                    }
                });
            });

        if let Some(pat) = add {
            let f = self.fuzzer.cur_mut();
            add_regex_line(&mut f.form.grep, &mut f.form.grep_regex, &pat);
            f.preview = None;
            self.fuzzer.extract.open = false;
        } else if cancel || !window_open {
            self.fuzzer.extract.open = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delimiters_take_surrounding_context_within_the_line() {
        let s = "a\n<b>value</b>\nc";
        // Select "value": byte offsets of the inner text.
        let start = s.find("value").unwrap();
        let end = start + "value".len();
        let (p, suf) = delimiters(s, start, end, 12);
        assert_eq!(p, "<b>");
        assert_eq!(suf, "</b>");
        // A short delimiter length clamps the context.
        let (p, suf) = delimiters(s, start, end, 2);
        assert_eq!(p, "b>");
        assert_eq!(suf, "</");
    }

    #[test]
    fn extract_regex_anchors_on_the_delimiters() {
        let rx = extract_regex("id=\"", "\"").unwrap();
        assert_eq!(rx, r#"(?s)id="(.*?)""#);
        // Something to anchor on is required.
        assert_eq!(extract_regex("", ""), None);
        // No closing delimiter: capture the rest of the line, not a lazy
        // `(.*?)` that would match nothing.
        assert_eq!(extract_regex("v=", ""), Some(r"v=([^\r\n]+)".into()));
        // A leading-only anchor (empty prefix) keeps the lazy form.
        assert_eq!(extract_regex("", "</b>"), Some("(?s)(.*?)</b>".into()));
    }

    #[test]
    fn an_extract_with_no_closing_delimiter_still_pulls_the_value() {
        // A header whose value runs to the end of the line: the selection is
        // "PHP/5.4.3", so there is no suffix.
        let sample = "HTTP/1.1 200 OK\r\nX-Powered-By: PHP/5.4.3\r\n\r\nbody";
        let value = "PHP/5.4.3";
        let start = sample.find(value).unwrap();
        let end = start + value.len();
        let (p, suf) = delimiters(sample, start, end, 12);
        assert!(suf.is_empty(), "nothing after the value on that line");
        let rx = extract_regex(&p, &suf).unwrap();
        // Group 1 is the value, not the empty string.
        assert_eq!(preview(&rx, sample).unwrap(), Some(value.into()));
    }

    #[test]
    fn preview_pulls_the_first_group_like_a_grep_rule() {
        let s = "x token=abc123 y";
        assert_eq!(
            preview(r"token=([a-f0-9]+)", s).unwrap(),
            Some("abc123".into())
        );
        // No group: the whole match.
        assert_eq!(preview(r"\d{3}", "code 4041").unwrap(), Some("404".into()));
        // No match.
        assert_eq!(preview("nope", s).unwrap(), None);
        // A built delimiter regex round-trips.
        let rx = extract_regex("<b>", "</b>").unwrap();
        assert_eq!(preview(&rx, "<b>hello</b>").unwrap(), Some("hello".into()));
        // A bad regex is an error, not a panic.
        assert!(preview("(", s).is_err());
    }

    #[test]
    fn preview_cuts_a_long_extract() {
        let s = "a".repeat(1000);
        let v = preview("a+", &s).unwrap().unwrap();
        assert_eq!(v.len(), MAX_EXTRACT);
    }

    #[test]
    fn adding_a_line_to_a_literal_box_keeps_the_old_lines_matching() {
        // A literal box: existing lines are rewritten as case-insensitive
        // escaped regexes, then the new regex is appended, box now regex.
        let mut grep = "error\nversion 1.0".to_string();
        let mut regex_mode = false;
        add_regex_line(&mut grep, &mut regex_mode, r"id=(\d+)");
        assert!(regex_mode);
        assert_eq!(grep, "(?i)error\n(?i)version 1\\.0\nid=(\\d+)");
        // A box already in regex mode is left as-is but for the new line.
        let mut grep = r"token=(\w+)".to_string();
        let mut regex_mode = true;
        add_regex_line(&mut grep, &mut regex_mode, r"id=(\d+)");
        assert_eq!(grep, "token=(\\w+)\nid=(\\d+)");
    }
}
