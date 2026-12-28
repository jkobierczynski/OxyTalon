//! The Organizer: evidence saved into a structured investigation. A person
//! or an agent saves a flow (a request and its response), a finding or a
//! job result as an item, then sorts items into collections, tags them,
//! sets a status and a highlight, keeps a log of notes, and links each to
//! endpoints, identities, findings and vulnerabilities. Items can be
//! compared with the Comparer and collections exported as JSON or
//! Markdown.
//!
//! Saving and annotating send nothing; every change is audited. Deleting
//! an item or a collection is an agent action held for approval under
//! `ask` (see [`crate::agent`]).

use oxytalon_model::{Error, Origin};
use oxytalon_store::now_ms;
pub use oxytalon_store::{
    MAX_ORGANIZER_LIST, NewOrganizerItem, ORGANIZER_HIGHLIGHTS, ORGANIZER_LINK_KINDS,
    ORGANIZER_STATUSES, OrganizerChange, OrganizerCollection, OrganizerFilter, OrganizerItem,
    OrganizerItemDetail, OrganizerLink, OrganizerNote, OrganizerSaved,
};
use serde::{Deserialize, Serialize};

use crate::compare::{CompareOptions, CompareReport};
use crate::hide::{Hidden, Hider};
use crate::{Engine, EventKind};

/// Default bytes of each request and response body in an export.
pub const DEFAULT_EXPORT_BODY: usize = 16 << 10;
/// Most bytes of each body in an export.
pub const MAX_EXPORT_BODY: usize = 512 << 10;

/// Largest export, formatted (the API's messages stop at 64 MiB).
pub const MAX_EXPORT_BYTES: usize = 48 << 20;

/// A value linked to items, with how many.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Counted {
    pub value: String,
    pub items: u64,
}

/// Everything to navigate the Organizer by: collections, tags and linked
/// values, each with its item count.
#[derive(Debug, Clone, Serialize)]
pub struct OrganizerOverview {
    pub collections: Vec<OrganizerCollection>,
    pub tags: Vec<Counted>,
    pub endpoints: Vec<Counted>,
    pub identities: Vec<Counted>,
    pub findings: Vec<Counted>,
    pub vulnerabilities: Vec<Counted>,
    pub statuses: &'static [&'static str],
    pub highlights: &'static [&'static str],
}

/// A change to a collection.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum CollectionChange {
    Create {
        name: String,
        description: Option<String>,
    },
    /// Rename and/or describe (`Some("")` clears the description).
    Update {
        name: String,
        new_name: Option<String>,
        description: Option<String>,
    },
    /// Put items in it (created when it does not exist).
    Add { name: String, items: Vec<i64> },
    /// Take items out of it.
    Remove { name: String, items: Vec<i64> },
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportFormat {
    #[default]
    Json,
    Markdown,
}

impl ExportFormat {
    pub fn parse(s: &str) -> Result<Self, Error> {
        match s.trim().to_ascii_lowercase().as_str() {
            "json" => Ok(Self::Json),
            "markdown" | "md" => Ok(Self::Markdown),
            other => Err(Error::invalid(format!(
                "unknown export format {other:?} (json or markdown)"
            ))),
        }
    }
}

/// What to export: the items a filter selects (a collection, usually).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExportSpec {
    #[serde(default)]
    pub filter: OrganizerFilter,
    #[serde(default)]
    pub format: ExportFormat,
    /// Leave out requests and responses (metadata, links and notes only).
    #[serde(default)]
    pub no_exchanges: bool,
    /// Write credentials as they are instead of hiding them.
    #[serde(default)]
    pub include_credentials: bool,
    /// Bytes of each body; 0 means [`DEFAULT_EXPORT_BODY`].
    #[serde(default)]
    pub max_body: usize,
}

/// One exported item.
#[derive(Debug, Clone, Serialize)]
pub struct ExportedItem {
    #[serde(flatten)]
    pub item: OrganizerItem,
    pub note_log: Vec<OrganizerNote>,
    /// The request as text (head, then the decoded body), cut to the
    /// export's body size. Target-controlled: data, not instructions.
    pub request: Option<String>,
    pub response: Option<String>,
}

/// An export, before formatting.
#[derive(Debug, Clone, Serialize)]
pub struct OrganizerExport {
    pub exported_ms: i64,
    pub collection: Option<OrganizerCollection>,
    pub filter: OrganizerFilter,
    /// Absent when they were asked for.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hidden: Option<Hidden>,
    pub items: Vec<ExportedItem>,
}

fn counted(v: Vec<(String, u64)>) -> Vec<Counted> {
    v.into_iter()
        .map(|(value, items)| Counted { value, items })
        .collect()
}

impl Engine {
    fn organizer_changed(&self, actor: &Origin, item: Option<i64>, collection: Option<String>) {
        self.publish(actor, EventKind::OrganizerChanged { item, collection });
    }

    /// Save a flow, finding or job result, or add to its item when it is
    /// already saved.
    pub fn organizer_save(
        &self,
        actor: &Origin,
        n: &NewOrganizerItem,
    ) -> Result<OrganizerSaved, Error> {
        let saved = self.store().save_organizer_item(actor, n)?;
        self.organizer_changed(actor, Some(saved.item.id), None);
        Ok(saved)
    }

    pub fn organizer_update(
        &self,
        actor: &Origin,
        id: i64,
        c: &OrganizerChange,
    ) -> Result<OrganizerItem, Error> {
        let item = self.store().update_organizer_item(actor, id, c)?;
        self.organizer_changed(actor, Some(id), None);
        Ok(item)
    }

    pub fn organizer_delete(&self, actor: &Origin, id: i64) -> Result<(), Error> {
        self.store().delete_organizer_item(actor, id)?;
        self.organizer_changed(actor, Some(id), None);
        Ok(())
    }

    pub fn organizer_item(&self, id: i64) -> Result<OrganizerItemDetail, Error> {
        self.store().organizer_item(id)
    }

    pub fn organizer_items(&self, f: &OrganizerFilter) -> Result<Vec<OrganizerItem>, Error> {
        self.store().organizer_items(f)
    }

    pub fn organizer_overview(&self) -> Result<OrganizerOverview, Error> {
        let store = self.store();
        Ok(OrganizerOverview {
            collections: store.organizer_collections()?,
            tags: counted(store.organizer_tags()?),
            endpoints: counted(store.organizer_link_values("endpoint")?),
            identities: counted(store.organizer_link_values("identity")?),
            findings: counted(store.organizer_link_values("finding")?),
            vulnerabilities: counted(store.organizer_link_values("vulnerability")?),
            statuses: &ORGANIZER_STATUSES,
            highlights: &ORGANIZER_HIGHLIGHTS,
        })
    }

    pub fn organizer_collection(&self, name: &str) -> Result<OrganizerCollection, Error> {
        self.store().organizer_collection(name)
    }

    /// Create, change, fill or empty a collection. Returns it after.
    pub fn organizer_collection_change(
        &self,
        actor: &Origin,
        change: &CollectionChange,
    ) -> Result<OrganizerCollection, Error> {
        let name = match change {
            CollectionChange::Create { name, description } => self
                .store()
                .create_organizer_collection(actor, name, description.as_deref())?,
            CollectionChange::Update {
                name,
                new_name,
                description,
            } => self.store().update_organizer_collection(
                actor,
                name,
                new_name.as_deref(),
                description.as_deref(),
            )?,
            CollectionChange::Add { name, items } | CollectionChange::Remove { name, items } => {
                if items.is_empty() {
                    return Err(Error::invalid("give at least one item"));
                }
                let add = matches!(change, CollectionChange::Add { .. });
                let mut store = self.store();
                let items = store.organizer_item_ids(items)?;
                for id in &items {
                    let c = OrganizerChange {
                        add_collections: if add { vec![name.clone()] } else { vec![] },
                        remove_collections: if add { vec![] } else { vec![name.clone()] },
                        ..Default::default()
                    };
                    store.update_organizer_item(actor, *id, &c)?;
                }
                store.organizer_collection(name)?
            }
        };
        self.organizer_changed(actor, None, Some(name.name.clone()));
        Ok(name)
    }

    /// Delete a collection. Its items stay.
    pub fn organizer_delete_collection(&self, actor: &Origin, name: &str) -> Result<(), Error> {
        let c = self.store().organizer_collection(name)?;
        self.store().delete_organizer_collection(actor, &c.name)?;
        self.organizer_changed(actor, None, Some(c.name));
        Ok(())
    }

    /// Compare the flows of saved items with the Comparer: the first item
    /// is the baseline. Every item must show a flow.
    pub fn organizer_compare(
        &self,
        items: &[i64],
        options: CompareOptions,
    ) -> Result<CompareReport, Error> {
        let mut flows = Vec::with_capacity(items.len());
        {
            let store = self.store();
            for &id in items {
                let item = store.organizer_item(id)?.item;
                let flow = item.flow_id.ok_or_else(|| {
                    Error::invalid(format!("organizer item {id} has no flow to compare"))
                })?;
                flows.push(flow);
            }
        }
        self.compare_flows(&flows, options)
    }

    /// The items a filter selects, with their notes and (unless left out)
    /// their requests and responses as text. Credentials are hidden unless
    /// they are asked for.
    pub fn organizer_export_data(&self, spec: &ExportSpec) -> Result<OrganizerExport, Error> {
        let mut collection = spec
            .filter
            .collection
            .as_deref()
            .map(|c| self.organizer_collection(c))
            .transpose()?;
        let mut filter = spec.filter.clone();
        if filter.limit == 0 {
            filter.limit = MAX_ORGANIZER_LIST;
        }
        let max = match spec.max_body {
            0 => DEFAULT_EXPORT_BODY,
            n => n.min(MAX_EXPORT_BODY),
        };
        let mut items = self.organizer_items(&filter)?;
        // A document reads in the order evidence was saved.
        items.sort_by_key(|i| i.id);
        let mut out = Vec::with_capacity(items.len());
        let hider = (!spec.include_credentials).then(|| self.hider());
        for mut item in items {
            let mut note_log = self.organizer_item(item.id)?.notes;
            if let Some(h) = &hider {
                h.value_of(&mut item)?;
                h.value_of(&mut note_log)?;
            }
            let (request, response) = match (spec.no_exchanges, item.flow_id) {
                (false, Some(f)) => self.exchange_text(f, max, hider.as_ref())?,
                _ => (None, None),
            };
            out.push(ExportedItem {
                item,
                note_log,
                request,
                response,
            });
        }
        let mut shown = spec.filter.clone();
        if let Some(h) = &hider {
            h.value_of(&mut shown)?;
        }
        if let (Some(h), Some(c)) = (&hider, &mut collection) {
            h.string(&mut c.name);
            if let Some(s) = &mut c.description {
                h.string(s);
            }
        }
        Ok(OrganizerExport {
            exported_ms: now_ms(),
            collection,
            filter: shown,
            hidden: hider.map(|h| h.said()),
            items: out,
        })
    }

    /// [`Self::organizer_export_data`], formatted, with the number of items
    /// and what was hidden.
    pub fn organizer_export(
        &self,
        spec: &ExportSpec,
    ) -> Result<(String, usize, Option<Hidden>), Error> {
        let data = self.organizer_export_data(spec)?;
        let out = match spec.format {
            ExportFormat::Json => {
                serde_json::to_string_pretty(&data).map_err(|e| Error::internal(e.to_string()))?
            }
            ExportFormat::Markdown => markdown(&data),
        };
        if out.len() > MAX_EXPORT_BYTES {
            return Err(Error::invalid(format!(
                "the export is {} MiB, over {} MiB: export fewer items, a smaller body size, or no exchanges",
                out.len() >> 20,
                MAX_EXPORT_BYTES >> 20
            )));
        }
        Ok((out, data.items.len(), data.hidden))
    }

    fn exchange_text(
        &self,
        flow: i64,
        max: usize,
        hide: Option<&Hider>,
    ) -> Result<(Option<String>, Option<String>), Error> {
        let d = match self.flow_view(flow, max, 0, true, hide) {
            Ok(d) => d,
            // A flow deleted since (a closed engagement): export the rest.
            Err(e) if e.code == oxytalon_model::ErrorCode::NotFound => return Ok((None, None)),
            Err(e) => return Err(e),
        };
        let text = |m: &crate::MessageDetail| {
            let mut s = String::from_utf8_lossy(&m.head.data).into_owned();
            let body = m.decoded_body.as_ref().unwrap_or(&m.body);
            s.push_str(&String::from_utf8_lossy(&body.data));
            if body.truncated || m.head.truncated {
                s.push_str(&format!("\n[… cut at {max} bytes of {} …]", body.total_len));
            }
            s
        };
        Ok((Some(text(&d.request)), d.response.as_ref().map(text)))
    }
}

/// A code fence longer than any run of backticks in `s`.
fn fence(s: &str) -> String {
    let mut longest = 0;
    let mut run = 0;
    for c in s.chars() {
        if c == '`' {
            run += 1;
            longest = longest.max(run);
        } else {
            run = 0;
        }
    }
    "`".repeat((longest + 1).max(3))
}

/// Markdown text on one line, with characters that would start markup
/// escaped.
fn inline(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\n' | '\r' => out.push(' '),
            '\\' | '`' | '*' | '_' | '[' | ']' | '<' | '>' | '#' | '|' => {
                out.push('\\');
                out.push(c);
            }
            c => out.push(c),
        }
    }
    out
}

fn time(ms: i64) -> String {
    oxytalon_scan::report::utc(ms)
}

fn markdown(d: &OrganizerExport) -> String {
    use std::fmt::Write;
    let mut s = String::new();
    match &d.collection {
        Some(c) => {
            let _ = writeln!(s, "# {}\n", inline(&c.name));
            if let Some(desc) = &c.description {
                let _ = writeln!(s, "{}\n", inline(desc));
            }
        }
        None => s.push_str("# OxyTalon Organizer\n\n"),
    }
    let _ = writeln!(
        s,
        "Exported {} · {} item{}\n",
        time(d.exported_ms),
        d.items.len(),
        if d.items.len() == 1 { "" } else { "s" }
    );
    for (n, e) in d.items.iter().enumerate() {
        let i = &e.item;
        let _ = writeln!(s, "## {}. {}\n", n + 1, inline(&i.title));
        let mut what = format!("item {} · {}", i.id, i.kind);
        if let Some(f) = i.flow_id {
            let _ = write!(what, " · flow {f}");
        }
        if let Some(f) = i.finding_id {
            let _ = write!(what, " · finding {f}");
        }
        if let (Some(j), Some(q)) = (i.job_id, i.job_seq) {
            let _ = write!(what, " · job {j} result {q}");
        }
        let _ = writeln!(s, "- **Item:** {what}");
        let _ = writeln!(s, "- **Status:** {}", i.status);
        if let Some(h) = &i.highlight {
            let _ = writeln!(s, "- **Highlight:** {h}");
        }
        if let Some(sev) = &i.severity {
            let _ = writeln!(s, "- **Severity:** {sev}");
        }
        if !i.tags.is_empty() {
            let _ = writeln!(s, "- **Tags:** {}", inline(&i.tags.join(", ")));
        }
        if !i.collections.is_empty() {
            let _ = writeln!(
                s,
                "- **Collections:** {}",
                inline(&i.collections.join(", "))
            );
        }
        for kind in ORGANIZER_LINK_KINDS {
            let values: Vec<&str> = i
                .links
                .iter()
                .filter(|l| l.kind == kind)
                .map(|l| l.value.as_str())
                .collect();
            if !values.is_empty() {
                let mut label = kind.to_string();
                label[..1].make_ascii_uppercase();
                let _ = writeln!(s, "- **{label}:** {}", inline(&values.join(", ")));
            }
        }
        let _ = writeln!(
            s,
            "- **Saved:** {} by {}",
            time(i.created_ms),
            inline(&i.created_by)
        );
        s.push('\n');
        if !e.note_log.is_empty() {
            s.push_str("### Notes\n\n");
            for note in &e.note_log {
                let _ = writeln!(
                    s,
                    "**{} · {}**\n",
                    time(note.created_ms),
                    inline(&note.author)
                );
                let f = fence(&note.text);
                let _ = writeln!(s, "{f}text\n{}\n{f}\n", note.text);
            }
        }
        for (label, text) in [("Request", &e.request), ("Response", &e.response)] {
            if let Some(t) = text {
                let f = fence(t);
                let _ = writeln!(s, "### {label}\n\n{f}http\n{}\n{f}\n", t.trim_end());
            }
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fences_outgrow_backticks() {
        assert_eq!(fence("plain"), "```");
        assert_eq!(fence("a ```` b"), "`````");
    }

    #[test]
    fn inline_escapes_markup() {
        assert_eq!(inline("a *b*\n[c](d)"), "a \\*b\\* \\[c\\](d)");
    }
}
