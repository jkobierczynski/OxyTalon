//! The live DOM: what pages did with text from outside them while a person
//! browsed in a linked managed browser. Each is a lead, not a finding:
//! nothing was tried, and a DOM scan ([`crate::dom_scan`]) of its page is
//! what confirms it.
//!
//! All of it is the page's word: it is cleaned and bounded before it is
//! kept, and never used for scope or a decision.

use oxytalon_model::{DomLead, Error, ErrorCode, Origin};
use oxytalon_store::leads::{LeadQuery, StoredLead};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{Engine, EventKind};

/// Most leads in one report.
pub const MAX_LEADS: usize = 1000;
/// Leads listed by default and at most.
const LIST: usize = 200;
const MAX_LIST: usize = 1000;

/// `ListDomLeads`: which leads, the one seen last first.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DomLeadsReq {
    /// This one alone.
    pub id: Option<i64>,
    /// One browser tab.
    pub tab: Option<u32>,
    /// `query`, `fragment`, `window_name`, `referrer`, `message`, `storage`.
    pub source: Option<String>,
    /// `innerHTML`, `eval`, `location`, ...
    pub sink: Option<String>,
    /// In the page, the name, the text or the code, any case.
    pub text: Option<String>,
    /// 0: 200; at most 1000.
    pub limit: usize,
    pub offset: usize,
}

impl Engine {
    /// What a linked browser saw. Returns how many leads are new.
    pub fn report_dom_leads(&self, actor: &Origin, leads: Vec<DomLead>) -> Result<usize, Error> {
        crate::agent::person_only(actor, oxytalon_model::Role::Tester, "say what a page did")?;
        self.require_module("browser")?;
        if leads.len() > MAX_LEADS {
            return Err(Error::invalid(format!(
                "at most {MAX_LEADS} leads in one call"
            )));
        }
        if leads.is_empty() {
            return Ok(0);
        }
        let new = self.store().record_dom_leads(&leads)?;
        self.publish(actor, EventKind::DomLeadsChanged { new: new as u64 });
        Ok(new)
    }

    pub fn dom_leads_json(&self, r: DomLeadsReq) -> Result<Value, Error> {
        self.require_module("browser")?;
        let limit = match r.limit {
            0 => LIST,
            n => n.min(MAX_LIST),
        };
        let (leads, total) = self.reader().dom_leads(&LeadQuery {
            id: r.id,
            tab: r.tab,
            source: r.source.as_deref(),
            sink: r.sink.as_deref(),
            text: r.text.as_deref(),
            limit,
            offset: r.offset,
        })?;
        Ok(json!({ "leads": leads, "total": total }))
    }

    pub(crate) fn dom_lead(&self, id: i64) -> Result<StoredLead, Error> {
        self.require_module("browser")?;
        self.reader()
            .dom_lead(id)?
            .ok_or_else(|| Error::new(ErrorCode::NotFound, format!("no lead #{id}")))
    }

    /// Forget every lead. People only, audited.
    pub fn clear_dom_leads(&self, actor: &Origin) -> Result<Value, Error> {
        crate::agent::person_only(
            actor,
            oxytalon_model::Role::Tester,
            "clear the live DOM leads",
        )?;
        self.require_module("browser")?;
        let n = self.store().clear_dom_leads(actor)?;
        self.publish(actor, EventKind::DomLeadsChanged { new: 0 });
        Ok(json!({ "cleared": n }))
    }
}
