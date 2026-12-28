//! Pausing pages open in linked managed browsers: stop before a chosen
//! request leaves, or at a place in the code, read what the code holds there
//! (an order before it is signed, the key it is signed with), and let it go
//! on.
//!
//! The browsers keep the places and the stopped pages; the daemon passes
//! questions on as for [`crate::page_state`]. A pause changes what a page
//! does, so setting one, taking it away and going on are for people, and
//! audited. **Values are for people too, and nothing of them is stored,
//! logged, audited or put on the event bus.** Agents may see where pages stop
//! and that one stands still.

use oxytalon_model::page_state::{PageAnswer, PageAsk};
use oxytalon_model::pause::{PauseOn, PausePoint, Pauses};
use oxytalon_model::{Error, ErrorCode, Origin};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::Engine;
use crate::jsminer::asset_url;

/// `SetPagePause`.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "do", rename_all = "snake_case", deny_unknown_fields)]
pub enum SetPauseReq {
    /// Stop pages of every linked browser at one more place: either `at`, or
    /// a recorded request: the call `frame` of its stack (0 the newest), or
    /// without `frame` its address, the query left out.
    Pause {
        #[serde(default)]
        at: Option<PauseOn>,
        #[serde(default)]
        flow: Option<i64>,
        #[serde(default)]
        frame: Option<usize>,
        /// Each time, not only once.
        #[serde(default)]
        keep: bool,
    },
    /// No longer; without a point: nowhere.
    Unpause {
        #[serde(default)]
        point: Option<u32>,
    },
    /// Let a stopped page go on; without a stop: every one.
    Continue {
        /// Needed with a stop when several browsers have one of that number.
        #[serde(default)]
        browser: Option<u32>,
        #[serde(default)]
        stop: Option<u32>,
    },
}

/// `GetPausedValues`: what one call of a stopped page holds. Without a stop:
/// the only one there is.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PausedValuesReq {
    pub browser: Option<u32>,
    pub stop: Option<u32>,
    /// 0 is the newest call.
    pub frame: u32,
}

fn not_found(what: impl Into<String>) -> Error {
    Error::new(ErrorCode::NotFound, what)
}

fn no_browser() -> Error {
    not_found("no linked managed browser is open; pauses are for the pages of one that is")
}

/// The place as the audit log keeps it: a query may hold a secret.
fn audited(on: &PauseOn) -> String {
    let cut = |s: &str| s.split(['?', '#']).next().unwrap_or("").to_string();
    match on.clone() {
        PauseOn::Request { contains } => PauseOn::Request {
            contains: cut(&contains),
        },
        PauseOn::Code { url, line, column } => PauseOn::Code {
            url: cut(&url),
            line,
            column,
        },
    }
    .to_string()
}

impl Engine {
    /// What each linked browser says to `ask`. With several, one that fails
    /// becomes a note, unless all do.
    async fn ask_pauses(&self, ask: PageAsk) -> Result<(Vec<(u32, Pauses)>, Vec<String>), Error> {
        let mut said = Vec::new();
        let mut failed: Vec<(u32, Error)> = Vec::new();
        for (number, _) in self.linked_browsers() {
            match self.ask_browser(number, ask.clone()).await {
                Ok(PageAnswer::Pauses(p)) => said.push((number, p)),
                Ok(_) => failed.push((number, Error::internal("it gave another answer"))),
                // Closed since it was listed.
                Err(e) if e.code == ErrorCode::NotFound => {}
                Err(e) => failed.push((number, e)),
            }
        }
        if said.is_empty() && !failed.is_empty() {
            return Err(failed.swap_remove(0).1);
        }
        let notes = failed
            .iter()
            .map(|(n, e)| format!("browser {n}: {}", e.message));
        Ok((said, notes.collect()))
    }

    /// `ListPagePauses`: where pages of the linked browsers stop, and which
    /// stand still now, with their calls. No values.
    pub async fn page_pauses_json(&self) -> Result<Value, Error> {
        self.require_module("browser")?;
        let (said, notes) = self.ask_pauses(PageAsk::Pauses).await?;
        Ok(pauses_json(&said, notes))
    }

    /// `SetPagePause`: people only, audited `browser.pause`,
    /// `browser.unpause` and `browser.continue`.
    pub async fn set_page_pause_json(
        &self,
        actor: &Origin,
        r: SetPauseReq,
    ) -> Result<Value, Error> {
        crate::agent::person_only(
            actor,
            oxytalon_model::Role::Tester,
            "pause pages and let them go on",
        )?;
        self.require_module("browser")?;
        match r {
            SetPauseReq::Pause {
                at,
                flow,
                frame,
                keep,
            } => {
                let on = match (at, flow) {
                    (Some(at), None) if frame.is_none() => at,
                    (None, Some(flow)) => self.pause_of_flow(flow, frame)?,
                    _ => {
                        return Err(Error::invalid(
                            "say where to pause: a place, or a recorded request and one of its \
                             calls",
                        ));
                    }
                };
                on.check().map_err(Error::invalid)?;
                let _one = self.pausing.lock().await;
                let (said, _) = self.ask_pauses(PageAsk::Pauses).await?;
                if said.is_empty() {
                    return Err(no_browser());
                }
                let points = said.iter().flat_map(|(_, p)| &p.points);
                let stops = said.iter().flat_map(|(_, p)| &p.stops);
                let last = points.chain(stops.map(|s| &s.at)).map(|p| p.point).max();
                let new = last.unwrap_or(0).saturating_add(1);
                let at = PausePoint {
                    point: new,
                    on: on.clone(),
                    keep,
                };
                let (said, notes) = self.ask_pauses(PageAsk::Pause { at }).await?;
                let args = json!({ "at": audited(&on), "keep": keep });
                self.store()
                    .append_audit(actor, "browser.pause", &args, "ok")?;
                let mut v = pauses_json(&said, notes);
                let mut points = said.iter().flat_map(|(_, p)| &p.points);
                // A place that is for once is gone when a page stopped there already.
                let mut stops = said.iter().flat_map(|(_, p)| &p.stops);
                v["added"] = json!(
                    points
                        .find(|p| p.on == on)
                        .or_else(|| stops.find(|s| s.at.point == new).map(|s| &s.at))
                        .map(|p| p.point)
                );
                Ok(v)
            }
            SetPauseReq::Unpause { point } => {
                let (before, _) = self.ask_pauses(PageAsk::Pauses).await?;
                let mut points = before.iter().flat_map(|(_, p)| &p.points);
                if let Some(n) = point
                    && !points.any(|p| p.point == n)
                {
                    return Err(not_found(format!("there is no pause {n}")));
                }
                let (said, notes) = self.ask_pauses(PageAsk::Unpause { point }).await?;
                self.store().append_audit(
                    actor,
                    "browser.unpause",
                    &json!({ "point": point }),
                    "ok",
                )?;
                Ok(pauses_json(&said, notes))
            }
            SetPauseReq::Continue { browser, stop } => {
                if stop.is_some() || browser.is_some() {
                    let number = self.meant_stop(browser, stop).await?.0;
                    self.ask_browser(number, PageAsk::Continue { stop }).await?;
                } else {
                    self.ask_pauses(PageAsk::Continue { stop: None }).await?;
                }
                let args = json!({ "browser": browser, "stop": stop });
                self.store()
                    .append_audit(actor, "browser.continue", &args, "ok")?;
                self.page_pauses_json().await
            }
        }
    }

    /// `GetPausedValues`: for a person who paused the page. They may hold
    /// keys and logins, so agents get none.
    pub async fn paused_values_json(
        &self,
        actor: &Origin,
        r: PausedValuesReq,
    ) -> Result<Value, Error> {
        crate::agent::person_only(
            actor,
            oxytalon_model::Role::Tester,
            "read the values of a paused page",
        )?;
        self.require_module("browser")?;
        let (number, stop) = self.meant_stop(r.browser, r.stop).await?;
        let frame = r.frame;
        match self
            .ask_browser(number, PageAsk::Variables { stop, frame })
            .await?
        {
            PageAnswer::Variables(v) => Ok(json!({
                "browser": number, "stop": stop, "frame": frame, "variables": v,
            })),
            _ => Err(Error::internal("the browser gave another answer")),
        }
    }

    /// The stop that is meant, with its browser.
    async fn meant_stop(
        &self,
        browser: Option<u32>,
        stop: Option<u32>,
    ) -> Result<(u32, u32), Error> {
        let (said, _) = self.ask_pauses(PageAsk::Pauses).await?;
        let mut found = said
            .iter()
            .filter(|(n, _)| browser.is_none_or(|want| want == *n))
            .flat_map(|(n, p)| p.stops.iter().map(|s| (*n, s.stop)))
            .filter(|(_, s)| stop.is_none_or(|want| want == *s));
        match (found.next(), found.next()) {
            (Some(one), None) => Ok(one),
            (None, _) => Err(not_found(match stop {
                Some(n) => format!("no page stands still at stop {n}; it went on"),
                None => "no page stands still".into(),
            })),
            _ => Err(Error::invalid(
                "several pages stand still: say which stop, and which browser",
            )),
        }
    }

    /// The place a recorded request names.
    fn pause_of_flow(&self, id: i64, frame: Option<usize>) -> Result<PauseOn, Error> {
        let reader = self.reader();
        let Some(frame) = frame else {
            let f = reader.flow(id)?;
            let url = asset_url(f.scheme, &f.host, f.port, &f.target);
            let contains = url.split(['?', '#']).next().unwrap_or("").to_string();
            return Ok(PauseOn::Request { contains });
        };
        let source = reader.flow_source(id)?.ok_or_else(|| {
            not_found(format!(
                "flow {id} has no source: only requests of a linked managed browser have one"
            ))
        })?;
        let f = source.stack.get(frame).ok_or_else(|| {
            Error::invalid(format!(
                "the request has {} calls in its stack; there is no call {frame}",
                source.stack.len()
            ))
        })?;
        Ok(PauseOn::Code {
            url: f.url.clone(),
            line: f.line,
            column: f.column,
        })
    }
}

fn pauses_json(said: &[(u32, Pauses)], notes: Vec<String>) -> Value {
    // A point is the same in every browser that has it.
    let mut points: Vec<&PausePoint> = Vec::new();
    for p in said.iter().flat_map(|(_, p)| &p.points) {
        if !points.iter().any(|q| q.point == p.point) {
            points.push(p);
        }
    }
    let row = |p: &PausePoint| {
        let mut v = json!(p);
        v["text"] = json!(p.on.to_string());
        v
    };
    let stops = said.iter().flat_map(|(n, p)| {
        p.stops.iter().map(move |s| {
            let mut v = json!(s);
            v["browser"] = json!(n);
            v["at"] = row(&s.at);
            v
        })
    });
    json!({
        "browsers": said.iter().map(|(n, _)| n).collect::<Vec<_>>(),
        "points": points.into_iter().map(row).collect::<Vec<_>>(),
        "stops": stops.collect::<Vec<_>>(),
        "notes": notes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_audit_log_gets_no_query() {
        let on = |contains: &str| PauseOn::Request {
            contains: contains.into(),
        };
        let kept = audited(&on("/api/x?token=abc"));
        assert_eq!(kept, "request with /api/x in its address");
        assert_eq!(audited(&on("?token=abc")), "any request");
        let code = PauseOn::Code {
            url: "https://a.test/a.js?v=1".into(),
            line: 3,
            column: 0,
        };
        assert_eq!(audited(&code), "https://a.test/a.js:3");
    }
}
