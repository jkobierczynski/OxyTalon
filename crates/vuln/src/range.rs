//! Affected ranges and whether an observed version is in them.

use std::cmp::Ordering;

use serde::{Deserialize, Serialize};

use crate::{Ecosystem, Version};

/// Most events of one range.
pub(crate) const MAX_EVENTS: usize = 512;

/// One point of a range, as OSV writes it (`{"introduced": "0"}`; "0" is
/// before every version).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Event {
    Introduced(String),
    /// The first version that is not affected.
    Fixed(String),
    /// The last version that is.
    LastAffected(String),
    /// Nothing from here on belongs to this range.
    Limit(String),
}

/// Affected versions between events, which can be in any order.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Range {
    pub events: Vec<Event>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Precision {
    Exact,
    /// Only the first numbers are known: `nginx/1.24`, `3.x`.
    Partial,
    /// A product without a version, or with one that cannot be read.
    None,
}

/// A version as seen on a target.
#[derive(Debug, Clone)]
pub struct Observed {
    ecosystem: Ecosystem,
    text: String,
    precision: Precision,
    /// The version; for a partial one, the lowest it can be.
    low: Option<Version>,
    /// For a partial one, the first version it cannot be.
    high: Option<Version>,
}

impl Observed {
    /// Reads `text`. Fewer than three numbers are taken for a partial
    /// version where the ecosystem always writes three; elsewhere `1.0` is a
    /// version of its own (use [`Observed::partial`] when it is known to be
    /// cut).
    pub fn new(ecosystem: Ecosystem, text: &str) -> Observed {
        let text = text.trim();
        let lower = text.to_ascii_lowercase();
        if let Some(cut) = lower
            .strip_suffix(".x")
            .or_else(|| lower.strip_suffix(".*"))
        {
            return Self::partial(ecosystem, cut);
        }
        let Some(version) = Version::parse(ecosystem, text) else {
            return Observed {
                ecosystem,
                text: text.to_owned(),
                precision: Precision::None,
                low: None,
                high: None,
            };
        };
        let three = matches!(
            ecosystem,
            Ecosystem::Npm | Ecosystem::Go | Ecosystem::Bitnami
        );
        let only_numbers = text
            .trim_start_matches(['v', 'V', '='])
            .bytes()
            .all(|b| b.is_ascii_digit() || b == b'.');
        if three && only_numbers && version.numbers().len() < 3 {
            return Self::partial(ecosystem, text);
        }
        Observed {
            ecosystem,
            text: text.to_owned(),
            precision: Precision::Exact,
            low: Some(version),
            high: None,
        }
    }

    /// A version of which only the first numbers are known.
    pub fn partial(ecosystem: Ecosystem, text: &str) -> Observed {
        let text = text.trim();
        let low = Version::parse(ecosystem, text);
        let high = low.as_ref().and_then(|v| {
            let mut n = v.numbers().to_vec();
            let last = n.last_mut()?;
            *last = last.checked_add(1)?;
            let n: Vec<String> = n.iter().map(u128::to_string).collect();
            Version::parse(ecosystem, &n.join("."))
        });
        let known = high.is_some();
        Observed {
            ecosystem,
            text: text.to_owned(),
            precision: if known {
                Precision::Partial
            } else {
                Precision::None
            },
            low: low.filter(|_| known),
            high,
        }
    }

    pub fn ecosystem(&self) -> Ecosystem {
        self.ecosystem
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    pub fn precision(&self) -> Precision {
        self.precision
    }
}

/// Whether an observed version is affected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "verdict")]
pub enum Verdict {
    /// Every version it can be is affected.
    Affected {
        /// `None`: from the first version.
        introduced: Option<String>,
        fixed: Option<String>,
    },
    /// A partial version, of which some are affected.
    Possible {
        fixed: Option<String>,
    },
    NotAffected,
    /// The rules cannot say. Never a match.
    Undecided {
        reason: String,
    },
}

impl Verdict {
    /// Which answer stands when several ranges or records are asked.
    fn rank(&self) -> u8 {
        match self {
            Verdict::Affected { .. } => 3,
            Verdict::Possible { .. } => 2,
            Verdict::Undecided { .. } => 1,
            Verdict::NotAffected => 0,
        }
    }

    pub fn is_match(&self) -> bool {
        self.rank() >= 2
    }

    #[must_use]
    pub(crate) fn or(self, other: Verdict) -> Verdict {
        if other.rank() > self.rank() {
            other
        } else {
            self
        }
    }
}

struct Span<'a> {
    start: Option<(Version, &'a str)>,
    end: Option<End<'a>>,
}

enum End<'a> {
    Before(Version, &'a str),
    Through(Version),
}

fn below(a: &Version, b: &Version) -> bool {
    a.compare(b) == Some(Ordering::Less)
}

impl Range {
    pub fn verdict(&self, seen: &Observed) -> Verdict {
        let Some(low) = &seen.low else {
            return unreadable(seen);
        };
        let spans = match self.spans(seen.ecosystem) {
            Ok(s) => s,
            Err(event) => {
                return Verdict::Undecided {
                    reason: format!("the range names {event:?}, which cannot be read"),
                };
            }
        };
        let mut answer = Verdict::NotAffected;
        for s in &spans {
            answer = answer.or(s.verdict(low, seen.high.as_ref()));
        }
        answer
    }

    /// The affected stretches; the text of an event that cannot be read is
    /// the error.
    fn spans(&self, ecosystem: Ecosystem) -> Result<Vec<Span<'_>>, &str> {
        let mut points: Vec<(Option<Version>, &Event)> = Vec::new();
        for e in &self.events {
            let (Event::Introduced(text)
            | Event::Fixed(text)
            | Event::LastAffected(text)
            | Event::Limit(text)) = e;
            let version = match e {
                Event::Introduced(v) if v == "0" => None,
                Event::Limit(v) if v == "*" => continue,
                _ => Some(Version::parse(ecosystem, text).ok_or(text.as_str())?),
            };
            points.push((version, e));
        }
        let order = |a: &Option<Version>, b: &Option<Version>| match (a, b) {
            (Some(a), Some(b)) => a.compare(b).unwrap_or(Ordering::Equal),
            _ => a.is_some().cmp(&b.is_some()),
        };
        points.sort_by(|a, b| order(&a.0, &b.0));

        let mut spans = Vec::new();
        let mut open: Option<Option<(Version, &str)>> = None;
        for group in points.chunk_by(|a, b| order(&a.0, &b.0).is_eq()) {
            let starts = group.iter().find_map(|(v, e)| match e {
                Event::Introduced(t) => Some(v.clone().map(|v| (v, t.as_str()))),
                _ => None,
            });
            let fixed = group.iter().find_map(|(v, e)| match e {
                Event::Fixed(t) | Event::Limit(t) => Some((v.clone()?, t.as_str())),
                _ => None,
            });
            let last = group.iter().find_map(|(v, e)| match e {
                Event::LastAffected(_) => v.clone(),
                _ => None,
            });
            match (&open, starts, fixed) {
                // Fixed and introduced again in one version: a fix that was
                // not one (Apache 2.4.50). The stretch goes on.
                (Some(_), Some(_), Some(_)) => {}
                (Some(_), None, Some((v, t))) => spans.push(Span {
                    start: open.take().flatten(),
                    end: Some(End::Before(v, t)),
                }),
                (None, Some(s), None) => open = Some(s),
                _ => {}
            }
            if let Some(v) = last
                && let Some(start) = open.take()
            {
                spans.push(Span {
                    start,
                    end: Some(End::Through(v)),
                });
            }
        }
        if let Some(start) = open {
            spans.push(Span { start, end: None });
        }
        Ok(spans)
    }
}

impl Span<'_> {
    /// `high` is the first version a partial one cannot be.
    fn verdict(&self, low: &Version, high: Option<&Version>) -> Verdict {
        let begun = |v: &Version| self.start.as_ref().is_none_or(|(s, _)| !below(v, s));
        let ended = |v: &Version| match &self.end {
            None => false,
            Some(End::Before(e, _)) => !below(v, e),
            Some(End::Through(e)) => below(e, v),
        };
        let fixed = match &self.end {
            Some(End::Before(_, t)) => Some((*t).to_owned()),
            _ => None,
        };
        let affected = |fixed| Verdict::Affected {
            introduced: self.start.as_ref().map(|(_, t)| (*t).to_owned()),
            fixed,
        };
        let Some(high) = high else {
            return if begun(low) && !ended(low) {
                affected(fixed)
            } else {
                Verdict::NotAffected
            };
        };
        let covers = match &self.end {
            None => true,
            Some(End::Before(e, _) | End::Through(e)) => !below(e, high),
        };
        let starts_too_late = self.start.as_ref().is_some_and(|(s, _)| !below(s, high));
        if ended(low) || starts_too_late {
            Verdict::NotAffected
        } else if begun(low) && covers {
            affected(fixed)
        } else {
            Verdict::Possible { fixed }
        }
    }
}

/// Whether one of `versions`, a list without ranges, is the one seen.
pub(crate) fn listed(versions: &[String], seen: &Observed) -> Verdict {
    let affected = Verdict::Affected {
        introduced: None,
        fixed: None,
    };
    // The text itself is enough, also where the rules cannot read it.
    if seen.precision != Precision::Partial && versions.contains(&seen.text) {
        return affected;
    }
    let Some(low) = &seen.low else {
        return unreadable(seen);
    };
    let read = versions
        .iter()
        .filter_map(|v| Version::parse(seen.ecosystem, v));
    match &seen.high {
        None => {
            for v in read {
                if v.compare(low) == Some(Ordering::Equal) {
                    return affected;
                }
            }
        }
        Some(_) => {
            for v in read {
                if v.numbers().starts_with(low.numbers()) {
                    return Verdict::Possible { fixed: None };
                }
            }
        }
    }
    Verdict::NotAffected
}

fn unreadable(seen: &Observed) -> Verdict {
    Verdict::Undecided {
        reason: if seen.text.is_empty() {
            "no version was seen".to_owned()
        } else {
            format!(
                "{:?} cannot be read as a {} version",
                seen.text, seen.ecosystem
            )
        },
    }
}
