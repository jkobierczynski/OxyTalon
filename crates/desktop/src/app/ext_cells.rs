//! Extension-filled cells (phase 7, M5b): History columns and status-bar
//! items whose text an extension's read command produces.
//!
//! Filling a cell is an asynchronous call ([`Backend::fill_ext_cell`]), so
//! the result is cached per cell: a History column keys on the extension,
//! the column and the flow (flows are immutable, so a filled column cell
//! never goes stale); a status item keys on the extension and the item, and
//! is refreshed on a timer. The cache is cleared when an extension changes
//! (`ModulesChanged`), since an update can change what a command returns.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use egui::{Align2, Color32, Vec2};
use oxytalon_api::pb;

use crate::client::{Backend, ExtCellKey};

/// How often status items are refreshed while shown.
const STATUS_REFRESH: Duration = Duration::from_secs(10);
/// Most cached cells before the whole cache is dropped (it refills the
/// visible rows). Bounds memory as the History list grows.
const MAX_CELLS: usize = 20_000;

#[derive(Clone)]
enum CellState {
    Pending,
    Done(String),
    Err(String),
}

/// What to paint for a cell: the text, whether to dim it (pending or an
/// error, which the text itself marks) and, on an error, its message for a
/// tooltip (widgets only; the History table paints cells without hover).
pub(super) struct CellShow {
    pub text: String,
    pub dim: bool,
    pub hover: Option<String>,
}

#[derive(Default)]
pub(super) struct ExtCells {
    cells: HashMap<ExtCellKey, CellState>,
    /// When status items were last refreshed.
    status_at: Option<Instant>,
}

impl ExtCells {
    /// Forget every filled cell (an extension changed, or the project was
    /// reopened), so the next frame refills what it shows.
    pub fn clear(&mut self) {
        self.cells.clear();
        self.status_at = None;
    }

    /// Store a fill reply.
    pub fn on_reply(&mut self, key: ExtCellKey, result: Result<String, String>) {
        let state = match result {
            Ok(text) => CellState::Done(text),
            Err(e) => CellState::Err(e),
        };
        self.cells.insert(key, state);
    }

    /// Ensure a cell is being filled, requesting it once when it is not yet
    /// cached, and return what to paint for it.
    fn show(&mut self, backend: &Backend, key: ExtCellKey) -> CellShow {
        if !self.cells.contains_key(&key) {
            if self.cells.len() >= MAX_CELLS {
                self.cells.clear();
            }
            self.cells.insert(key.clone(), CellState::Pending);
            backend.fill_ext_cell(key.clone());
        }
        match self.cells.get(&key) {
            Some(CellState::Done(t)) => CellShow {
                text: t.clone(),
                dim: false,
                hover: None,
            },
            Some(CellState::Err(e)) => CellShow {
                text: "⚠".into(),
                dim: true,
                hover: Some(e.clone()),
            },
            _ => CellShow {
                text: "…".into(),
                dim: true,
                hover: None,
            },
        }
    }

    /// A History column cell for `flow`, filling it if needed.
    pub fn column(&mut self, backend: &Backend, ext: &str, col: &str, flow: i64) -> CellShow {
        self.show(
            backend,
            ExtCellKey {
                ext: ext.to_string(),
                name: col.to_string(),
                flow: Some(flow),
            },
        )
    }

    /// Draw the loaded extensions' status items in the status bar. Refreshes
    /// them (drops their cached text so they refill) every
    /// [`STATUS_REFRESH`].
    pub fn status_bar(&mut self, ui: &mut egui::Ui, backend: &Backend, exts: &[pb::ExtensionInfo]) {
        let items: Vec<(String, String, String)> = exts
            .iter()
            .filter(|x| x.loaded)
            .flat_map(|x| {
                x.statuses
                    .iter()
                    .map(move |s| (x.id.clone(), s.name.clone(), s.title.clone()))
            })
            .collect();
        if items.is_empty() {
            return;
        }
        let now = Instant::now();
        if self
            .status_at
            .is_none_or(|t| now.duration_since(t) >= STATUS_REFRESH)
        {
            self.status_at = Some(now);
            // Drop only status cells (flow is None); keep column cells.
            self.cells.retain(|k, _| k.flow.is_some());
        }
        for (ext, name, title) in items {
            ui.separator();
            let show = self.show(
                backend,
                ExtCellKey {
                    ext: ext.clone(),
                    name: name.clone(),
                    flow: None,
                },
            );
            let color = if show.dim {
                ui.visuals().weak_text_color()
            } else {
                ui.visuals().text_color()
            };
            let hover = match &show.hover {
                Some(e) => format!("{ext}/{name}\n{e}"),
                None => format!("{ext}/{name}"),
            };
            ui.label(egui::RichText::new(format!("{title}: {}", show.text)).color(color))
                .on_hover_text(hover);
        }
    }
}

/// Paint an extension column cell's text at a cell rectangle (the History
/// table paints cells directly rather than with widgets).
pub(super) fn paint_cell(
    painter: &egui::Painter,
    rect: egui::Rect,
    show: &CellShow,
    text_color: Color32,
    weak: Color32,
) {
    let color = if show.dim { weak } else { text_color };
    painter.with_clip_rect(rect).text(
        rect.left_center() + Vec2::new(6.0, 0.0),
        Align2::LEFT_CENTER,
        &show.text,
        crate::fonts::code(12.5),
        color,
    );
}
