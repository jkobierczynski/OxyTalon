//! Replay's **Closed** menu: the sessions deleted last, to open again or to
//! delete for good.

use egui::RichText;

use super::{App, RED};

/// How long ago, in one unit: `just now`, `5 min`, `3 h`, `2 d`.
pub(super) fn ago(then_ms: i64, now_ms: i64) -> String {
    let min = (now_ms - then_ms).max(0) / 60_000;
    match min {
        0 => "just now".into(),
        1..60 => format!("{min} min"),
        60..1440 => format!("{} h", min / 60),
        _ => format!("{} d", min / 1440),
    }
}

impl App {
    /// Open the session closed last again.
    pub(super) fn replay_reopen_last(&mut self) {
        match self.replay_closed.first() {
            Some(s) => self.backend.reopen_replay(s.id),
            None => self.log.info("no closed Replay session to open again"),
        }
    }

    pub(super) fn replay_closed_menu(&mut self, ui: &mut egui::Ui) {
        if self.replay_closed.is_empty() {
            return;
        }
        let tip = self.keymap.tip(
            "Sessions you deleted, the last one first. The newest 50 are kept; pick one to \
             open it again with its sends.",
            "replay.reopen",
        );
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as i64);
        let mut open = None;
        let mut forget = false;
        ui.menu_button(format!("Closed ({}) ▾", self.replay_closed.len()), |ui| {
            egui::ScrollArea::vertical()
                .max_height(crate::panes::z(320.0))
                .show(ui, |ui| {
                    for s in &self.replay_closed {
                        let t = s.target.clone().unwrap_or_default();
                        let row = ui
                            .button(format!(
                                "{}  {}  ({})",
                                s.name,
                                t.host,
                                ago(s.closed_ms.unwrap_or(now), now)
                            ))
                            .on_hover_text(format!(
                                "Open it again: {}://{}:{}, {} sends",
                                t.scheme, t.host, t.port, s.send_count
                            ));
                        if row.clicked() {
                            open = Some(s.id);
                            ui.close();
                        }
                    }
                });
            ui.separator();
            // A submenu, so that one stray click does not do it.
            ui.menu_button("Delete for good", |ui| {
                let all = format!("Delete all {} closed sessions", self.replay_closed.len());
                if ui
                    .button(RichText::new(all).color(RED))
                    .on_hover_text("They cannot be opened again. The flows stay in History.")
                    .clicked()
                {
                    forget = true;
                    ui.close();
                }
            });
        })
        .response
        .on_hover_text(tip);
        if let Some(id) = open {
            self.backend.reopen_replay(id);
        }
        if forget {
            self.backend.forget_closed_replay();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ages_are_in_one_unit() {
        let min = 60_000;
        assert_eq!(ago(5, 0), "just now");
        assert_eq!(ago(0, 59 * min), "59 min");
        assert_eq!(ago(0, 60 * min), "1 h");
        assert_eq!(ago(0, 49 * 60 * min), "2 d");
    }
}
