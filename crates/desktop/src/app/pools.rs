//! Resource pools: shared concurrency and rate budgets that jobs draw from
//! when they name one. The table is a project-wide, person-only setting,
//! edited in the **Project** view ([`App::pools_section`]); the **Dashboard**
//! shows each pool's live usage only ([`App::dashboard_pools`]). The scan
//! dialogs pick a pool from [`PoolsUi::names`] when any is defined.

use egui::RichText;
use oxytalon_api::pb;

use super::App;

#[derive(Default)]
pub struct PoolsUi {
    /// The pools with their live budgets, as last loaded.
    pub pools: Option<pb::ResourcePools>,
    /// An editable copy of the table (the daemon checks it on save).
    draft: Vec<pb::ResourcePool>,
    /// The draft differs from what is saved.
    dirty: bool,
}

impl PoolsUi {
    /// Take a fresh read; reseed the draft unless it has unsaved edits.
    pub fn on_pools(&mut self, r: &pb::ResourcePools) {
        let saved: Vec<_> = r.pools.iter().filter_map(|v| v.pool.clone()).collect();
        if !self.dirty || self.draft == saved {
            self.draft = saved;
            self.dirty = false;
        }
        self.pools = Some(r.clone());
    }

    pub(super) fn unsaved(&self) -> bool {
        self.dirty
    }

    pub(super) fn drop_edits(&mut self) {
        self.dirty = false;
        if let Some(r) = self.pools.take() {
            self.on_pools(&r);
        }
    }

    /// The names of the defined pools, for the dialogs' pool picker.
    pub fn names(&self) -> Vec<String> {
        self.pools
            .as_ref()
            .map(|p| {
                p.pools
                    .iter()
                    .filter_map(|v| v.pool.as_ref().map(|p| p.name.clone()))
                    .collect()
            })
            .unwrap_or_default()
    }
}

/// Render a resource-pool picker in a scan form: a dropdown of the defined
/// pools (plus "(none)") when any exist, else a hint pointing to the Project
/// view. Writes the chosen pool name (empty = the form's own limits) into
/// `pool`. `salt` must be unique per form.
pub(super) fn pool_picker(ui: &mut egui::Ui, salt: &str, pool: &mut String, names: &[String]) {
    if names.is_empty() {
        ui.label(
            RichText::new("No pools defined — add one in the Project view to share a budget.")
                .weak(),
        );
        return;
    }
    let shown = if pool.is_empty() {
        "(none)".to_string()
    } else {
        pool.clone()
    };
    egui::ComboBox::from_id_salt(salt)
        .selected_text(shown)
        .show_ui(ui, |ui| {
            ui.selectable_value(pool, String::new(), "(none)");
            for n in names {
                ui.selectable_value(pool, n.clone(), n.as_str());
            }
        })
        .response
        .on_hover_text(
            "Draw concurrency and rate from this pool, shared with every other job on it. \
             (none) uses the form's own limits.",
        );
}

impl App {
    /// The pool editor, in the Project view. Person-only: the daemon refuses
    /// an agent and checks the whole table on save. Live usage is shown on the
    /// Dashboard, not here.
    pub(super) fn pools_section(&mut self, ui: &mut egui::Ui) {
        ui.heading("Resource pools");
        ui.label(
            RichText::new(
                "A shared concurrency and rate budget. A job draws from a pool when it names \
                 one (the Resource pool field on the Intruder, active-scan, template, mining \
                 and smuggler forms); every job on a pool shares its budget. See live usage on \
                 the Dashboard.",
            )
            .weak(),
        );
        ui.add_space(crate::panes::z(4.0));
        let mut remove: Option<usize> = None;
        egui::Grid::new("pool-editor")
            .num_columns(5)
            .spacing([crate::panes::z(8.0), crate::panes::z(4.0)])
            .show(ui, |ui| {
                ui.label(RichText::new("name").weak().small());
                ui.label(RichText::new("concurrency").weak().small());
                ui.label(RichText::new("rate/s").weak().small());
                ui.label(RichText::new("note").weak().small());
                ui.label("");
                ui.end_row();
                let row_h = ui.spacing().interact_size.y;
                for i in 0..self.pools.draft.len() {
                    let p = &mut self.pools.draft[i];
                    let mut changed = false;
                    changed |= ui
                        .add_sized(
                            [crate::panes::z(200.0), row_h],
                            egui::TextEdit::singleline(&mut p.name).hint_text("name"),
                        )
                        .changed();
                    changed |= ui
                        .add(egui::DragValue::new(&mut p.max_concurrency).range(1..=64))
                        .changed();
                    changed |= ui
                        .add(
                            egui::DragValue::new(&mut p.rate_per_s)
                                .range(0.1..=1000.0)
                                .speed(0.5),
                        )
                        .changed();
                    changed |= ui
                        .add_sized(
                            [crate::panes::z(340.0), row_h],
                            egui::TextEdit::singleline(&mut p.description).hint_text("note"),
                        )
                        .changed();
                    if ui.button("✖").on_hover_text("Remove this pool").clicked() {
                        remove = Some(i);
                    }
                    if changed {
                        self.pools.dirty = true;
                    }
                    ui.end_row();
                }
            });
        if let Some(i) = remove {
            self.pools.draft.remove(i);
            self.pools.dirty = true;
        }
        ui.add_space(crate::panes::z(4.0));
        ui.horizontal(|ui| {
            if ui.button("➕ Add pool").clicked() {
                self.pools.draft.push(pb::ResourcePool {
                    name: format!("pool-{}", self.pools.draft.len() + 1),
                    max_concurrency: 4,
                    rate_per_s: 10.0,
                    description: String::new(),
                });
                self.pools.dirty = true;
            }
            ui.add_enabled_ui(self.pools.dirty, |ui| {
                if ui.button("Save pools").clicked() {
                    // The answer makes it the saved table; a refused save
                    // stays a draft.
                    self.backend.set_resource_pools(self.pools.draft.clone());
                }
                if ui.button("Revert").clicked() {
                    self.pools.drop_edits();
                }
            });
        });
        ui.label(
            RichText::new("Names are [a-z0-9-], 1–32 characters; up to 32 pools.")
                .weak()
                .small(),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pool(name: &str) -> pb::ResourcePoolView {
        pb::ResourcePoolView {
            pool: Some(pb::ResourcePool {
                name: name.into(),
                max_concurrency: 4,
                rate_per_s: 10.0,
                description: String::new(),
            }),
            in_flight: 0,
            concurrency: 4,
            rate_per_s: 10.0,
            jobs: 0,
        }
    }

    #[test]
    fn a_read_names_the_pools_and_seeds_a_clean_draft() {
        let mut ui = PoolsUi::default();
        assert!(ui.names().is_empty());
        ui.on_pools(&pb::ResourcePools {
            pools: vec![pool("alpha"), pool("beta")],
        });
        assert_eq!(ui.names(), vec!["alpha".to_string(), "beta".to_string()]);
        assert_eq!(ui.draft.len(), 2);
    }

    #[test]
    fn an_edited_draft_survives_a_refresh() {
        let mut ui = PoolsUi::default();
        ui.on_pools(&pb::ResourcePools {
            pools: vec![pool("alpha")],
        });
        // The user edits the draft.
        ui.draft[0].name = "renamed".into();
        ui.dirty = true;
        // A live refresh arrives; the unsaved draft is kept, names track the read.
        ui.on_pools(&pb::ResourcePools {
            pools: vec![pool("alpha")],
        });
        assert_eq!(ui.draft[0].name, "renamed");
        assert_eq!(ui.names(), vec!["alpha".to_string()]);
    }
}
