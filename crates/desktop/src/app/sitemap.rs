//! The Site map view: recorded flows as a tree of hosts and path segments
//! (`SiteMap` RPC, one level per expansion), with counts, methods, status
//! classes and scope refusals per node; hosts coloured by `CheckScope`.
//! Clicking a node filters the flow list beside it (the History table and
//! detail) with the node's query. New flows refresh what is open, at most
//! once a second.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use egui::{Color32, FontId, Key, RichText};
use oxytalon_api::pb;

use super::scope::{HostScope, layer_color};
use super::{AMBER, App, BLUE, GREEN, RED, View};
use crate::client::{ApiError, Reply, SiteMapKey};

/// Children loaded per expanded node.
const CHILDREN: u32 = 500;
/// Hosts per page.
const HOSTS: u32 = 300;

type NodeKey = (String, String);

#[derive(Default)]
pub struct SiteMapUi {
    filter: String,
    applied: String,
    generation: u64,
    hosts: Vec<pb::SiteNode>,
    hosts_next: Option<String>,
    loaded: bool,
    /// Children per (host, path); a host's own key has an empty path.
    children: HashMap<NodeKey, Vec<pb::SiteNode>>,
    /// Nodes with more children than were loaded.
    more: HashSet<NodeKey>,
    expanded: HashSet<NodeKey>,
    selected: Option<NodeKey>,
    error: Option<ApiError>,
    window_limited: bool,
    stale: bool,
    last_load: Option<Instant>,
}

fn key(n: &pb::SiteNode) -> NodeKey {
    (n.host.clone(), n.path.clone())
}

fn class_color(class: &str) -> Color32 {
    match class {
        "2xx" => GREEN,
        "3xx" => BLUE,
        "4xx" => AMBER,
        "5xx" | "refused" => RED,
        _ => Color32::GRAY,
    }
}

fn classes(n: &pb::SiteNode) -> Vec<(&'static str, u64)> {
    [
        ("1xx", n.status_1xx),
        ("2xx", n.status_2xx),
        ("3xx", n.status_3xx),
        ("4xx", n.status_4xx),
        ("5xx", n.status_5xx),
        ("none", n.no_response.saturating_sub(n.refused)),
        ("refused", n.refused),
    ]
    .into_iter()
    .filter(|(_, v)| *v > 0)
    .collect()
}

impl App {
    fn sitemap_request(&mut self, host: Option<String>, under: String, after: Option<String>) {
        let k = SiteMapKey {
            generation: self.sitemap.generation,
            host: host.clone(),
            under,
            after,
        };
        let limit = if host.is_none() { HOSTS } else { CHILDREN };
        self.backend
            .site_map(k, self.sitemap.applied.clone(), 1, limit);
    }

    /// Load the hosts and every open node again (filter applied, or new flows).
    pub(super) fn sitemap_reload(&mut self) {
        self.sitemap.stale = false;
        self.sitemap.last_load = Some(Instant::now());
        if !self.backend.is_connected() {
            return;
        }
        self.sitemap_request(None, String::new(), None);
        let open: Vec<NodeKey> = self.sitemap.expanded.iter().cloned().collect();
        for (h, p) in open {
            self.sitemap_request(Some(h), p, None);
        }
    }

    fn sitemap_apply(&mut self) {
        let s = &mut self.sitemap;
        s.applied = s.filter.trim().to_string();
        s.generation += 1;
        s.hosts.clear();
        s.hosts_next = None;
        s.children.clear();
        s.more.clear();
        s.error = None;
        s.loaded = false;
        self.sitemap_reload();
    }

    pub(super) fn sitemap_reset(&mut self) {
        self.sitemap = SiteMapUi::default();
    }

    pub(super) fn sitemap_event(&mut self, kind: &pb::event::Kind) {
        if let pb::event::Kind::FlowRecorded(_) = kind {
            self.sitemap.stale = true;
        }
    }

    /// Refresh at most once a second while flows arrive and the view is open.
    pub(super) fn sitemap_tick(&mut self, ctx: &egui::Context) {
        if self.view != View::SiteMap {
            return;
        }
        if !self.sitemap.loaded && self.sitemap.last_load.is_none() {
            self.sitemap_reload();
            return;
        }
        if !self.sitemap.stale || !self.backend.is_connected() {
            return;
        }
        let wait = Duration::from_secs(1);
        match self.sitemap.last_load.map(|t| t.elapsed()) {
            Some(e) if e < wait => ctx.request_repaint_after(wait - e),
            _ => self.sitemap_reload(),
        }
    }

    pub(super) fn sitemap_reply(&mut self, r: Reply) {
        let Reply::SiteMap(k, result) = r else { return };
        if k.generation != self.sitemap.generation {
            return;
        }
        let page = match *result {
            Ok(p) => p,
            Err(e) => {
                self.sitemap.error = Some(e);
                return;
            }
        };
        let s = &mut self.sitemap;
        s.error = None;
        s.window_limited = page.window_limited;
        match k.host {
            None => {
                if k.after.is_none() {
                    s.hosts = page.nodes;
                } else {
                    s.hosts.extend(page.nodes);
                }
                s.hosts_next = page.next_after;
                s.loaded = true;
            }
            Some(h) => {
                let nk = (h, k.under);
                if page.next_after.is_some() {
                    s.more.insert(nk.clone());
                } else {
                    s.more.remove(&nk);
                }
                s.children.insert(nk, page.nodes);
            }
        }
    }

    /// Show `host` in the Site map, opened and selected.
    pub(super) fn sitemap_focus_host(&mut self, host: &str) {
        self.view = View::SiteMap;
        let k = (host.to_ascii_lowercase(), String::new());
        if self.sitemap.expanded.insert(k.clone()) {
            self.sitemap_request(Some(k.0.clone()), String::new(), None);
        }
        self.sitemap.selected = Some(k.clone());
        self.filter_input = format!("host:\"{}\"", k.0);
        self.apply_filter();
        if !self.sitemap.loaded {
            self.sitemap_reload();
        }
    }

    fn sitemap_select(&mut self, n: &pb::SiteNode) {
        self.sitemap.selected = Some(key(n));
        self.filter_input = if self.sitemap.applied.is_empty() {
            n.query.clone()
        } else {
            format!("({}) AND {}", self.sitemap.applied, n.query)
        };
        self.apply_filter();
    }

    fn sitemap_toggle(&mut self, n: &pb::SiteNode) {
        let k = key(n);
        if !self.sitemap.expanded.remove(&k) {
            self.sitemap.expanded.insert(k.clone());
            if !self.sitemap.children.contains_key(&k) {
                self.sitemap_request(Some(k.0), k.1, None);
            }
        }
    }

    fn node_row(&mut self, ui: &mut egui::Ui, n: &pb::SiteNode, depth: usize) {
        let k = key(n);
        let expandable = n.has_children;
        let open = self.sitemap.expanded.contains(&k);
        let port = n.ports.first().map_or(443, |p| *p as u16);
        let row = ui.horizontal(|ui| {
            ui.add_space(depth as f32 * 16.0);
            let arrow = if !expandable {
                " "
            } else if open {
                "▾"
            } else {
                "▸"
            };
            if ui
                .add_enabled_ui(expandable, |ui| {
                    ui.add_sized([14.0, 18.0], egui::Button::new(arrow).frame(false))
                })
                .inner
                .clicked()
            {
                self.sitemap_toggle(n);
            }
            if n.path.is_empty() {
                let (c, tip) = match self.host_scope(&n.host, port) {
                    HostScope::Done(a) => (layer_color(&a), a.summary()),
                    HostScope::Checking => (Color32::GRAY, "checking scope…".into()),
                    HostScope::Failed(e) => (AMBER, e),
                };
                ui.label(RichText::new("●").color(c)).on_hover_text(tip);
            }
            let selected = self.sitemap.selected.as_ref() == Some(&k);
            let mut text = RichText::new(&n.name).font(FontId::monospace(13.0));
            if n.path.is_empty() {
                text = text.strong();
            }
            let r = ui.selectable_label(selected, text).on_hover_text(&n.query);
            if r.clicked() {
                self.sitemap_select(n);
            }
            if r.double_clicked() && expandable {
                self.sitemap_toggle(n);
            }
            ui.label(RichText::new(n.flows.to_string()).weak());
            ui.label(RichText::new(n.methods.join(",")).small());
            for (c, v) in classes(n) {
                ui.label(
                    RichText::new(format!("{c} {v}"))
                        .small()
                        .color(class_color(c)),
                );
            }
            r
        });
        let host = n.host.clone();
        let query = n.query.clone();
        row.inner.context_menu(|ui| {
            if ui.button("Show flows").clicked() {
                self.sitemap_select(n);
                ui.close();
            }
            if ui.button("Show in History").clicked() {
                self.sitemap_select(n);
                self.view = View::History;
                ui.close();
            }
            if ui.button("Copy query").clicked() {
                ui.ctx().copy_text(query.clone());
                ui.close();
            }
            ui.separator();
            self.scope_menu(ui, &host, port);
        });
    }

    fn children_rows(&mut self, ui: &mut egui::Ui, k: &NodeKey, depth: usize) {
        let Some(nodes) = self.sitemap.children.get(k).cloned() else {
            ui.horizontal(|ui| {
                ui.add_space(depth as f32 * 16.0 + 20.0);
                ui.label(RichText::new("loading…").weak());
            });
            return;
        };
        for n in &nodes {
            self.node_row(ui, n, depth);
            let nk = key(n);
            if n.has_children && self.sitemap.expanded.contains(&nk) {
                self.children_rows(ui, &nk, depth + 1);
            }
        }
        if self.sitemap.more.contains(k) {
            ui.horizontal(|ui| {
                ui.add_space(depth as f32 * 16.0 + 20.0);
                ui.label(
                    RichText::new(format!(
                        "only the first {CHILDREN} shown: narrow with the filter"
                    ))
                    .color(AMBER),
                );
            });
        }
    }

    pub(super) fn sitemap_view(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label("Filter");
            let r = ui.add(
                egui::TextEdit::singleline(&mut self.sitemap.filter)
                    .id_salt("sitemap-filter")
                    .desired_width(360.0)
                    .font(FontId::monospace(13.0))
                    .hint_text("method:POST, status>=400, NOT host:*.google.com"),
            );
            if (r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)))
                || ui.button("Apply").clicked()
            {
                self.sitemap_apply();
            }
            if ui.button("Refresh").clicked() {
                self.sitemap_reload();
            }
            if ui.button("Collapse all").clicked() {
                self.sitemap.expanded.clear();
            }
            ui.separator();
            ui.label(
                RichText::new(format!(
                    "{} hosts{}",
                    self.sitemap.hosts.len(),
                    if self.sitemap.window_limited {
                        " · newest 100000 flows counted"
                    } else {
                        ""
                    }
                ))
                .weak(),
            );
        });
        if let Some(e) = &self.sitemap.error {
            ui.label(RichText::new(e.to_string()).color(RED));
        }
        egui::Panel::left("sitemap-tree")
            .resizable(true)
            .default_size(520.0)
            .min_size(240.0)
            .show(ui, |ui| {
                egui::ScrollArea::both()
                    .id_salt("sitemap-scroll")
                    .auto_shrink(false)
                    .show(ui, |ui| {
                        if self.sitemap.hosts.is_empty() {
                            ui.label(
                                RichText::new(if self.sitemap.loaded {
                                    "No flows match. Browse through the proxy, or change the filter."
                                } else {
                                    "Loading…"
                                })
                                .weak(),
                            );
                        }
                        let hosts = self.sitemap.hosts.clone();
                        for h in &hosts {
                            self.node_row(ui, h, 0);
                            let k = key(h);
                            if self.sitemap.expanded.contains(&k) {
                                self.children_rows(ui, &k, 1);
                            }
                        }
                        if let Some(next) = self.sitemap.hosts_next.clone()
                            && ui.button("More hosts…").clicked()
                        {
                            self.sitemap_request(None, String::new(), Some(next));
                        }
                    });
            });
        // The selected node: its scope and its flows.
        if let Some((host, path)) = self.sitemap.selected.clone() {
            let port = self
                .sitemap
                .hosts
                .iter()
                .find(|h| h.host == host)
                .and_then(|h| h.ports.first())
                .map_or(443, |p| *p as u16);
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!(
                        "{host}{}",
                        if path.is_empty() { "" } else { &path }
                    ))
                    .strong()
                    .monospace(),
                );
                if ui.button("Open in History").clicked() {
                    self.view = View::History;
                }
            });
            self.scope_actions(ui, &host, port);
        } else {
            ui.label(RichText::new("Select a node to see its flows.").weak());
        }
        egui::Panel::bottom("flow-detail")
            .resizable(true)
            .default_size(330.0)
            .min_size(120.0)
            .show(ui, |ui| {
                ui.set_min_size(ui.available_size());
                self.flow_detail(ui)
            });
        self.flow_table(ui);
    }
}
