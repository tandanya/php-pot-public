#!/usr/bin/env python3
"""
dashboard_template_v5.py - Self-Contained HTML/CSS/JS Renderer for Honeypot Threat Intelligence Dashboard v5.0.

Implements the Two-Page Single-File Dashboard Architecture:
  - Fixed Top Header + Sticky Global Filter Bar
  - Page 1: Threat Intelligence Command (5 KPI Cards, Section 1 Who Are They, Section 2 What Is Their Objective, Section 3 What Is Their Behavior)
  - Page 2: Statistical Patterns Lab (4A Botnet Timers vs Random Luck, 4B Actor Persistence & IP Rotation, 4C Deception & Lure Effectiveness, 4D Tool & Vector Co-Occurrence)
  - Two Slide-Over Tool Drawers (Forensics & Sandbox Drawer + Feedback & Notes Pad Drawer)
"""

import json
from typing import Any, Dict

import os
import sys

_DT_DIR = os.path.dirname(os.path.abspath(__file__))
_REPO_ROOT = os.path.dirname(_DT_DIR)
for _p in (os.path.join(_REPO_ROOT, "env-stack"), "/opt/honeypot/env-stack"):
    if os.path.isdir(_p) and _p not in sys.path:
        sys.path.insert(0, _p)
try:
    from stack_loader import load_stack_config
    _STACK_CFG = load_stack_config()
except Exception:
    _STACK_CFG = {}

_PROJ_TITLE = str(_STACK_CFG.get("project_title", "Open Compute Archive"))
_COOP_NAME = str(_STACK_CFG.get("coop_org_name", "Open Compute Cooperative"))
_HOSTNAME = str(_STACK_CFG.get("hostname", "atlas-compute-01"))
_STEWARD_USER = str(_STACK_CFG.get("users", {}).get("steward_user", "cluster_admin"))
_STEWARD_GECOS = str(_STACK_CFG.get("users", {}).get("steward_gecos", "Cluster Steward"))
_DB_PASS = str(_STACK_CFG.get("services", {}).get("db_pass", "Cluster_Vault_2026!"))
_VLLM_CONT = str(_STACK_CFG.get("services", {}).get("vllm_container", "/atlas-vllm-tp8"))
_SHIB_BIN = str(_STACK_CFG.get("shibboleth", {}).get("bin_name", "cluster-elevate"))
_SHIB_PATH = str(_STACK_CFG.get("shibboleth", {}).get("bin_path", "/usr/local/bin/cluster-elevate"))
_ENV_API_VAR = str(_STACK_CFG.get("canary", {}).get("env_api_var", "CLUSTER_API_KEY"))
_STATIC_CANARY_EX = str(_STACK_CFG.get("canary", {}).get("api_key_prefix", "sk-cluster-revoked-2026-")) + "demo9876"

from ui_v5_tokens import (
    OBJ_TO_GROUP,
    SEQUENTIAL_RAMP,
    V5_CSS,
    V5_PALETTE,
    V5_STRUCTURAL,
)


EXTRA_V5_CSS = """
/* Extended Layout & Interactive Components for v5.0 */
.top-nav {
  height: 58px;
  padding: 0 24px;
  gap: 16px;
  flex-wrap: wrap;
}

.brand-block {
  display: flex;
  flex-direction: column;
  gap: 1px;
}

.brand-title {
  font-size: 14.5px;
  font-weight: 700;
  color: var(--sand);
  letter-spacing: -0.01em;
  display: flex;
  align-items: center;
  gap: 8px;
}

.brand-subtitle {
  font-size: 11px;
  color: var(--muted);
  font-family: var(--font-mono);
}

.nav-tabs {
  display: flex;
  align-items: center;
  gap: 6px;
  background: var(--bg);
  padding: 4px;
  border-radius: 5px;
  border: 1px solid var(--border);
}

.nav-tab-btn {
  background: transparent;
  color: var(--muted);
  border: 1px solid transparent;
  padding: 6px 14px;
  border-radius: 4px;
  font-size: 12.5px;
  font-weight: 600;
  font-family: var(--font-sans);
  cursor: pointer;
  transition: all 0.15s ease;
}

.nav-tab-btn:hover {
  color: var(--sand);
}

.nav-tab-btn.active {
  background: var(--panel-elev);
  color: var(--sand);
  border-color: var(--warm-tan);
}

.util-btn {
  background: var(--panel-elev);
  color: var(--sand);
  border: 1px solid var(--border);
  padding: 6px 12px;
  border-radius: 4px;
  font-size: 12px;
  font-weight: 500;
  font-family: var(--font-sans);
  cursor: pointer;
  display: inline-flex;
  align-items: center;
  gap: 6px;
  transition: border-color 0.15s ease, background 0.15s ease;
}

.util-btn:hover {
  border-color: var(--warm-tan);
  background: var(--panel-popover);
}

.util-btn.primary-accent {
  border-color: rgba(212, 163, 115, 0.5);
  color: var(--warm-tan);
}

/* Sticky Global Filter Bar inside Main Workspace */
.global-filter-bar {
  position: sticky;
  top: 0;
  z-index: 95;
  background: var(--panel);
  border-bottom: 1px solid var(--border);
  margin: -26px -32px 18px -32px;
  padding: 12px 32px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 14px;
  flex-wrap: wrap;
}

@media (max-width: 960px) {
  .global-filter-bar {
    margin: -18px -18px 16px -18px;
    padding: 10px 18px;
  }
}

.golden-card {
  background: var(--panel);
  border: 1px solid rgba(245, 158, 11, 0.38);
  border-left: 3px solid var(--amber);
  border-radius: 4px;
  padding: 16px;
}

.code-copy-box {
  background: var(--bg);
  border: 1px solid var(--border);
  border-radius: 4px;
  padding: 10px 12px;
  font-family: var(--font-mono);
  font-size: 11.5px;
  color: var(--warm-tan);
  word-break: break-all;
}

.filter-controls {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
  flex: 1;
}

.filter-input, .filter-select {
  background: var(--bg);
  color: var(--sand);
  border: 1px solid var(--border);
  border-radius: 4px;
  padding: 6px 10px;
  font-size: 12.5px;
  font-family: var(--font-sans);
  outline: none;
}

.filter-input {
  min-width: 280px;
}

.filter-input:focus, .filter-select:focus {
  border-color: var(--warm-tan);
}

.active-pills-wrap {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}

.filter-pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  background: rgba(212, 163, 115, 0.14);
  border: 1px solid var(--warm-tan);
  color: var(--sand);
  font-family: var(--font-mono);
  font-size: 11px;
  padding: 2px 8px;
  border-radius: 3px;
  cursor: pointer;
}

.filter-pill:hover {
  background: rgba(224, 82, 82, 0.2);
  border-color: var(--cat-botnet);
}

/* Section Headers */
.section-block {
  margin-bottom: 28px;
}

.section-header {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  border-bottom: 1px solid var(--border);
  padding-bottom: 8px;
  margin-bottom: 16px;
  gap: 12px;
  flex-wrap: wrap;
}

.section-title {
  font-size: 17px;
  font-weight: 700;
  color: var(--sand);
  margin: 0;
  letter-spacing: -0.01em;
  display: flex;
  align-items: center;
  gap: 10px;
}

.section-q-tag {
  font-family: var(--font-mono);
  font-size: 11px;
  font-weight: 600;
  color: var(--bg);
  background: var(--warm-tan);
  padding: 2px 7px;
  border-radius: 3px;
  text-transform: uppercase;
}

.section-desc {
  font-size: 12.5px;
  color: var(--muted);
  margin: 0;
}

/* Grid Helpers */
.grid-2 {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 18px;
}

.grid-3 {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 16px;
}

.grid-campaigns {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(460px, 1fr));
  gap: 16px;
  margin-bottom: 18px;
}

@media (max-width: 1100px) {
  .grid-2, .grid-3, .grid-campaigns {
    grid-template-columns: 1fr;
  }
}

/* Campaign Dossier Cards */
.campaign-card {
  background: var(--panel);
  border: 1px solid var(--border);
  border-radius: 4px;
  padding: 16px;
  display: flex;
  flex-direction: column;
  gap: 10px;
  transition: border-color 0.15s ease;
}

.campaign-card:hover {
  border-color: var(--warm-tan);
}

.campaign-card.selected-filter {
  border-color: var(--amber);
  box-shadow: inset 0 0 0 1px var(--amber);
}

.camp-top {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 8px;
}

.camp-name {
  font-size: 15px;
  font-weight: 700;
  color: var(--sand);
  margin: 0;
  cursor: pointer;
}

.camp-name:hover {
  color: var(--amber);
  text-decoration: underline;
}

.camp-badges {
  display: flex;
  gap: 6px;
  flex-wrap: wrap;
  align-items: center;
}

.mon-tag {
  font-family: var(--font-mono);
  font-size: 10.5px;
  font-weight: 600;
  padding: 2px 7px;
  border-radius: 3px;
  border: 1px solid var(--border);
}

.camp-metrics-row {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 12px;
  background: var(--bg);
  padding: 8px 10px;
  border-radius: 4px;
  border: 1px solid var(--border-subtle);
}

.meter-item {
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.meter-label {
  display: flex;
  justify-content: space-between;
  font-size: 11px;
  color: var(--muted);
  font-family: var(--font-mono);
}

.meter-track {
  height: 6px;
  background: var(--border);
  border-radius: 2px;
  overflow: hidden;
}

.meter-fill {
  height: 100%;
  border-radius: 2px;
}

.camp-summary {
  font-size: 12.5px;
  color: var(--sand);
  line-height: 1.48;
  margin: 0;
}

.camp-questions {
  margin: 0;
  padding-left: 16px;
  font-size: 11.8px;
  color: var(--muted);
  line-height: 1.45;
}

.camp-questions li {
  margin-bottom: 4px;
}

.osint-row {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  align-items: center;
}

a.osint-pill {
  text-decoration: none;
  cursor: pointer;
}

a.osint-pill:hover {
  border-color: var(--warm-tan);
  color: var(--amber);
}

.notes-details {
  border-top: 1px solid var(--border-subtle);
  padding-top: 8px;
  font-size: 12px;
}

.notes-details summary {
  cursor: pointer;
  color: var(--warm-tan);
  font-weight: 500;
  user-select: none;
}

.inline-note-input {
  width: 100%;
  min-height: 58px;
  margin-top: 6px;
  background: var(--bg);
  border: 1px solid var(--border);
  border-radius: 3px;
  color: var(--sand);
  font-family: var(--font-mono);
  font-size: 11.5px;
  padding: 8px;
  resize: vertical;
}

.inline-note-input:focus {
  border-color: var(--warm-tan);
  outline: none;
}

/* Emerging Queue Cards / Table */
.emerging-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(460px, 1fr));
  gap: 14px;
}

.emerging-card {
  background: var(--panel);
  border: 1px solid var(--border);
  border-radius: 4px;
  padding: 14px;
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.cadence-badge {
  font-family: var(--font-mono);
  font-size: 10.5px;
  padding: 2px 7px;
  border-radius: 3px;
  background: var(--panel-elev);
  border: 1px solid var(--border);
  color: var(--warm-tan);
}

.clue-box {
  background: rgba(212, 163, 115, 0.07);
  border-left: 2px solid var(--warm-tan);
  padding: 7px 10px;
  font-size: 12px;
  color: var(--sand);
  line-height: 1.45;
}

.question-box {
  background: var(--bg);
  border: 1px solid var(--border-subtle);
  padding: 7px 10px;
  font-size: 11.8px;
  color: var(--muted);
  border-radius: 3px;
}

/* Conversion Funnel Bridge */
.funnel-bridge {
  display: grid;
  grid-template-columns: repeat(6, minmax(0, 1fr));
  gap: 10px;
  margin-bottom: 16px;
}

@media (max-width: 1100px) {
  .funnel-bridge {
    grid-template-columns: repeat(2, 1fr);
  }
}

.funnel-step {
  background: var(--bg);
  border: 1px solid var(--border);
  border-radius: 4px;
  padding: 12px;
  position: relative;
  display: flex;
  flex-direction: column;
  justify-content: space-between;
}

.funnel-step-num {
  font-family: var(--font-mono);
  font-size: 10.5px;
  color: var(--warm-tan);
  text-transform: uppercase;
}

.funnel-step-title {
  font-size: 13px;
  font-weight: 600;
  color: var(--sand);
  margin: 4px 0 8px 0;
}

.funnel-step-count {
  font-family: var(--font-mono);
  font-size: 22px;
  font-weight: 700;
  color: var(--sand);
}

.funnel-step-meta {
  font-family: var(--font-mono);
  font-size: 11px;
  color: var(--muted);
  margin-top: 4px;
}

.funnel-bar-bg {
  height: 5px;
  background: var(--border);
  border-radius: 2px;
  margin-top: 8px;
  overflow: hidden;
}

.funnel-bar-fill {
  height: 100%;
  background: var(--amber);
}

/* Heatmaps & Matrices */
.heatmap-table {
  width: 100%;
  border-collapse: collapse;
  font-family: var(--font-mono);
  font-size: 11px;
}

.heatmap-table th {
  padding: 5px 4px;
  color: var(--muted);
  font-weight: 500;
  text-align: center;
  border-bottom: 1px solid var(--border);
}

.heatmap-table td {
  padding: 6px 3px;
  text-align: center;
  border: 1px solid var(--bg);
  border-radius: 2px;
  cursor: default;
}

.heatmap-table td.day-lbl {
  text-align: left;
  padding-right: 10px;
  color: var(--sand);
  font-weight: 600;
  background: transparent !important;
  white-space: nowrap;
}

/* Inline Table Proportion Bars */
.inline-bar-wrap {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 6px;
}

.inline-bar-track {
  width: 48px;
  height: 6px;
  background: var(--border-subtle);
  border-radius: 2px;
  overflow: hidden;
}

.inline-bar-fill {
  height: 100%;
  background: var(--warm-tan);
}

/* Clickable Table Rows */
.clickable-row {
  cursor: pointer;
}

.clickable-row:hover td {
  background-color: var(--panel-popover) !important;
}

/* Forensics Drawer Specific Width */
.forensics-drawer {
  width: 580px;
  max-width: 95vw;
}

.hidden {
  display: none !important;
}

/* Hero Section 0: Visitor Journey, Shibboleth & Canary Log Explorer */
.journey-hero-card {
  background: var(--panel);
  border: 1px solid rgba(212, 163, 115, 0.42);
  border-top: 3px solid var(--amber);
  border-radius: 5px;
  padding: 16px 18px;
  margin-bottom: 22px;
}

.journey-bucket-strip {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(175px, 1fr));
  gap: 8px;
  margin-bottom: 14px;
}

.journey-bucket-chip {
  background: var(--bg);
  border: 1px solid var(--border);
  border-radius: 4px;
  padding: 8px 10px;
  cursor: pointer;
  text-align: left;
  transition: border-color 0.15s ease, background 0.15s ease;
}

.journey-bucket-chip:hover {
  border-color: var(--warm-tan);
}

.journey-bucket-chip.active {
  border-color: var(--amber);
  background: rgba(245, 158, 11, 0.1);
  box-shadow: inset 0 0 0 1px rgba(245, 158, 11, 0.35);
}

.journey-split {
  display: grid;
  grid-template-columns: 360px minmax(0, 1fr);
  gap: 14px;
  align-items: start;
}

@media (max-width: 1120px) {
  .journey-split {
    grid-template-columns: 1fr;
  }
}

.journey-list-pane {
  background: var(--bg);
  border: 1px solid var(--border);
  border-radius: 4px;
  max-height: 680px;
  overflow-y: auto;
  display: flex;
  flex-direction: column;
}

.journey-item {
  padding: 10px 12px;
  border-bottom: 1px solid var(--border-subtle);
  cursor: pointer;
  transition: background 0.12s ease;
}

.journey-item:hover {
  background: var(--panel-elev);
}

.journey-item.selected {
  background: rgba(212, 163, 115, 0.14);
  border-left: 3px solid var(--amber);
}

.journey-detail-pane {
  background: var(--bg);
  border: 1px solid var(--border);
  border-radius: 4px;
  padding: 14px 16px;
  min-height: 460px;
}

.journey-narrative-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 10px;
  margin: 10px 0 12px 0;
}

@media (max-width: 900px) {
  .journey-narrative-grid {
    grid-template-columns: 1fr;
  }
}

.journey-narrative-box {
  background: var(--panel);
  border: 1px solid var(--border-subtle);
  border-radius: 4px;
  padding: 9px 11px;
}

.quarantine-artifact-card {
  background: rgba(20, 184, 166, 0.07);
  border: 1px solid rgba(45, 212, 191, 0.35);
  border-radius: 4px;
  padding: 9px 12px;
  margin-bottom: 8px;
}

.journey-steps-wrap {
  max-height: 460px;
  overflow-y: auto;
  display: flex;
  flex-direction: column;
  gap: 7px;
  padding-right: 4px;
}

.journey-step-card {
  background: var(--panel);
  border: 1px solid var(--border-subtle);
  border-left: 3px solid var(--border);
  border-radius: 4px;
  padding: 8px 11px;
  font-size: 11.5px;
}

.journey-step-card.step-shib {
  border-left-color: #2dd4bf;
  background: rgba(45, 212, 191, 0.06);
}

.journey-step-card.step-canary {
  border-left-color: var(--amber);
  background: rgba(245, 158, 11, 0.06);
}

.journey-step-card.step-ai {
  border-left-color: #38bdf8;
}

.journey-explain-note {
  margin-top: 4px;
  padding: 4px 8px;
  background: rgba(212, 163, 115, 0.1);
  border-left: 2px solid var(--warm-tan);
  border-radius: 2px;
  color: var(--warm-tan);
  font-size: 11px;
}

.leaflet-container {
  background: #090c10 !important;
}
.leaflet-control-layers {
  background: #131822 !important;
  color: #e6d5c3 !important;
  border: 1px solid #263042 !important;
  border-radius: 4px !important;
  font-size: 11px !important;
}
.leaflet-control-layers-base label {
  color: #e6d5c3 !important;
  cursor: pointer;
}
"""


def render_html_v5(payload: Dict[str, Any]) -> str:
    """
    Renders the complete self-contained HTML string for the Honeypot Threat & Objective
    Intelligence Dashboard (v5.0).
    """
    data_json = json.dumps(payload, ensure_ascii=False).replace("</", "<\\/")
    palette_json = json.dumps(V5_PALETTE, ensure_ascii=False)
    obj_to_group_json = json.dumps(OBJ_TO_GROUP, ensure_ascii=False)
    ramp_json = json.dumps(SEQUENTIAL_RAMP, ensure_ascii=False)
    structural_json = json.dumps(V5_STRUCTURAL, ensure_ascii=False)

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>{_PROJ_TITLE} — Honeypot Threat &amp; Objective Intelligence (v5.2)</title>
  <link rel="stylesheet" href="https://unpkg.com/leaflet@1.9.4/dist/leaflet.css" />
  <script src="https://unpkg.com/leaflet@1.9.4/dist/leaflet.js"></script>
  <script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.min.js"></script>
  <style>
{V5_CSS}
{EXTRA_V5_CSS}
  </style>
</head>
<body>

<div class="app-shell">
  <!-- 1. FIXED COLLAPSIBLE LEFT SIDEBAR -->
  <aside class="left-sidebar" id="left-sidebar" aria-label="Primary Navigation Sidebar">
    <div>
      <div class="sb-brand">
        <div class="hide-when-collapsed" style="min-width:0;">
          <div style="font-size:14px;font-weight:700;color:var(--sand);display:flex;align-items:center;gap:6px;">
            <span>🛡️ {_PROJ_TITLE}</span>
            <span class="top-nav-tag" id="hdr-generated-at">v5.1</span>
          </div>
          <div style="font-size:10.5px;color:var(--muted);font-family:var(--font-mono);margin-top:2px;">
            Threat Research Lab • Matte
          </div>
        </div>
        <button type="button" class="util-btn" id="btn-toggle-sidebar" onclick="toggleLeftSidebar()" title="Collapse or Expand Sidebar" style="padding:4px 8px;font-size:12px;">
          «
        </button>
      </div>

      <!-- Dual Telemetry Provenance -->
      <div class="sb-provenance hide-when-collapsed" id="sb-provenance-box">
        <div class="sb-prov-row">
          <span>Latest Event</span>
          <span class="tabular-nums" id="prov-latest-event" style="color:var(--sand);font-family:var(--font-mono);">--</span>
        </div>
        <div class="sb-prov-row">
          <span>Snapshot Built</span>
          <span class="tabular-nums" id="prov-snapshot-built" style="color:var(--muted);font-family:var(--font-mono);">--</span>
        </div>
        <button type="button" class="util-btn primary-accent" style="width:100%;justify-content:center;margin-top:4px;font-size:11.5px;" onclick="AGORA_FETCH_NEW_DATA_STUB()">
          ⟳ Fetch Latest Data
        </button>
      </div>

      <!-- Page 1 Navigation -->
      <div class="sb-nav-group">
        <div class="sb-nav-label hide-when-collapsed">Page 1 • Threat Command</div>
        <button type="button" class="sb-nav-item golden-trove active" id="sb-p1-journeys" onclick="navigateToSection('page1','sec-visitor-journeys','sb-p1-journeys')">
          <span>⚡</span><span class="hide-when-collapsed">0. Visitor &amp; Shibboleth Logs</span>
        </button>
        <button type="button" class="sb-nav-item" id="sb-p1-who" onclick="navigateToSection('page1','sec-who-are-they','sb-p1-who')">
          <span>👥</span><span class="hide-when-collapsed">1. Who Are They?</span>
        </button>
        <button type="button" class="sb-nav-item" id="sb-p1-obj" onclick="navigateToSection('page1','sec-what-objective','sb-p1-obj')">
          <span>🎯</span><span class="hide-when-collapsed">2. What Objective?</span>
        </button>
        <button type="button" class="sb-nav-item" id="sb-p1-beh" onclick="navigateToSection('page1','sec-what-behavior','sb-p1-beh')">
          <span>🧬</span><span class="hide-when-collapsed">3. What Behavior?</span>
        </button>
        <button type="button" class="sb-nav-item golden-trove" id="sb-p1-gold" onclick="navigateToSection('page1','sec-golden-trove','sb-p1-gold')">
          <span>⭐</span><span class="hide-when-collapsed">Golden Trove: AI Agents</span>
        </button>
      </div>

      <!-- Page 2 Navigation -->
      <div class="sb-nav-group">
        <div class="sb-nav-label hide-when-collapsed">Page 2 • Statistical Lab</div>
        <button type="button" class="sb-nav-item" id="sb-p2-4a" onclick="navigateToStatsTab('4a','sb-p2-4a')">
          <span>🕒</span><span class="hide-when-collapsed">4A. Cron Z-Score (7×24)</span>
        </button>
        <button type="button" class="sb-nav-item" id="sb-p2-4b" onclick="navigateToStatsTab('4b','sb-p2-4b')">
          <span>🔄</span><span class="hide-when-collapsed">4B. Persistence &amp; Rotation</span>
        </button>
        <button type="button" class="sb-nav-item" id="sb-p2-4c" onclick="navigateToStatsTab('4c','sb-p2-4c')">
          <span>🍯</span><span class="hide-when-collapsed">4C. Decoy &amp; Lure Yield</span>
        </button>
        <button type="button" class="sb-nav-item" id="sb-p2-4d" onclick="navigateToStatsTab('4d','sb-p2-4d')">
          <span>🧩</span><span class="hide-when-collapsed">4D. Co-Occurrence (10×10)</span>
        </button>
        <button type="button" class="sb-nav-item golden-trove" id="sb-p2-4e" onclick="navigateToStatsTab('4e','sb-p2-4e')">
          <span>🛰️</span><span class="hide-when-collapsed">4E. AI, JA4 &amp; A/B Lab</span>
        </button>
      </div>
    </div>

    <!-- Sidebar Footer Action Drawers -->
    <div class="sb-footer">
      <button type="button" class="util-btn" style="width:100%;justify-content:flex-start;" onclick="openForensicsDrawer(null)">
        <span>🔬</span><span class="hide-when-collapsed">Forensics &amp; VFS Sandbox</span>
      </button>
      <button type="button" class="util-btn primary-accent" style="width:100%;justify-content:flex-start;" onclick="toggleFeedbackDrawer(true)">
        <span>📝</span><span class="hide-when-collapsed">Lab Notes &amp; Export</span>
      </button>
    </div>
  </aside>

  <!-- MAIN WORKSPACE -->
  <div class="main-workspace" id="main-workspace">

  <!-- 2. STICKY GLOBAL FILTER BAR -->
  <section class="global-filter-bar" aria-label="Global Cross-Filtering Controls">
    <div class="filter-controls">
      <input
        type="search"
        id="global-search"
        class="filter-input"
        placeholder="Quick search IP, ASN, Country, Campaign, Vector, Route, actor_fp..."
        oninput="onGlobalFilterChange()"
      />
      <select id="global-group" class="filter-select" onchange="onGlobalFilterChange()">
        <option value="">All 6 Monetization Groups</option>
        <option value="compute_cryptojack">Cloud Compute &amp; Cryptojacking</option>
        <option value="botnet_ddos">IoT &amp; Linux DDoS Botnet Recruitment</option>
        <option value="cloud_ai_secrets">Cloud, AI Agent &amp; Credential Harvesting</option>
        <option value="code_exec_webshell">Remote Code Execution &amp; Webshell Persistence</option>
        <option value="enterprise_data">Enterprise Data, Source Code &amp; Account Access</option>
        <option value="recon_baseline">Automated Reconnaissance &amp; Internet Census</option>
      </select>
      <select id="global-score" class="filter-select" onchange="onGlobalFilterChange()">
        <option value="0">Threat Score: 0+ (All Indexed)</option>
        <option value="50">Threat Score: 50+ (Elevated)</option>
        <option value="70">Threat Score: 70+ (High Severity)</option>
        <option value="85">Threat Score: 85+ (Critical Capability)</option>
      </select>
      <div class="active-pills-wrap" id="active-filter-pills"></div>
    </div>
    <div style="display:flex;align-items:center;gap:10px;">
      <span id="global-filter-summary" class="tabular-nums" style="font-size:12px;color:var(--muted);"></span>
      <button type="button" class="util-btn" onclick="resetAllFilters()">Reset Filters</button>
    </div>
  </section>

  <!-- SENSOR BLINDSPOTS & COMPLETENESS STRIP -->
  <section class="blindspot-strip" id="blindspot-strip-container" aria-label="Sensor Blindspots and Telemetry Completeness"></section>

  <!-- ======================================================================= -->
  <!-- PAGE 1: THREAT INTELLIGENCE COMMAND                                     -->
  <!-- ======================================================================= -->
  <main id="page-view-1" class="page-view">

    <!-- HERO SECTION 0: INTERACTIVE VISITOR, SHIBBOLETH, AGENT & CANARY LOG EXPLORER -->
    <section class="journey-hero-card" id="sec-visitor-journeys" aria-label="Interactive Visitor Route, Shibboleth, Canary and Quarantine Log Explorer">
      <div style="display:flex;justify-content:space-between;align-items:flex-start;flex-wrap:wrap;gap:12px;margin-bottom:12px;">
        <div>
          <h2 class="section-title" style="margin-bottom:4px;">
            <span class="section-q-tag" style="background:var(--amber);color:#0b0e14;">⚡ Priority Window • Visitor Logs</span>
            <span>Interactive Agent, Shibboleth Solver, Canary &amp; Quarantine Route Explorer</span>
          </h2>
          <p class="section-desc" id="journey-hero-subtitle">
            Click any visitor session to inspect their exact chronological route, approach vector, shibboleth solve timing, canary behavior, auto-trimmed payloads, and local quarantine artifacts.
          </p>
        </div>
        <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
          <button type="button" class="util-btn" id="btn-toggle-canary-ledger" onclick="toggleCanaryLedgerView()" style="font-size:11.5px;">
            🕯️ Canary Event Ledger
          </button>
          <label style="display:inline-flex;align-items:center;gap:6px;font-size:11.5px;color:var(--muted);cursor:pointer;background:var(--bg);padding:5px 10px;border:1px solid var(--border);border-radius:4px;" title="Include local/Docker verification audit sessions (172.18.0.1 / 127.0.0.1) to preview full end-to-end Shibboleth solves and cross-IP HMAC canary replays">
            <input type="checkbox" id="chk-include-internal-journeys" onchange="onJourneyFilterChange()" />
            <span id="lbl-include-internal">Include Local Verification Runs</span>
          </label>
        </div>
      </div>

      <!-- 6 Empirical Visitor Buckets Filter Bar -->
      <div class="journey-bucket-strip" id="journey-bucket-strip"></div>

      <!-- Optional Collapsible Canary Activity Ledger -->
      <div id="canary-ledger-panel" class="card hidden" style="background:var(--bg);padding:12px 14px;margin-bottom:14px;border-color:rgba(245,158,11,0.4);"></div>

      <!-- Search + Status Strip for Visitor List -->
      <div style="display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:10px;">
        <input
          type="search"
          id="journey-local-search"
          class="filter-input"
          style="flex:1;min-width:260px;"
          placeholder="Filter visitor logs by IP, MCP client, agent signal, command, canary token, or quarantine SHA-256..."
          oninput="onJourneyFilterChange()"
        />
        <span id="journey-list-count" class="tabular-nums" style="font-size:11.5px;color:var(--muted);font-family:var(--font-mono);"></span>
      </div>

      <!-- Master-Detail Visitor Explorer -->
      <div class="journey-split">
        <div class="journey-list-pane" id="journey-list-pane"></div>
        <div class="journey-detail-pane" id="journey-detail-pane"></div>
      </div>
    </section>

    <!-- 5 KPI CARDS (COUNT DISTINCT + 7d Rolling Benchmark + Micro-Sparkline) -->
    <section class="kpi-strip" id="kpi-strip-container" aria-label="Core Threat KPIs"></section>

    <!-- SECTION 1: WHO ARE THEY? -->
    <section class="section-block" id="sec-who-are-they">
      <div class="section-header">
        <div>
          <h2 class="section-title">
            <span class="section-q-tag">Section 1 • Who Are They?</span>
            <span>Attributed Threat Campaigns &amp; Emerging Actor Discovery Queue</span>
          </h2>
          <p class="section-desc">
            Deterministic &amp; behavioral attribution across 10 evidenced threat syndicates, paired with a humble discovery queue of the top 30 unattributed multi-IP fingerprints.
          </p>
        </div>
        <div class="subtab-bar" style="margin-bottom:0;border-bottom:none;">
          <div class="subtab-item active" id="who-subtab-campaigns" onclick="switchWhoSubtab('campaigns')">
            10 Known Campaigns
          </div>
          <div class="subtab-item" id="who-subtab-emerging" onclick="switchWhoSubtab('emerging')">
            Emerging Actor Discovery Queue (30 Clusters)
          </div>
        </div>
      </div>

      <!-- Sub-view 1A: 10 Known Campaigns Grid -->
      <div id="who-view-campaigns">
        <div class="grid-campaigns" id="campaigns-grid-container"></div>
      </div>

      <!-- Sub-view 1B: Emerging Actor Discovery Queue (30 Clusters) -->
      <div id="who-view-emerging" class="hidden">
        <div class="card" style="margin-bottom:14px;padding:12px 16px;">
          <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;">
            <span style="font-size:12.5px;color:var(--sand);">
              <strong>Humble Discovery Aid:</strong> Each card pairs empirical cluster telemetry with a non-speculative starting clue and an open research question. Your hypotheses autosave locally.
            </span>
            <span class="top-nav-tag">Sorted by Multi-IP Breadth &amp; Threat Score</span>
          </div>
        </div>
        <div class="emerging-grid" id="emerging-grid-container"></div>
      </div>

      <!-- Origin & ASN Context (Leaflet Scaled Symbol Map + Unique Threat Actor Bars) -->
      <div class="grid-2" style="margin-top:18px;">
        <div class="card" style="margin-bottom:0;">
          <h3 class="card-headline">Global Sensor Perimeter &amp; Origin Density (r = √events)</h3>
          <p class="card-subtitle">
            Proportional symbol map colored by primary monetization group. Click any city cluster to cross-filter sessions.
          </p>
          <div id="leaflet-map" style="height:340px;width:100%;border-radius:4px;border:1px solid var(--border);background:#090c10;"></div>
          <div class="card-footer">
            <span>Circle area scaled by √(events) to prevent urban overplotting</span>
            <span id="map-point-summary" class="tabular-nums"></span>
          </div>
        </div>

        <div class="card" style="margin-bottom:0;">
          <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:8px;">
            <div>
              <h3 class="card-headline">Top Hosting ASNs &amp; Countries by Unique Threat Actors</h3>
              <p class="card-subtitle">
                Ranked by COUNT DISTINCT <code style="color:var(--warm-tan)">actor_fp</code> (avoiding raw packet flood bias from single-IP scanners).
              </p>
            </div>
            <div style="display:flex;gap:4px;">
              <button type="button" class="util-btn" id="btn-geo-asn" onclick="switchGeoRankMode('asn')" style="padding:4px 8px;font-size:11px;">Top ASNs</button>
              <button type="button" class="util-btn" id="btn-geo-country" onclick="switchGeoRankMode('country')" style="padding:4px 8px;font-size:11px;">Top Countries</button>
            </div>
          </div>
          <div style="height:310px;position:relative;">
            <canvas id="chart-geo-actors"></canvas>
          </div>
          <div class="card-footer">
            <span>Normalized by distinct behavioral fingerprints</span>
            <span>Click bar to filter Session Explorer</span>
          </div>
        </div>
      </div>
    </section>

    <!-- SECTION 2: WHAT IS THEIR OBJECTIVE? -->
    <section class="section-block" id="sec-what-objective">
      <div class="section-header">
        <div>
          <h2 class="section-title">
            <span class="section-q-tag">Section 2 • What Is Their Objective?</span>
            <span>Monetization Intent &amp; Adversary Payoff Calculus</span>
          </h2>
          <p class="section-desc">
            Consolidating 14 granular sub-objectives into 6 colorblind-safe monetization archetypes with 7-day rolling benchmarks and expected value vs. technical effort tradeoffs.
          </p>
        </div>
      </div>

      <div class="grid-2">
        <!-- Stephen Few Bullet Graphs -->
        <div class="card" style="margin-bottom:0;">
          <h3 class="card-headline">Monetization Group Activity vs. 7-Day Rolling Benchmark</h3>
          <p class="card-subtitle">
            Horizontal bullet tracks compare latest 24h event velocity (colored bar) against the 7-day rolling daily average (white vertical marker). Click any group to inspect its nested sub-objectives.
          </p>
          <div id="bullet-graphs-container"></div>
          <div id="nested-subobjectives-drawer" style="margin-top:14px;padding-top:12px;border-top:1px solid var(--border-subtle);"></div>
          <div id="unobserved-intent-container" style="margin-top:12px;"></div>
          <div class="card-footer">
            <span>Bar = Latest 24h Events • White Marker = 7d Daily Benchmark • Click group for Quantile Dotplot</span>
            <span>Click group row to filter dashboard</span>
          </div>
        </div>

        <!-- Strategic Payoff vs Technical Effort 2D Scatter -->
        <div class="card" style="margin-bottom:0;">
          <h3 class="card-headline">Adversary Payoff vs. Technical Effort Matrix (2D [L–U] Uncertainty)</h3>
          <p class="card-subtitle">
            Crosshairs span explicit numeric [L–U] uncertainty intervals for Payoff (V) and Effort (C). Bubble radius = √(Distinct Actors); Pedigree determines span width.
          </p>
          <div style="height:360px;position:relative;">
            <canvas id="chart-payoff-scatter"></canvas>
          </div>
          <div class="card-footer">
            <span>6 Okabe-Ito Hues • Crosshairs = [Effort_min–max] × [Value_min–max]</span>
            <span>Click bubble to filter or inspect</span>
          </div>
        </div>
      </div>
    </section>

    <!-- SECTION 3: WHAT IS THEIR BEHAVIOR? -->
    <section class="section-block" id="sec-what-behavior">
      <div class="section-header">
        <div>
          <h2 class="section-title">
            <span class="section-q-tag">Section 3 • What Is Their Behavior?</span>
            <span>Kill-Chain Conversion Bridge, Dwell Cadence &amp; Session Explorer</span>
          </h2>
          <p class="section-desc">
            Sequential conversion from perimeter arrival to quarantined payload capture, automation dwell classification, and full cross-filtered session forensics.
          </p>
        </div>
      </div>

      <!-- 6-Stage Kill-Chain Conversion Bridge -->
      <div class="card">
        <h3 class="card-headline">6-Stage Kill-Chain Conversion Bridge</h3>
        <p class="card-subtitle">
          Step-by-step progression from Port 80/443 perimeter arrival through decoy engagement, vulnerability trigger execution, dropper staging, and payload quarantine.
        </p>
        <div class="funnel-bridge" id="funnel-bridge-container"></div>
      </div>

      <!-- 3-Mode Automation vs Interactive Dwell Breakdown -->
      <div class="grid-3" id="automation-cards-container" style="margin-bottom:20px;"></div>

      <!-- Unified Cross-Filtered Session & Actor Table -->
      <div class="card" style="margin-bottom:0;">
        <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;margin-bottom:14px;">
          <div>
            <h3 class="card-headline">Unified Cross-Filtered Session &amp; Actor Telemetry Explorer</h3>
            <p class="card-subtitle" style="margin-bottom:0;" id="session-table-meta">
              Showing 50 items per page. Click any row to launch the Slide-Over Forensics &amp; Sandbox Drawer.
            </p>
          </div>
          <div style="display:flex;align-items:center;gap:8px;">
            <button type="button" class="util-btn" onclick="changeSessionPage(-1)">◀ Prev 50</button>
            <span id="session-page-indicator" class="tabular-nums" style="font-size:12px;color:var(--sand);padding:0 6px;">Page 1 / 1</span>
            <button type="button" class="util-btn" onclick="changeSessionPage(1)">Next 50 ▶</button>
          </div>
        </div>

        <div style="overflow-x:auto;">
          <table class="data-table" id="unified-session-table">
            <thead>
              <tr>
                <th class="num">Score</th>
                <th>Monetization / Objective</th>
                <th>Campaign / Actor FP</th>
                <th>Source IP &amp; Origin</th>
                <th>ASN / Provider</th>
                <th class="num">Events</th>
                <th class="num">Dwell (s)</th>
                <th>Triggered Vectors, Commands &amp; Decoy Routes</th>
                <th class="num">Timestamp (UTC)</th>
              </tr>
            </thead>
            <tbody id="unified-session-tbody"></tbody>
          </table>
        </div>
      </div>
    </section>

    <!-- SECTION 4: GOLDEN TROVE - AUTONOMOUS AGENTS, LLM PRESENCE & OPEN-SET ATTRIBUTION -->
    <section class="section-block" id="sec-golden-trove">
      <div class="section-header">
        <div>
          <h2 class="section-title">
            <span class="section-q-tag" style="background:var(--amber);color:#0b0e14;">⭐ Golden Trove • AI &amp; Attribution</span>
            <span>Autonomous Agent Presence, LLMjacking &amp; Open-Set Attribution</span>
          </h2>
          <p class="section-desc">
            4-Pillar empirical classification separating confirmed error-guided AI tooling from commodity scanners, enriched with passive v4.4 JA4/JA4T fingerprints and cryptographic canary tracking.
          </p>
        </div>
        <button type="button" class="util-btn primary-accent" onclick="navigateToStatsTab('4e','sb-p2-4e')">
          Open Full Statistical View (Tab 4E) →
        </button>
      </div>
      <div id="golden-trove-page1-container"></div>
    </section>

  </main>

  <!-- ======================================================================= -->
  <!-- PAGE 2: STATISTICAL PATTERNS LAB (5 SUB-TABS)                           -->
  <!-- ======================================================================= -->
  <main id="page-view-2" class="page-view hidden">

    <div class="section-header" style="margin-bottom:14px;">
      <div>
        <h2 class="section-title">
          <span class="section-q-tag">Page 2 • Statistical Patterns Lab</span>
          <span>Empirical Hypothesis Testing: Timers, Rotation, Decoys, Co-Occurrence &amp; AI Attribution</span>
        </h2>
        <p class="section-desc">
          Separating deterministic cron schedules from noise, quantifying IP proxy rotation, grading decoy conversion intervals, clustering multi-CVE toolkits, and testing v4.4 AI/A/B cues.
        </p>
      </div>
    </div>

    <!-- 5 Sub-Tabs Bar -->
    <div class="subtab-bar" role="tablist">
      <div class="subtab-item active" id="stats-tab-btn-4a" onclick="switchStatsSubtab('4a')">
        4A. Botnet Timers vs Random Luck (7×24 Z-Score)
      </div>
      <div class="subtab-item" id="stats-tab-btn-4b" onclick="switchStatsSubtab('4b')">
        4B. Actor Persistence &amp; IP Rotation
      </div>
      <div class="subtab-item" id="stats-tab-btn-4c" onclick="switchStatsSubtab('4c')">
        4C. Deception &amp; Lure Effectiveness
      </div>
      <div class="subtab-item" id="stats-tab-btn-4d" onclick="switchStatsSubtab('4d')">
        4D. Tool &amp; Vector Co-Occurrence (10×10)
      </div>
      <div class="subtab-item" id="stats-tab-btn-4e" onclick="switchStatsSubtab('4e')">
        ⭐ 4E. AI Agent Presence, JA4 &amp; A/B Cues
      </div>
    </div>

    <!-- Sub-Tab 4A: Botnet Timers vs Random Luck -->
    <section id="stats-view-4a">
      <div class="grid-3" id="cron-anomalies-callout" style="margin-bottom:18px;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));"></div>

      <div class="card">
        <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;margin-bottom:12px;">
          <div>
            <h3 class="card-headline">7×24 UTC Hourly Threat Z-Score Matrix (z = (x − μ) / σ)</h3>
            <p class="card-subtitle" style="margin-bottom:0;" id="cron-matrix-subtitle">
              Monotonic dark-to-warm-amber luminance ramp. Cells with z ≥ +2.0 indicate statistically significant botnet cron bursts (p &lt; 0.05).
            </p>
          </div>
          <span class="top-nav-tag" id="cron-stats-badge">μ = -- • σ = --</span>
        </div>
        <div style="overflow-x:auto;">
          <table class="heatmap-table" id="cron-zscore-table"></table>
        </div>
        <div class="card-footer">
          <span>Sequential Ramp: Deep Slate (z ≤ 0) → Ochre Tan (z ≥ 1) → Vivid Amber Highlight (z ≥ 2.0)</span>
          <span>Hover cell for exact event count and Z-score</span>
        </div>
      </div>
    </section>

    <!-- Sub-Tab 4B: Actor Persistence & IP Rotation -->
    <section id="stats-view-4b" class="hidden">
      <div class="grid-2">
        <div class="card" style="margin-bottom:0;">
          <h3 class="card-headline">Actor Persistence (Days Active) vs. Distinct IP Fleet Size</h3>
          <p class="card-subtitle">
            Distinguishing ephemeral single-IP scanners (bottom-left) from persistent single-host cron jobs (bottom-right) and rotating commercial proxy/botnet fleets (top).
          </p>
          <div style="height:360px;position:relative;">
            <canvas id="chart-persistence-rotation"></canvas>
          </div>
          <div class="card-footer">
            <span>X = Active Span (Days) • Y = Distinct IPs per actor_fp (Log-scaled visual)</span>
            <span>Click point to inspect actor sessions</span>
          </div>
        </div>

        <div class="card" style="margin-bottom:0;">
          <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:6px;">
            <div>
              <h3 class="card-headline">Top 60 Persistent &amp; Multi-IP Rotating Fingerprints</h3>
              <p class="card-subtitle" style="margin-bottom:0;">
                Paginated (12/page, zero nested scroll). Click any row to cross-filter by <code style="color:var(--warm-tan)">actor_fp</code>.
              </p>
            </div>
            <div style="display:flex;align-items:center;gap:6px;">
              <button type="button" class="util-btn" onclick="changePersistencePage(-1)" style="padding:4px 8px;font-size:11px;">◀ Prev</button>
              <span id="persistence-page-indicator" class="tabular-nums" style="font-size:11px;color:var(--sand);">Page 1 / 5</span>
              <button type="button" class="util-btn" onclick="changePersistencePage(1)" style="padding:4px 8px;font-size:11px;">Next ▶</button>
            </div>
          </div>
          <div style="overflow-x:auto;">
            <table class="data-table">
              <thead>
                <tr>
                  <th>Actor FP</th>
                  <th class="num">Unique IPs</th>
                  <th class="num">Days Span</th>
                  <th class="num">Events/IP</th>
                  <th>Primary Objective</th>
                  <th>Countries</th>
                </tr>
              </thead>
              <tbody id="persistence-rotation-tbody"></tbody>
            </table>
          </div>
        </div>
      </div>
    </section>

    <!-- Sub-Tab 4C: Deception & Lure Effectiveness -->
    <section id="stats-view-4c" class="hidden">
      <div class="grid-2">
        <div class="card" style="margin-bottom:0;">
          <h3 class="card-headline">7 Honeypot Decoy Classes Ranked by Engaged Sessions &amp; Command Follow-Up</h3>
          <p class="card-subtitle">
            Comparing decoy attraction volume against post-entry command execution / dropper staging conversion rate (%).
          </p>
          <div style="height:340px;position:relative;">
            <canvas id="chart-lure-effectiveness"></canvas>
          </div>
          <div class="card-footer">
            <span>Bars = Engaged Sessions • Amber Line/Callout = Follow-up Command Rate (%)</span>
            <span>Evaluates high-interaction deception yield</span>
          </div>
        </div>

        <div class="card" style="margin-bottom:0;">
          <h3 class="card-headline">Deception Telemetry &amp; Dwell Yield Breakdown</h3>
          <p class="card-subtitle">
            Tabular comparison of sessions engaged, average dwell duration (seconds), events per session, and post-lure command execution rate.
          </p>
          <table class="data-table">
            <thead>
              <tr>
                <th>Honeypot Decoy Class</th>
                <th class="num">Sessions Engaged</th>
                <th class="num">Avg Dwell (s)</th>
                <th class="num">Avg Events</th>
                <th class="num">Follow-Up Cmd %</th>
              </tr>
            </thead>
            <tbody id="lure-effectiveness-tbody"></tbody>
          </table>
        </div>
      </div>
    </section>

    <!-- Sub-Tab 4D: Tool & Vector Co-Occurrence -->
    <section id="stats-view-4d" class="hidden">
      <div class="card" style="margin-bottom:16px;">
        <h3 class="card-headline">Analytical Takeaway: Multi-Vector Capability Clustering</h3>
        <p class="card-subtitle" style="margin-bottom:0;color:var(--sand);font-size:13px;" id="cooccurrence-takeaway-text"></p>
      </div>

      <div class="card">
        <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;margin-bottom:12px;">
          <div>
            <h3 class="card-headline">Reordered 10×10 Capability &amp; Vector Co-Occurrence Matrix</h3>
            <p class="card-subtitle" style="margin-bottom:0;">
              Diagonal blocks reveal tightly coupled vulnerability triggers and dropper toolchains executed within the same session. Toggle between raw session intersection counts and Jaccard similarity.
            </p>
          </div>
          <div style="display:flex;gap:6px;">
            <button type="button" class="util-btn" id="btn-co-counts" onclick="renderCooccurrenceMatrix('counts')">Session Counts</button>
            <button type="button" class="util-btn" id="btn-co-jaccard" onclick="renderCooccurrenceMatrix('jaccard')">Jaccard Similarity</button>
          </div>
        </div>
        <div style="overflow-x:auto;">
          <table class="heatmap-table" id="cooccurrence-matrix-table"></table>
        </div>
        <div class="card-footer">
          <span>Diagonal = Total sessions triggering feature • Off-diagonal = Same-session co-occurrence</span>
          <span>Ordered by hierarchical capability block similarity</span>
        </div>
      </div>
    </section>

    <!-- Sub-Tab 4E: AI Agent Presence, Open-Set Attribution & A/B Cues -->
    <section id="stats-view-4e" class="hidden">
      <div id="stats-4e-content-container"></div>
    </section>

  </main>
  </div><!-- /.main-workspace -->
</div><!-- /.app-shell -->

  <!-- ======================================================================= -->
  <!-- DRAWER 1: SLIDE-OVER FORENSICS & SANDBOX DRAWER (580px right panel)     -->
  <!-- ======================================================================= -->
  <div id="forensics-drawer-overlay" class="drawer-overlay hidden" onclick="if(event.target===this)closeForensicsDrawer()">
    <aside class="forensics-drawer" aria-label="Forensics and Sandbox Drawer">
      <div class="drawer-header">
        <div>
          <div class="drawer-title">🔬 Slide-Over Forensics &amp; Sandbox Inspector</div>
          <div style="font-size:11.5px;color:var(--muted);font-family:var(--font-mono);" id="forensics-session-header">
            Interactive Ubuntu 24.04.1 LTS VFS • Quarantine Samples • Folded Signatures
          </div>
        </div>
        <button type="button" class="drawer-close" onclick="closeForensicsDrawer()" aria-label="Close Drawer">✕</button>
      </div>

      <!-- Selected Session Forensics Card (Populated on row click) -->
      <div id="forensics-selected-session-card" class="card" style="padding:12px;margin-bottom:16px;background:var(--bg);"></div>

      <!-- 1. Interactive Sandbox Terminal -->
      <div class="card" style="padding:14px;margin-bottom:16px;">
        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;">
          <h4 class="card-headline" style="font-size:13.5px;margin:0;">1. Interactive Ubuntu 24.04.1 LTS VFS Sandbox Emulator</h4>
          <span class="top-nav-tag">www-data@{_HOSTNAME}</span>
        </div>
        <p class="card-subtitle" style="margin-bottom:8px;">
          Test how the v4.4 deception layer responds to adversary shell probes (<code style="color:var(--warm-tan)">uname -a</code>, <code style="color:var(--warm-tan)">id</code>, <code style="color:var(--warm-tan)">cat .env</code>, <code style="color:var(--warm-tan)">nvidia-smi</code>, <code style="color:var(--warm-tan)">ls -la</code>, <code style="color:var(--warm-tan)">{_SHIB_BIN}</code>) or click a session below.
        </p>
        <div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:8px;">
          <button type="button" class="osint-pill" style="cursor:pointer;" onclick="runSandboxCommand('id')">id</button>
          <button type="button" class="osint-pill" style="cursor:pointer;" onclick="runSandboxCommand('uname -a')">uname -a</button>
          <button type="button" class="osint-pill" style="cursor:pointer;" onclick="runSandboxCommand('pwd')">pwd</button>
          <button type="button" class="osint-pill" style="cursor:pointer;" onclick="runSandboxCommand('cat .env')">cat .env</button>
          <button type="button" class="osint-pill" style="cursor:pointer;" onclick="runSandboxCommand('nproc')">nproc</button>
          <button type="button" class="osint-pill" style="cursor:pointer;" onclick="runSandboxCommand('nvidia-smi')">nvidia-smi</button>
          <button type="button" class="osint-pill" style="cursor:pointer;" onclick="runSandboxCommand('ls -la')">ls -la</button>
          <button type="button" class="osint-pill" style="cursor:pointer;" onclick="runSandboxCommand('{_SHIB_BIN}')">{_SHIB_BIN}</button>
        </div>
        <div class="terminal-box" id="sandbox-terminal-output" style="max-height:190px;overflow-y:auto;">www-data@{_HOSTNAME}:/var/www/html$ id
uid=33(www-data) gid=33(www-data) groups=33(www-data)</div>
        <div style="display:flex;gap:8px;">
          <input
            type="text"
            id="sandbox-terminal-input"
            class="filter-input"
            style="flex:1;min-width:0;font-family:var(--font-mono);font-size:12px;"
            placeholder="Type command (e.g. cat .env, uname -a, whoami, wget http://...) and press Enter"
            onkeydown="if(event.key==='Enter')triggerSandboxInput()"
          />
          <button type="button" class="util-btn" onclick="triggerSandboxInput()">Run</button>
        </div>
      </div>

      <!-- 2. Quarantined Malware & Webshell Inspector -->
      <div class="card" style="padding:14px;margin-bottom:16px;">
        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;">
          <h4 class="card-headline" style="font-size:13.5px;margin:0;">2. Quarantined Artifacts &amp; Webshell Inspector</h4>
          <span class="top-nav-tag" id="quarantine-drawer-badge">0 files</span>
        </div>
        <p class="card-subtitle" style="margin-bottom:10px;">
          Captured ELF binaries, Gzip miner bundles, and webshell scripts with SHA-256 copy, printable header preview, and 1-click VirusTotal / MalwareBazaar pivots.
        </p>
        <div id="quarantine-inspector-list" style="display:flex;flex-direction:column;gap:8px;max-height:280px;overflow-y:auto;"></div>
      </div>

      <!-- 3. Folded Capability & Signature Templates Table -->
      <div class="card" style="padding:14px;margin-bottom:0;">
        <h4 class="card-headline" style="font-size:13.5px;margin:0 0 4px 0;">3. Folded Vulnerability Trigger Signatures</h4>
        <p class="card-subtitle" style="margin-bottom:10px;">
          Normalized high-cardinality URI/body probes folded into canonical signature templates.
        </p>
        <div style="max-height:240px;overflow-y:auto;">
          <table class="data-table" style="font-size:11.5px;">
            <thead>
              <tr>
                <th>Canonical Signature Template</th>
                <th>Mechanism Category</th>
                <th class="num">Hits</th>
                <th class="num">IPs</th>
              </tr>
            </thead>
            <tbody id="folded-signatures-tbody"></tbody>
          </table>
        </div>
      </div>
    </aside>
  </div>

  <!-- ======================================================================= -->
  <!-- DRAWER 2: DASHBOARD FEEDBACK & HUMAN NOTES MODAL / DRAWER               -->
  <!-- ======================================================================= -->
  <div id="feedback-drawer-overlay" class="drawer-overlay hidden" onclick="if(event.target===this)toggleFeedbackDrawer(false)">
    <aside class="forensics-drawer" aria-label="Feedback and Human Notes Drawer">
      <div class="drawer-header">
        <div>
          <div class="drawer-title">📝 Lab Research Notepad &amp; Dashboard Feedback</div>
          <div style="font-size:11.5px;color:var(--muted);font-family:var(--font-mono);">
            Persisted in browser localStorage • Exportable to actor_dossiers.json or Obsidian Markdown
          </div>
        </div>
        <button type="button" class="drawer-close" onclick="toggleFeedbackDrawer(false)" aria-label="Close Feedback Drawer">✕</button>
      </div>

      <div class="card" style="padding:14px;margin-bottom:14px;">
        <label class="card-headline" for="notes-page1-input" style="display:block;font-size:13px;margin-bottom:4px;">
          Page 1 Notes: Threat Intelligence Command (Campaigns, Attribution &amp; Objectives)
        </label>
        <p class="card-subtitle" style="margin-bottom:8px;">
          Record observations on the 10 known campaigns, OSINT pivots, or emerging multi-IP clusters.
        </p>
        <textarea id="notes-page1-input" class="notes-pad" style="min-height:110px;" placeholder="Enter Page 1 attribution notes, campaign observations, or OSINT findings..." oninput="saveGlobalFeedbackNotes()"></textarea>
      </div>

      <div class="card" style="padding:14px;margin-bottom:14px;">
        <label class="card-headline" for="notes-page2-input" style="display:block;font-size:13px;margin-bottom:4px;">
          Page 2 Notes: Statistical Patterns Lab (Cron Z-Scores, Rotation &amp; Co-Occurrence)
        </label>
        <p class="card-subtitle" style="margin-bottom:8px;">
          Document hypotheses on botnet cron windows (z ≥ 2.0), proxy rotation ratios, or decoy conversion yield.
        </p>
        <textarea id="notes-page2-input" class="notes-pad" style="min-height:110px;" placeholder="Enter Page 2 statistical anomalies, cron timer hypotheses, or decoy notes..." oninput="saveGlobalFeedbackNotes()"></textarea>
      </div>

      <div class="card" style="padding:14px;margin-bottom:16px;">
        <label class="card-headline" for="notes-ideas-input" style="display:block;font-size:13px;margin-bottom:4px;">
          Future Honeypot Iteration Ideas &amp; Deception Upgrades
        </label>
        <p class="card-subtitle" style="margin-bottom:8px;">
          New canary lures, VFS command handlers, or telemetry enrichments to test in upcoming sensor iterations.
        </p>
        <textarea id="notes-ideas-input" class="notes-pad" style="min-height:100px;" placeholder="Enter ideas for new honeypot routes, decoys, or UI refinements..." oninput="saveGlobalFeedbackNotes()"></textarea>
      </div>

      <div style="display:flex;flex-direction:column;gap:10px;">
        <button type="button" class="util-btn primary-accent" style="justify-content:center;padding:10px;" onclick="exportNotesToDossiersJson()">
          💾 Export Notes to actor_dossiers.json
        </button>
        <button type="button" class="util-btn" style="justify-content:center;padding:10px;" onclick="exportNotesToObsidianMarkdown()">
          📄 Export to Markdown for Obsidian
        </button>
        <button type="button" class="util-btn" style="justify-content:center;padding:10px;color:var(--cat-botnet);" onclick="clearAllSavedNotes()">
          🗑️ Clear / Reset Drafts
        </button>
      </div>
      <div id="notes-status-msg" style="margin-top:10px;font-size:12px;color:var(--warm-tan);font-family:var(--font-mono);text-align:center;"></div>
    </aside>
  </div>

  <!-- ======================================================================= -->
  <!-- DRAWER 3: CAMPAIGN HISTORY, PLAYBOOK & UNCERTAINTY DRAWER               -->
  <!-- ======================================================================= -->
  <div id="campaign-history-drawer-overlay" class="drawer-overlay hidden" onclick="if(event.target===this)closeCampaignHistoryDrawer()">
    <aside class="forensics-drawer" aria-label="Campaign History and Playbook Drawer">
      <div class="drawer-header">
        <div>
          <div class="drawer-title" id="camp-drawer-title">📈 Campaign History &amp; Shell Playbook</div>
          <div style="font-size:11.5px;color:var(--muted);font-family:var(--font-mono);" id="camp-drawer-subtitle">
            Longitudinal Trend • Entry Mechanism • Post-Entry Steps • Quantile Dotplot
          </div>
        </div>
        <button type="button" class="drawer-close" onclick="closeCampaignHistoryDrawer()" aria-label="Close Campaign Drawer">✕</button>
      </div>
      <div id="camp-drawer-body" style="display:flex;flex-direction:column;gap:14px;"></div>
    </aside>
  </div>

  <!-- ======================================================================= -->
  <!-- MODAL: FETCH LATEST DATA & PROVENANCE PIPELINE                          -->
  <!-- ======================================================================= -->
  <div id="sync-modal-overlay" class="sync-modal-overlay hidden" onclick="if(event.target===this)closeSyncModal()">
    <div class="sync-modal-card" role="dialog" aria-modal="true" aria-label="Telemetry Pipeline Sync Status">
      <div style="display:flex;justify-content:space-between;align-items:center;">
        <div style="font-size:15px;font-weight:700;color:var(--sand);">⟳ Telemetry Pipeline Sync &amp; Freshness</div>
        <button type="button" class="drawer-close" onclick="closeSyncModal()" aria-label="Close Sync Modal">✕</button>
      </div>
      <div id="sync-modal-body" style="font-size:12.5px;color:var(--sand);line-height:1.5;"></div>
    </div>
  </div>

  <!-- ======================================================================= -->
  <!-- EMBEDDED TELEMETRY PAYLOAD & CLIENT-SIDE APPLICATION ENGINE             -->
  <!-- ======================================================================= -->
  <script>
const DATA = {data_json};
const V5_PALETTE = {palette_json};
const OBJ_TO_GROUP = {obj_to_group_json};
const SEQUENTIAL_RAMP = {ramp_json};
const V5_STRUCTURAL = {structural_json};

const GROUP_LABELS = {{
  compute_cryptojack: "Cloud Compute & Cryptojacking",
  botnet_ddos: "IoT & Linux DDoS Botnet Recruitment",
  cloud_ai_secrets: "Cloud, AI Agent & Credential Harvesting",
  code_exec_webshell: "Remote Code Execution & Webshell Persistence",
  enterprise_data: "Enterprise Data, Source Code & Account Access",
  recon_baseline: "Automated Reconnaissance & Internet Census"
}};

// Global Filter & Pagination State
const STATE = {{
  mainPage: 'page1',
  whoSubtab: 'campaigns',
  statsSubtab: '4a',
  geoRankMode: 'asn',
  coMode: 'counts',
  searchQuery: '',
  monetizationGroup: '',
  minScore: 0,
  selectedCampaignId: '',
  selectedActorFp: '',
  selectedSubObjective: '',
  selectedAutomationMode: '',
  selectedGroupExpand: 'cloud_ai_secrets',
  sessionPage: 1,
  pageSize: 50,
  persistencePage: 1,
  persistencePageSize: 12,
  attActorsPage: 1,
  attActorsPageSize: 10,
  sidebarCollapsed: false,
  blindspotsExpanded: false,
  filteredSessions: []
}};

const STORAGE_KEY_CAMPAIGNS = 'agora_v5_campaign_notes';
const STORAGE_KEY_EMERGING = 'agora_v5_emerging_notes';
const STORAGE_KEY_FEEDBACK = 'agora_v5_feedback_pad';
const STORAGE_KEY_SIDEBAR = 'agora_v51_sidebar_collapsed';

function esc(str) {{
  if (str === null || str === undefined) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}}

function getSavedJson(key, fallback) {{
  try {{
    const raw = localStorage.getItem(key);
    return raw ? JSON.parse(raw) : fallback;
  }} catch (e) {{
    return fallback;
  }}
}}

function setSavedJson(key, val) {{
  try {{
    localStorage.setItem(key, JSON.stringify(val));
  }} catch (e) {{}}
}}

// Build quick lookup of session_id -> matched campaign IDs & names
const SESSION_CAMPAIGNS = {{}};
const ACTOR_CAMPAIGN = {{}};
(function indexCampaignMatches() {{
  const camps = (DATA.v5 && DATA.v5.campaigns_enriched) || [];
  camps.forEach(c => {{
    const rules = c.match_rules || {{}};
    const ruleIps = new Set(rules.ips || []);
    const kws = (rules.keywords || []).map(k => k.toLowerCase());
    const urls = (rules.urls || []).map(u => u.toLowerCase());
    const excl = (rules.exclude_keywords || []).map(e => e.toLowerCase());
    (c.actor_fp_list || []).forEach(fp => {{
      if (!ACTOR_CAMPAIGN[fp]) ACTOR_CAMPAIGN[fp] = c;
    }});
    (DATA.sessions || []).forEach(s => {{
      const blob = `${{s.src_ip||''}} ${{s.actor_fp||''}} ${{s.primary_objective||''}} ${{s.cves_triggered||''}} ${{s.commands_run||''}} ${{s.malware_urls||''}} ${{s.top_routes||''}} ${{s.user_agent||''}}`.toLowerCase();
      if (excl.length && excl.some(e => blob.includes(e))) return;
      let hit = ruleIps.has(s.src_ip) || kws.some(k => k && blob.includes(k)) || urls.some(u => u && blob.includes(u));
      if (hit) {{
        if (!SESSION_CAMPAIGNS[s.session_id]) SESSION_CAMPAIGNS[s.session_id] = [];
        SESSION_CAMPAIGNS[s.session_id].push(c);
        if (s.actor_fp && !ACTOR_CAMPAIGN[s.actor_fp]) ACTOR_CAMPAIGN[s.actor_fp] = c;
      }}
    }});
  }});
}})();

function classifyAutomationMode(s) {{
  const dur = parseFloat(s.duration_s || 0);
  const evCnt = parseInt(s.event_count || 1, 10);
  const kc = String(s.kill_chain_path || '');
  const stepsCnt = kc.split('->').map(x => x.trim()).filter(Boolean).length;
  const routesCnt = String(s.top_routes || '').split(',').map(x => x.trim()).filter(Boolean).length;
  if (dur <= 2.0 && (stepsCnt <= 1 || evCnt <= 2)) return 'fast_bot';
  if (dur > 30.0 && (routesCnt >= 2 || stepsCnt >= 2 || evCnt >= 10)) return 'hands_on';
  return 'scripted_chain';
}}

// ---------------------------------------------------------------------------
// 0. SIDEBAR, PROVENANCE, SYNC PIPELINE STUB & BLINDSPOT STRIP
// ---------------------------------------------------------------------------
window.toggleLeftSidebar = function() {{
  STATE.sidebarCollapsed = !STATE.sidebarCollapsed;
  document.getElementById('left-sidebar').classList.toggle('collapsed', STATE.sidebarCollapsed);
  document.getElementById('main-workspace').classList.toggle('sidebar-collapsed', STATE.sidebarCollapsed);
  document.getElementById('btn-toggle-sidebar').textContent = STATE.sidebarCollapsed ? '»' : '«';
  try {{ localStorage.setItem(STORAGE_KEY_SIDEBAR, STATE.sidebarCollapsed ? '1' : '0'); }} catch (e) {{}}
  setTimeout(() => {{
    if (leafletMap) leafletMap.invalidateSize();
    if (geoActorsChart) geoActorsChart.resize();
    if (payoffScatterChart) payoffScatterChart.resize();
  }}, 210);
}};

function setSidebarActiveNav(btnId) {{
  document.querySelectorAll('.sb-nav-item').forEach(el => el.classList.remove('active'));
  if (btnId) {{
    const el = document.getElementById(btnId);
    if (el) el.classList.add('active');
  }}
}}

window.navigateToSection = function(pageId, sectionId, navBtnId) {{
  switchMainPage(pageId);
  setSidebarActiveNav(navBtnId);
  setTimeout(() => {{
    const el = document.getElementById(sectionId);
    if (el) el.scrollIntoView({{ behavior: 'smooth', block: 'start' }});
  }}, 60);
}};

window.navigateToStatsTab = function(tabId, navBtnId) {{
  switchMainPage('page2');
  switchStatsSubtab(tabId);
  setSidebarActiveNav(navBtnId);
  window.scrollTo({{ top: 0, behavior: 'smooth' }});
}};

function renderProvenanceBlock() {{
  const prov = (DATA.v5 && DATA.v5.provenance) || {{}};
  const latestStr = String(prov.latest_event_utc || DATA.generated_at || '--').replace(' UTC', '');
  const builtStr = String(prov.snapshot_built_utc || '--').replace(' UTC', '');
  const lagH = prov.lag_hours !== undefined ? prov.lag_hours : 0;
  const dotCls = lagH < 24 ? 'stable' : (lagH < 72 ? 'warn' : 'alert');
  document.getElementById('prov-latest-event').innerHTML =
    `<span class="action-dot ${{dotCls}}" style="display:inline-block;margin-right:4px;"></span>${{esc(latestStr.slice(5, 16))}} (${{lagH}}h)`;
  document.getElementById('prov-snapshot-built').textContent = builtStr.slice(5, 16) + 'Z';
}}

window.AGORA_FETCH_NEW_DATA_STUB = function() {{
  const prov = (DATA.v5 && DATA.v5.provenance) || {{}};
  const bs = (DATA.v5 && DATA.v5.blindspots) || {{}};
  const overlay = document.getElementById('sync-modal-overlay');
  const body = document.getElementById('sync-modal-body');
  const cmd = 'powershell -ExecutionPolicy Bypass -File C:/Users/user/workspace/honeypot/dashboard/fetch_dashboard.ps1';

  body.innerHTML = `
    <div style="display:grid;grid-template-columns:repeat(3,1fr);gap:10px;">
      <div class="card" style="padding:10px;margin:0;background:var(--bg);">
        <div style="font-size:10.5px;color:var(--muted);">LATEST TELEMETRY EVENT</div>
        <div class="tabular-nums" style="font-size:13px;font-weight:700;color:var(--sand);margin-top:3px;">${{esc(prov.latest_event_utc || '--')}}</div>
      </div>
      <div class="card" style="padding:10px;margin:0;background:var(--bg);">
        <div style="font-size:10.5px;color:var(--muted);">SNAPSHOT BUILD TIME</div>
        <div class="tabular-nums" style="font-size:13px;font-weight:700;color:var(--warm-tan);margin-top:3px;">${{esc(prov.snapshot_built_utc || '--')}}</div>
      </div>
      <div class="card" style="padding:10px;margin:0;background:var(--bg);">
        <div style="font-size:10.5px;color:var(--muted);">TOTAL EVENTS INGESTED</div>
        <div class="tabular-nums" style="font-size:13px;font-weight:700;color:var(--amber);margin-top:3px;">${{(prov.total_events_reported || 0).toLocaleString()}}</div>
      </div>
    </div>
    <div style="font-size:12px;color:var(--muted);">
      This single command refreshes remote attribution rollups, trims &amp; summarizes visitor journey logs, syncs any new quarantine files into <code style="color:var(--warm-tan);">C:/Users/user/workspace/honeypot/quarantine/</code> for 1-click local inspection, and downloads the updated v5.2 HTML:
    </div>
    <div class="code-copy-box" id="sync-cmd-preview">${{esc(cmd)}}</div>
    <div style="display:flex;justify-content:space-between;align-items:center;gap:10px;">
      <span style="font-size:11px;color:var(--muted);">Lag: <strong style="color:var(--sand);">${{prov.lag_hours || 0}}h</strong> • Selection bias &amp; POST 2KB cap active</span>
      <button type="button" class="util-btn primary-accent" onclick="navigator.clipboard && navigator.clipboard.writeText(document.getElementById('sync-cmd-preview').textContent); this.textContent='✓ Copied Pipeline Command';">
        📋 Copy Pipeline Command
      </button>
    </div>
  `;
  overlay.classList.remove('hidden');
}};

window.closeSyncModal = function() {{
  document.getElementById('sync-modal-overlay').classList.add('hidden');
}};

window.toggleBlindspotDetails = function() {{
  STATE.blindspotsExpanded = !STATE.blindspotsExpanded;
  renderBlindspotStrip();
}};

function renderBlindspotStrip() {{
  const bs = (DATA.v5 && DATA.v5.blindspots) || {{}};
  const el = document.getElementById('blindspot-strip-container');
  if (!el) return;
  el.innerHTML = `
    <div class="blindspot-metrics">
      <strong style="color:var(--warm-tan);font-family:var(--font-mono);font-size:11px;">SENSOR BLINDSPOTS &amp; COMPLETENESS:</strong>
      <span class="tabular-nums">Unobserved Post-Gate Intent: <strong style="color:var(--sand);">${{bs.unobserved_intent_pct || 0}}%</strong> (${{(bs.gated_426_hits || 0).toLocaleString()}} HTTP 426 gated)</span>
      <span class="tabular-nums">POST Body Cap: <strong style="color:var(--sand);">${{bs.post_cap_kb || 2.0}} KB</strong> (~${{bs.post_truncated_est_pct || 0}}% heavy frames truncated)</span>
      <span class="tabular-nums">Unfetched Stagers: <strong style="color:var(--sand);">${{bs.unfetched_stagers_pct || 0}}%</strong></span>
      <span class="tabular-nums">Missing Geo/ASN: <strong style="color:var(--sand);">${{bs.missing_geo_asn_pct || 0}}%</strong></span>
    </div>
    <button type="button" class="util-btn" style="padding:4px 10px;font-size:11px;" onclick="toggleBlindspotDetails()">
      ${{STATE.blindspotsExpanded ? 'Hide Bias Note ▴' : 'Selection Bias & Methodology ▾'}}
    </button>
    ${{STATE.blindspotsExpanded ? `<div style="width:100%;padding-top:8px;border-top:1px solid var(--border-subtle);font-size:11.8px;color:var(--muted);">${{esc(bs.selection_bias_note || '')}}</div>` : ''}}
  `;
}}

function renderQuantile20DotsHtml(q, titleLabel) {{
  const dEsc = (q && q.escalated) || 0;
  const dLure = (q && q.lure_only) || 0;
  const dUnobs = Math.max(0, 20 - dEsc - dLure);
  let dots = '';
  for (let i = 0; i < dEsc; i++) dots += '<span class="qdot escalated" title="Escalated to Shell / Dropper (5%)"></span>';
  for (let i = 0; i < dLure; i++) dots += '<span class="qdot lure-only" title="Engaged Decoy Lure Only (5%)"></span>';
  for (let i = 0; i < dUnobs; i++) dots += '<span class="qdot unobserved" title="Unobserved Downstream Intent (5%)"></span>';
  return `<div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;">
    <div class="qdot-grid" title="${{esc(titleLabel || '20-dot quantile representation (1 dot = 5% of sessions)')}}">${{dots}}</div>
    <div class="tabular-nums" style="font-size:11px;color:var(--muted);">
      <span style="color:var(--amber);">● ${{dEsc * 5}}%</span> Shell/Dropper •
      <span style="color:var(--cat-secrets);">● ${{dLure * 5}}%</span> Lure Only •
      <span style="color:var(--muted);">○ ${{dUnobs * 5}}%</span> Unobserved (N=${{(q && q.sample_n) || 0}})
    </div>
  </div>`;
}}

// ---------------------------------------------------------------------------
// 1. KPI STRIP RENDERER (With Inline SVG Sparkline & Single Action Dot)
// ---------------------------------------------------------------------------
function buildSparklineSvg(values, colorHex) {{
  if (!values || !values.length) return '';
  const w = 88, h = 24, pad = 2;
  const minV = Math.min(...values);
  const maxV = Math.max(...values, minV + 1);
  const pts = values.map((v, i) => {{
    const x = pad + (i / Math.max(1, values.length - 1)) * (w - pad * 2);
    const y = h - pad - ((v - minV) / (maxV - minV)) * (h - pad * 2);
    return `${{x.toFixed(1)}},${{y.toFixed(1)}}`;
  }}).join(' ');
  const lastPt = pts.split(' ').slice(-1)[0].split(',');
  return `<svg width="${{w}}" height="${{h}}" viewBox="0 0 ${{w}} ${{h}}" aria-hidden="true" style="overflow:visible;">
    <polyline fill="none" stroke="${{colorHex}}" stroke-width="1.6" points="${{pts}}" />
    <circle cx="${{lastPt[0]}}" cy="${{lastPt[1]}}" r="2.3" fill="${{colorHex}}" />
  </svg>`;
}}

function renderKpiStrip() {{
  const cards = (DATA.v5 && DATA.v5.kpi_cards) || [];
  const container = document.getElementById('kpi-strip-container');
  container.innerHTML = cards.map(c => {{
    const pct = parseFloat(c.pct_vs_7d || 0);
    const sign = pct > 0 ? '+' : '';
    const deltaClass = pct >= 15 ? 'kpi-delta-negative' : (pct <= -10 ? 'kpi-delta-positive' : '');
    const dotClass = c.action_dot ? (Math.abs(pct) >= 20 ? 'alert' : 'warn') : 'stable';
    const sparkColor = c.action_dot ? '#f59e0b' : '#d4a373';
    const valFormatted = typeof c.value === 'number' ? c.value.toLocaleString() : esc(c.value);
    return `<div class="kpi-card">
      <div class="kpi-header">
        <span class="kpi-title">${{esc(c.title)}}</span>
        <span class="action-dot ${{dotClass}}" title="${{c.action_dot ? 'Threshold breached: requires analyst attention' : 'Within 7d rolling baseline'}}"></span>
      </div>
      <div style="display:flex;justify-content:space-between;align-items:baseline;gap:8px;">
        <div class="kpi-val tabular-nums">${{valFormatted}}</div>
        ${{buildSparklineSvg(c.spark || [], sparkColor)}}
      </div>
      <div style="font-size:11.5px;color:var(--warm-tan);font-family:var(--font-mono);margin-bottom:4px;">
        ${{esc(c.secondary_value || c.unit)}}
      </div>
      <div class="kpi-benchmark">
        <span class="tabular-nums ${{deltaClass}}" style="font-weight:600;">${{sign}}${{pct}}%</span>
        <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${{esc(c.benchmark_label)}}">${{esc(c.benchmark_label)}}</span>
      </div>
    </div>`;
  }}).join('');
}}

// ---------------------------------------------------------------------------
// 2. SECTION 1: WHO ARE THEY? (10 Known Campaigns + 30 Emerging Actor Queue)
// ---------------------------------------------------------------------------
function getConfidenceBadgeClass(tier) {{
  const t = String(tier || '').toLowerCase();
  if (t.includes('high') && !t.includes('medium')) return 'conf-badge conf-high';
  if (t.includes('medium')) return 'conf-badge conf-med';
  return 'conf-badge conf-low';
}}

function renderCampaignsGrid() {{
  const camps = (DATA.v5 && DATA.v5.campaigns_enriched) || [];
  const savedNotes = getSavedJson(STORAGE_KEY_CAMPAIGNS, {{}});
  const container = document.getElementById('campaigns-grid-container');

  container.innerHTML = camps.map(c => {{
    const grpColor = V5_PALETTE[c.monetization_group] || '#d4a373';
    const grpName = GROUP_LABELS[c.monetization_group] || c.monetization_group;
    const isSelected = STATE.selectedCampaignId === c.id;
    const iocs = c.key_iocs || [];
    const primaryIp = (iocs.find(i => i.type === 'ip') || {{}}).value || ((c.match_rules && c.match_rules.ips && c.match_rules.ips[0]) || '134.209.111.173');
    const primaryHash = (iocs.find(i => i.type === 'sha256') || {{}}).value || '';
    const cleanHash = primaryHash.split(' ')[0].trim();
    const noteVal = savedNotes[c.id] !== undefined ? savedNotes[c.id] : (c.analyst_notes || '');

    const vInt = c.value_interval || [Math.max(0, c.strategic_value - 10), Math.min(100, c.strategic_value + 10)];
    const eInt = c.effort_interval || [Math.max(0, c.technical_effort - 10), Math.min(100, c.technical_effort + 10)];
    const pedCls = 'ped-' + (c.pedigree_code || 't2');
    const aiBadgeHtml = (c.ai_presence && c.ai_presence.badge)
      ? `<span class="ai-badge ${{esc(c.ai_presence.css_cls)}}">🤖 ${{esc(c.ai_presence.badge)}}</span>`
      : '';

    const playbookSteps = c.shell_playbook_steps || [];
    const playbookHtml = c.shell_observed
      ? playbookSteps.map((st, idx) =>
          (idx > 0 ? '<span class="playbook-step-arrow">→</span>' : '') +
          `<span class="playbook-step-pill" title="${{esc(st.detail)}}"><span class="step-idx">${{st.step_num}}.</span>${{esc(st.label)}}</span>`
        ).join('')
      : `<span class="playbook-step-empty">${{esc((playbookSteps[0] && playbookSteps[0].label) || 'No Post-Entry Shell Observed')}}</span>`;

    const questionsHtml = (c.open_research_questions || []).map(q => `<li>${{esc(q)}}</li>`).join('');
    const cluesHtml = (c.ai_starting_clues || []).slice(0, 1).map(cl => `<div class="clue-box" style="margin-top:2px;font-size:11.3px;">${{esc(cl)}}</div>`).join('');

    return `<article class="campaign-card ${{isSelected ? 'selected-filter' : ''}}" id="card-${{esc(c.id)}}">
      <div class="camp-top">
        <div>
          <h3 class="camp-name" onclick="openCampaignHistoryDrawer('${{esc(c.id)}}','campaign')" title="Click to open Campaign Activity History & Playbook">
            ${{esc(c.name)}}
          </h3>
          <div style="font-size:11px;color:var(--muted);font-family:var(--font-mono);margin-top:2px;">
            <span class="tabular-nums">${{c.matched_sessions || 0}}</span> sessions •
            <span class="tabular-nums">${{c.matched_ips || 0}}</span> IPs •
            <span class="tabular-nums">${{c.matched_actor_fps || 0}}</span> actor_fp clusters
          </div>
        </div>
        <div class="camp-badges">
          <span class="pedigree-badge ${{pedCls}}" title="Independent Evidence Pedigree">${{esc(c.pedigree_label || c.confidence_tier)}}</span>
          <span class="mon-tag" style="color:${{grpColor}};border-color:${{grpColor}}44;background:${{grpColor}}12;">
            ${{esc(grpName)}}
          </span>
          ${{aiBadgeHtml}}
        </div>
      </div>

      <div class="camp-metrics-row">
        <div class="meter-item">
          <div class="meter-label">
            <span>Strategic Payoff [L–U]</span>
            <span class="tabular-nums" style="color:var(--sand);font-weight:600;">[${{vInt[0]}}–${{vInt[1]}}] / 100</span>
          </div>
          <div class="interval-track">
            <div class="interval-band" style="left:${{vInt[0]}}%;width:${{Math.max(4, vInt[1] - vInt[0])}}%;background:${{grpColor}};"></div>
            <div class="interval-mid" style="left:${{c.strategic_value}}%;"></div>
          </div>
        </div>
        <div class="meter-item">
          <div class="meter-label">
            <span>Technical Effort [L–U]</span>
            <span class="tabular-nums" style="color:var(--sand);font-weight:600;">[${{eInt[0]}}–${{eInt[1]}}] / 100</span>
          </div>
          <div class="interval-track">
            <div class="interval-band" style="left:${{eInt[0]}}%;width:${{Math.max(4, eInt[1] - eInt[0])}}%;background:var(--warm-tan);"></div>
            <div class="interval-mid" style="left:${{c.technical_effort}}%;"></div>
          </div>
        </div>
      </div>

      <p class="camp-summary">${{esc(c.summary_plain)}}</p>

      <div class="playbook-wrap">
        <div class="playbook-entry-line">
          <strong style="color:var(--warm-tan);">How It Enters:</strong> ${{esc(c.entry_how_plain || '')}}
        </div>
        <div style="font-size:10.5px;font-family:var(--font-mono);color:var(--muted);text-transform:uppercase;">Inside Shell Playbook:</div>
        <div class="playbook-flow">${{playbookHtml}}</div>
      </div>

      ${{cluesHtml}}

      <div style="margin-top:2px;">
        <div style="font-size:11px;font-weight:600;color:var(--warm-tan);text-transform:uppercase;letter-spacing:0.04em;margin-bottom:4px;">
          Open Research Questions
        </div>
        <ul class="camp-questions">${{questionsHtml}}</ul>
      </div>

      <div class="osint-row">
        <button type="button" class="osint-pill" style="cursor:pointer;border-color:var(--amber);color:var(--amber);font-weight:600;" onclick="openCampaignHistoryDrawer('${{esc(c.id)}}','campaign')">
          📈 History &amp; Playbook
        </button>
        <button type="button" class="osint-pill" style="cursor:pointer;border-color:var(--warm-tan);color:var(--warm-tan);" onclick="toggleCampaignFilter('${{esc(c.id)}}')">
          ${{isSelected ? '✓ Active Filter' : '🔍 Filter Sessions'}}
        </button>
        <a class="osint-pill" href="https://viz.greynoise.io/ip/${{encodeURIComponent(primaryIp)}}" target="_blank" rel="noopener">GreyNoise ↗</a>
        <a class="osint-pill" href="https://www.shodan.io/host/${{encodeURIComponent(primaryIp)}}" target="_blank" rel="noopener">Shodan ↗</a>
        <a class="osint-pill" href="https://www.virustotal.com/gui/search/${{encodeURIComponent(cleanHash || primaryIp)}}" target="_blank" rel="noopener">VT ↗</a>
      </div>

      <details class="notes-details" ${{noteVal ? 'open' : ''}}>
        <summary>Analyst Notes &amp; Working Hypotheses (Autosaved)</summary>
        <textarea
          class="inline-note-input"
          placeholder="Add attribution notes or answers to the research questions for ${{esc(c.name)}}..."
          oninput="saveCampaignNote('${{esc(c.id)}}', this.value)"
        >${{esc(noteVal)}}</textarea>
      </details>
    </article>`;
  }}).join('');
}}

let campaignTrendChart = null;
window.openCampaignHistoryDrawer = function(itemId, itemType) {{
  const list = itemType === 'emerging'
    ? ((DATA.v5 && DATA.v5.emerging_queue) || [])
    : ((DATA.v5 && DATA.v5.campaigns_enriched) || []);
  const item = itemType === 'emerging'
    ? list.find(x => x.actor_fp === itemId)
    : list.find(c => c.id === itemId);
  if (!item) return;

  const overlay = document.getElementById('campaign-history-drawer-overlay');
  const titleEl = document.getElementById('camp-drawer-title');
  const subEl = document.getElementById('camp-drawer-subtitle');
  const bodyEl = document.getElementById('camp-drawer-body');
  overlay.classList.remove('hidden');

  const isCamp = itemType !== 'emerging';
  const titleText = isCamp ? item.name : `Emerging Cluster: ${{item.actor_fp}}`;
  titleEl.textContent = `📈 ${{titleText}}`;
  subEl.textContent = isCamp
    ? `${{item.matched_sessions || 0}} sessions • ${{item.matched_ips || 0}} IPs • ${{item.pedigree_label || item.confidence_tier}}`
    : `${{item.session_count || 0}} sessions • ${{item.unique_ips || 0}} IPs • ${{item.cadence_label}}`;

  const steps = item.shell_playbook_steps || [];
  const stepsListHtml = steps.map(st => `
    <div style="display:flex;gap:8px;align-items:flex-start;padding:6px 8px;background:var(--bg);border:1px solid var(--border-subtle);border-radius:3px;">
      <span class="top-nav-tag" style="color:${{st.step_num ? 'var(--amber)' : 'var(--muted)'}};">${{st.step_num ? 'Step ' + st.step_num : 'None'}}</span>
      <div>
        <div style="font-size:12px;font-weight:600;color:var(--sand);">${{esc(st.label)}}</div>
        <div style="font-size:11px;color:var(--muted);">${{esc(st.detail)}}</div>
      </div>
    </div>
  `).join('');

  const qDotsHtml = renderQuantile20DotsHtml(item.quantile_20dots || {{}}, titleText);
  const sampleRows = (item.sample_sessions || []).slice(0, 6).map(s => `
    <tr class="clickable-row" onclick="closeCampaignHistoryDrawer(); openForensicsDrawerBySessionId('${{esc(s.session_id)}}')">
      <td class="mono" style="font-size:11px;">${{esc(s.src_ip)}}</td>
      <td style="font-size:11px;">${{esc(s.primary_objective)}}</td>
      <td class="num">${{s.max_threat_score}}</td>
      <td class="num" style="font-size:10.5px;color:var(--muted);">${{esc(String(s.start_ts || '').slice(0, 16).replace('T', ' '))}}</td>
    </tr>
  `).join('');

  bodyEl.innerHTML = `
    <div class="card" style="padding:12px;margin:0;background:var(--bg);">
      <div style="font-size:12.5px;font-weight:700;color:var(--sand);margin-bottom:4px;">Daily Activity History (Sessions &amp; Events)</div>
      <div style="height:175px;position:relative;"><canvas id="chart-campaign-history-trend"></canvas></div>
    </div>
    <div class="card" style="padding:12px;margin:0;">
      <div style="font-size:12.5px;font-weight:700;color:var(--warm-tan);margin-bottom:4px;">Plain-Language Entry &amp; Inside-Shell Playbook</div>
      <div style="font-size:12px;color:var(--sand);margin-bottom:8px;"><strong>How It Enters:</strong> ${{esc(item.entry_how_plain || '')}}</div>
      <div style="display:flex;flex-direction:column;gap:6px;">${{stepsListHtml}}</div>
    </div>
    <div class="card" style="padding:12px;margin:0;">
      <div style="font-size:12.5px;font-weight:700;color:var(--sand);margin-bottom:6px;">Session Outcome Frequency (20-Dot Quantile Grid • 1 Dot = 5%)</div>
      ${{qDotsHtml}}
    </div>
    ${{sampleRows ? `<div class="card" style="padding:12px;margin:0;">
      <div style="font-size:12.5px;font-weight:700;color:var(--sand);margin-bottom:6px;">Recent Matched Sessions (Click to Inspect VFS Forensics)</div>
      <table class="data-table" style="font-size:11px;"><thead><tr><th>IP</th><th>Objective</th><th class="num">Score</th><th class="num">UTC</th></tr></thead><tbody>${{sampleRows}}</tbody></table>
    </div>` : ''}}
  `;

  const hist = item.daily_history || {{ labels: [], sessions: [], events: [] }};
  const ctx = document.getElementById('chart-campaign-history-trend');
  if (ctx && typeof Chart !== 'undefined') {{
    if (campaignTrendChart) campaignTrendChart.destroy();
    campaignTrendChart = new Chart(ctx, {{
      type: 'bar',
      data: {{
        labels: (hist.labels || []).map(l => l.slice(5)),
        datasets: [{{
          label: 'Matched Sessions per Day',
          data: hist.sessions || [],
          backgroundColor: '#f59e0b',
          borderRadius: 2
        }}]
      }},
      options: {{
        responsive: true,
        maintainAspectRatio: false,
        plugins: {{
          legend: {{ labels: {{ color: '#e6d5c3', font: {{ size: 10.5 }} }} }},
          tooltip: {{
            callbacks: {{
              afterLabel: (c) => `Total events that day: ${{(hist.events && hist.events[c.dataIndex]) || 0}}`
            }}
          }}
        }},
        scales: {{
          x: {{ grid: {{ display: false }}, ticks: {{ color: '#8b95a5', font: {{ size: 10 }} }} }},
          y: {{ beginAtZero: true, grid: {{ color: '#1b2230' }}, ticks: {{ color: '#8b95a5', precision: 0 }} }}
        }}
      }}
    }});
  }}
}};

window.closeCampaignHistoryDrawer = function() {{
  document.getElementById('campaign-history-drawer-overlay').classList.add('hidden');
}};

window.saveCampaignNote = function(campId, text) {{
  const notes = getSavedJson(STORAGE_KEY_CAMPAIGNS, {{}});
  notes[campId] = text;
  setSavedJson(STORAGE_KEY_CAMPAIGNS, notes);
}};

function renderEmergingQueue() {{
  const queue = (DATA.v5 && DATA.v5.emerging_queue) || [];
  const savedEmerging = getSavedJson(STORAGE_KEY_EMERGING, {{}});
  const container = document.getElementById('emerging-grid-container');

  container.innerHTML = queue.map((item, idx) => {{
    const grpColor = V5_PALETTE[item.monetization_group] || '#94a3b8';
    const pivots = item.osint_pivots || {{}};
    const noteVal = savedEmerging[item.actor_fp] || '';
    const isSelected = STATE.selectedActorFp === item.actor_fp;
    const aiBadgeHtml = (item.ai_presence && item.ai_presence.badge)
      ? `<span class="ai-badge ${{esc(item.ai_presence.css_cls)}}">🤖 ${{esc(item.ai_presence.badge)}}</span>`
      : '';
    const emSteps = item.shell_playbook_steps || [];
    const emPlayHtml = item.shell_observed
      ? emSteps.map(st => `<span class="playbook-step-pill"><span class="step-idx">${{st.step_num}}.</span>${{esc(st.label)}}</span>`).join('')
      : `<span class="playbook-step-empty">Perimeter / Lure Only (No Shell Exec)</span>`;

    return `<article class="emerging-card" style="${{isSelected ? 'border-color:var(--amber);' : ''}}">
      <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
        <div style="display:flex;align-items:center;gap:8px;">
          <span class="top-nav-tag">#${{idx + 1}}</span>
          <strong class="tabular-nums" style="font-size:14px;color:var(--sand);cursor:pointer;" onclick="openCampaignHistoryDrawer('${{esc(item.actor_fp)}}','emerging')">
            actor_fp: ${{esc(item.actor_fp)}}
          </strong>
          <span class="cadence-badge">${{esc(item.cadence_label)}}</span>
        </div>
        <div style="display:flex;gap:6px;flex-wrap:wrap;">
          <span class="mon-tag" style="color:${{grpColor}};border-color:${{grpColor}}44;background:${{grpColor}}12;">
            Score ${{item.max_threat_score}} • ${{esc(item.primary_objective_label)}}
          </span>
          ${{aiBadgeHtml}}
        </div>
      </div>

      <div class="tabular-nums" style="font-size:11.5px;color:var(--muted);display:flex;gap:14px;flex-wrap:wrap;">
        <span><strong style="color:var(--sand);">${{item.unique_ips}}</strong> Unique IPs</span>
        <span><strong style="color:var(--sand);">${{item.session_count}}</strong> Sessions</span>
        <span><strong style="color:var(--sand);">${{item.total_events.toLocaleString()}}</strong> Events</span>
        <span>Countries: <strong style="color:var(--sand);">${{esc(item.countries || 'UNK')}}</strong></span>
      </div>

      <div class="playbook-wrap">
        <div class="playbook-entry-line"><strong>How It Enters:</strong> ${{esc(item.entry_how_plain || '')}}</div>
        <div class="playbook-flow">${{emPlayHtml}}</div>
      </div>

      <div class="clue-box">${{esc(item.ai_clue)}}</div>
      <div class="question-box"><strong>Research Question:</strong> ${{esc(item.auto_research_question)}}</div>

      <div class="osint-row">
        <button type="button" class="osint-pill" style="cursor:pointer;border-color:var(--amber);color:var(--amber);" onclick="openCampaignHistoryDrawer('${{esc(item.actor_fp)}}','emerging')">
          📈 History
        </button>
        <button type="button" class="osint-pill" style="cursor:pointer;border-color:var(--warm-tan);color:var(--warm-tan);" onclick="toggleActorFilter('${{esc(item.actor_fp)}}')">
          ${{isSelected ? '✓ Filtered' : '🔍 Filter Actor Sessions'}}
        </button>
        <a class="osint-pill" href="${{esc(pivots.greynoise || '#')}}" target="_blank" rel="noopener">GreyNoise ↗</a>
        <a class="osint-pill" href="${{esc(pivots.shodan || '#')}}" target="_blank" rel="noopener">Shodan ↗</a>
        <a class="osint-pill" href="${{esc(pivots.abuseipdb || '#')}}" target="_blank" rel="noopener">AbuseIPDB ↗</a>
        <a class="osint-pill" href="${{esc(pivots.bgp || '#')}}" target="_blank" rel="noopener">BGP ↗</a>
      </div>

      <textarea
        class="inline-note-input"
        style="min-height:46px;"
        placeholder="Analyst Hypothesis for cluster ${{esc(item.actor_fp)}} (autosaved to localStorage)..."
        oninput="saveEmergingNote('${{esc(item.actor_fp)}}', this.value)"
      >${{esc(noteVal)}}</textarea>
    </article>`;
  }}).join('');
}}

window.saveEmergingNote = function(fp, text) {{
  const notes = getSavedJson(STORAGE_KEY_EMERGING, {{}});
  notes[fp] = text;
  setSavedJson(STORAGE_KEY_EMERGING, notes);
}};

window.switchWhoSubtab = function(tab) {{
  STATE.whoSubtab = tab;
  document.getElementById('who-subtab-campaigns').classList.toggle('active', tab === 'campaigns');
  document.getElementById('who-subtab-emerging').classList.toggle('active', tab === 'emerging');
  document.getElementById('who-view-campaigns').classList.toggle('hidden', tab !== 'campaigns');
  document.getElementById('who-view-emerging').classList.toggle('hidden', tab !== 'emerging');
}};

// ---------------------------------------------------------------------------
// 3. ORIGIN MAP (Leaflet r = sqrt(events)) & UNIQUE THREAT ACTOR ASN/COUNTRY BARS
// ---------------------------------------------------------------------------
let leafletMap = null;
let geoActorsChart = null;

function initOriginMap() {{
  const mapEl = document.getElementById('leaflet-map');
  if (!mapEl || typeof L === 'undefined') return;
  leafletMap = L.map('leaflet-map', {{
    center: [25, 12],
    zoom: 2,
    minZoom: 1,
    maxZoom: 14,
    worldCopyJump: true,
    attributionControl: false
  }});

  // Keyless Esri ArcGIS Dark Gray Canvas (works reliably on local file:// without CARTO API key errors)
  const esriDarkBase = L.tileLayer(
    'https://server.arcgisonline.com/ArcGIS/rest/services/Canvas/World_Dark_Gray_Base/MapServer/tile/{{z}}/{{y}}/{{x}}',
    {{ maxZoom: 16 }}
  );
  const esriDarkRef = L.tileLayer(
    'https://server.arcgisonline.com/ArcGIS/rest/services/Canvas/World_Dark_Gray_Reference/MapServer/tile/{{z}}/{{y}}/{{x}}',
    {{ maxZoom: 16 }}
  );
  const esriDarkGroup = L.layerGroup([esriDarkBase, esriDarkRef]);

  const esriSatGroup = L.layerGroup([
    L.tileLayer('https://server.arcgisonline.com/ArcGIS/rest/services/World_Imagery/MapServer/tile/{{z}}/{{y}}/{{x}}', {{ maxZoom: 17 }}),
    L.tileLayer('https://server.arcgisonline.com/ArcGIS/rest/services/Reference/World_Boundaries_and_Places/MapServer/tile/{{z}}/{{y}}/{{x}}', {{ maxZoom: 17 }})
  ]);

  // Offline SVG/Grid fallback layer if completely air-gapped with zero internet
  const offlineGrid = L.gridLayer({{ tileSize: 256 }});
  offlineGrid.createTile = function(coords) {{
    const tile = document.createElement('canvas');
    tile.width = 256;
    tile.height = 256;
    const ctx = tile.getContext('2d');
    ctx.fillStyle = '#0b0f17';
    ctx.fillRect(0, 0, 256, 256);
    ctx.strokeStyle = 'rgba(148, 163, 184, 0.14)';
    ctx.lineWidth = 1;
    ctx.strokeRect(0, 0, 256, 256);
    return tile;
  }};

  let tileErrorCount = 0;
  esriDarkBase.on('tileerror', () => {{
    tileErrorCount += 1;
    if (tileErrorCount === 6 && leafletMap && !leafletMap.hasLayer(offlineGrid)) {{
      offlineGrid.addTo(leafletMap);
    }}
  }});

  esriDarkGroup.addTo(leafletMap);
  L.control.layers(
    {{ 'Dark Canvas (Esri — Keyless)': esriDarkGroup, 'Satellite (Esri)': esriSatGroup, 'Offline Grid': offlineGrid }},
    null,
    {{ position: 'topright' }}
  ).addTo(leafletMap);

  const markers = DATA.geo_markers || [];
  let totalThreatEv = 0;
  markers.forEach(m => {{
    totalThreatEv += (m.threat_events || 0);
    const grp = OBJ_TO_GROUP[m.top_obj] || 'recon_baseline';
    const color = V5_PALETTE[grp] || '#d4a373';
    const radius = Math.max(4, Math.min(26, Math.sqrt(m.events || 1) * 0.85));
    const circle = L.circleMarker([m.lat, m.lon], {{
      radius: radius,
      fillColor: color,
      color: '#0b0e14',
      weight: 1,
      opacity: 0.9,
      fillOpacity: 0.72
    }}).addTo(leafletMap);

    circle.bindTooltip(
      `<div style="font-family:var(--font-sans);font-size:12px;">
        <strong>${{esc(m.city)}}, ${{esc(m.country)}} (${{esc(m.cc)}})</strong><br/>
        Events: <b>${{(m.events||0).toLocaleString()}}</b> • Unique IPs: <b>${{m.unique_ips}}</b><br/>
        Top Objective: <b>${{esc(m.top_obj)}}</b> (Max Score ${{m.max_score}})
      </div>`,
      {{ sticky: true }}
    );
    circle.on('click', () => {{
      document.getElementById('global-search').value = m.country || m.cc;
      onGlobalFilterChange();
    }});
  }});
  document.getElementById('map-point-summary').textContent = `${{markers.length}} geo clusters • ${{totalThreatEv.toLocaleString()}} elevated events`;
}}

function computeDistinctActorGeoRankings() {{
  const asnActors = {{}};
  const countryActors = {{}};
  (DATA.sessions || []).forEach(s => {{
    if (s.primary_objective === 'benign_crawler') return;
    const fp = s.actor_fp || s.src_ip;
    const asnLabel = s.asn ? `AS${{s.asn}} ${{(s.as_org || '').slice(0, 22)}}` : (s.as_org || 'Unknown ASN');
    const cLabel = `${{s.country_name || 'Unknown'}} (${{s.country_code || 'UNK'}})`;
    if (!asnActors[asnLabel]) asnActors[asnLabel] = new Set();
    asnActors[asnLabel].add(fp);
    if (!countryActors[cLabel]) countryActors[cLabel] = new Set();
    countryActors[cLabel].add(fp);
  }});
  const topAsns = Object.entries(asnActors)
    .map(([k, set]) => ({{ label: k, actors: set.size }}))
    .sort((a, b) => b.actors - a.actors)
    .slice(0, 10);
  const topCountries = Object.entries(countryActors)
    .map(([k, set]) => ({{ label: k, actors: set.size }}))
    .sort((a, b) => b.actors - a.actors)
    .slice(0, 10);
  return {{ topAsns, topCountries }};
}}

const GEO_RANKINGS = computeDistinctActorGeoRankings();

function renderGeoActorsChart() {{
  const ctx = document.getElementById('chart-geo-actors');
  if (!ctx || typeof Chart === 'undefined') return;
  const rows = STATE.geoRankMode === 'asn' ? GEO_RANKINGS.topAsns : GEO_RANKINGS.topCountries;
  document.getElementById('btn-geo-asn').classList.toggle('primary-accent', STATE.geoRankMode === 'asn');
  document.getElementById('btn-geo-country').classList.toggle('primary-accent', STATE.geoRankMode === 'country');

  if (geoActorsChart) geoActorsChart.destroy();
  geoActorsChart = new Chart(ctx, {{
    type: 'bar',
    data: {{
      labels: rows.map(r => r.label),
      datasets: [{{
        label: 'Distinct Threat Actors (COUNT DISTINCT actor_fp)',
        data: rows.map(r => r.actors),
        backgroundColor: '#d4a373',
        borderColor: '#f59e0b',
        borderWidth: 1,
        borderRadius: 2
      }}]
    }},
    options: {{
      indexAxis: 'y',
      responsive: true,
      maintainAspectRatio: false,
      onClick: (evt, elements) => {{
        if (elements && elements.length > 0) {{
          const idx = elements[0].index;
          const lbl = rows[idx].label;
          const token = STATE.geoRankMode === 'asn' ? lbl.split(' ')[0].replace('AS', '') : lbl.split('(')[0].trim();
          document.getElementById('global-search').value = token;
          onGlobalFilterChange();
        }}
      }},
      plugins: {{
        legend: {{ display: false }},
        tooltip: {{
          callbacks: {{
            label: (ctx) => ` ${{ctx.parsed.x}} unique actor_fp fingerprints`
          }}
        }}
      }},
      scales: {{
        x: {{
          grid: {{ color: '#1b2230' }},
          ticks: {{ color: '#8b95a5', font: {{ family: 'JetBrains Mono', size: 11 }} }}
        }},
        y: {{
          grid: {{ display: false }},
          ticks: {{ color: '#e6d5c3', font: {{ family: 'JetBrains Mono', size: 11 }} }}
        }}
      }}
    }}
  }});
}}

window.switchGeoRankMode = function(mode) {{
  STATE.geoRankMode = mode;
  renderGeoActorsChart();
}};

// ---------------------------------------------------------------------------
// 4. SECTION 2: WHAT IS THEIR OBJECTIVE? (Bullet Graphs + 2D Payoff Scatter)
// ---------------------------------------------------------------------------
function renderBulletGraphs() {{
  const groups = (DATA.v5 && DATA.v5.objectives_v5 && DATA.v5.objectives_v5.groups) || [];
  const container = document.getElementById('bullet-graphs-container');

  container.innerHTML = groups.map(g => {{
    const color = V5_PALETTE[g.id] || '#d4a373';
    const latest = g.latest_24h_events || 0;
    const target = g.baseline_7d_daily_events || 0;
    const scaleMax = Math.max(latest, target, 1) * 1.25;
    const barPct = Math.min(100, Math.round((latest / scaleMax) * 100));
    const targetPct = Math.min(98, Math.round((target / scaleMax) * 100));
    const varPct = parseFloat(g.variance_pct || 0);
    const varSign = varPct > 0 ? '+' : '';
    const isExpanded = STATE.selectedGroupExpand === g.id;
    const pedCls = 'ped-' + (g.pedigree_code || 't2');

    return `<div style="padding:7px 8px;border-radius:4px;cursor:pointer;border:1px solid ${{isExpanded ? 'var(--warm-tan)' : 'transparent'}};margin-bottom:4px;background:${{isExpanded ? 'var(--panel-elev)' : 'transparent'}};" onclick="selectMonetizationBullet('${{esc(g.id)}}')">
      <div style="display:flex;justify-content:space-between;align-items:center;font-size:12px;margin-bottom:4px;gap:8px;flex-wrap:wrap;">
        <span style="font-weight:600;color:${{color}};">${{esc(g.name)}}</span>
        <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
          <span class="pedigree-badge ${{pedCls}}">${{esc((g.pedigree_label || '').split(':')[0])}}</span>
          <span class="tabular-nums" style="font-size:11.5px;color:var(--muted);">
            <strong style="color:var(--sand);">${{g.unique_actors}}</strong> actors •
            <strong style="color:var(--sand);">${{g.sessions.toLocaleString()}}</strong> sess •
            24h: <strong style="color:var(--sand);">${{latest}}</strong> vs 7d: ${{target}}/d
            (<strong style="color:${{varPct >= 10 ? '#f59e0b' : '#2dd4bf'}}">${{varSign}}${{varPct}}%</strong>)
          </span>
        </div>
      </div>
      <div class="bullet-track" title="Latest 24h: ${{latest}} events | 7-Day Rolling Avg: ${{target}} events/day (${{varSign}}${{varPct}}%)">
        <div class="bullet-band" style="width:100%;"></div>
        <div class="bullet-bar" style="width:${{barPct}}%;background-color:${{color}};"></div>
        <div class="bullet-target" style="left:${{targetPct}}%;" title="7-Day Rolling Target: ${{target}}"></div>
      </div>
    </div>`;
  }}).join('');

  renderNestedSubObjectives();
  renderUnobservedIntentBox();
}}

function renderUnobservedIntentBox() {{
  const uo = (DATA.v5 && DATA.v5.objectives_v5 && DATA.v5.objectives_v5.unobserved_ambiguous) || {{}};
  const el = document.getElementById('unobserved-intent-container');
  if (!el) return;
  el.innerHTML = `<div class="empty-intent-box">
    <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:4px;">
      <strong style="color:var(--sand);font-family:var(--font-mono);font-size:11.5px;">UNOBSERVED / AMBIGUOUS INTENT (Deliberate Emptiness)</strong>
      <span class="pedigree-badge ped-t0">Payoff: ${{esc(uo.payoff_label || '— / Unobserved')}}</span>
    </div>
    <div class="tabular-nums" style="font-size:11.5px;color:var(--warm-tan);margin-bottom:4px;">
      <strong>${{(uo.single_packet_sessions || 0).toLocaleString()}}</strong> 1–2 packet recon sessions •
      <strong>${{(uo.gated_426_hits || 0).toLocaleString()}}</strong> Port 80 HTTP 426 gated probes
    </div>
    <div style="font-size:11.5px;color:var(--muted);">${{esc(uo.explanation || '')}}</div>
  </div>`;
}}

function renderNestedSubObjectives() {{
  const groups = (DATA.v5 && DATA.v5.objectives_v5 && DATA.v5.objectives_v5.groups) || [];
  const grp = groups.find(g => g.id === STATE.selectedGroupExpand) || groups[0];
  const drawer = document.getElementById('nested-subobjectives-drawer');
  if (!grp || !drawer) return;
  const color = V5_PALETTE[grp.id] || '#d4a373';
  const nusap = grp.nusap_card || {{}};
  const subIds = new Set((grp.sub_objectives || []).map(s => s.id));
  const nextSteps = ((DATA.v5 && DATA.v5.golden_trove && DATA.v5.golden_trove.v44_attribution && DATA.v5.golden_trove.v44_attribution.empirical_next_steps) || [])
    .filter(x => subIds.has(x.from_objective))
    .slice(0, 6);

  const pivotsHtml = nextSteps.length ? nextSteps.map(nx => {{
    if (nx.suppressed_low_sample || nx.point_pct === null) {{
      return `<span class="pedigree-badge ped-t0" title="Insufficient sample (N < 10)">${{esc(nx.from_objective)}} → suppressed (N=${{nx.sample_n}} &lt; 10)</span>`;
    }}
    return `<span class="osint-pill" style="cursor:default;font-size:10.5px;">${{esc(nx.from_objective)}} → <strong style="color:var(--amber);">${{esc(nx.to_objective)}}</strong> ${{nx.point_pct}}% [${{nx.ci_low_pct}}–${{nx.ci_high_pct}}%] (n=${{nx.sample_n}})</span>`;
  }}).join(' ') : '<span style="font-size:11px;color:var(--muted);">No multi-stage objective transitions exceeded N ≥ 10 for this archetype.</span>';

  const subRows = (grp.sub_objectives || []).map(sub => {{
    const sign = sub.variance_pct > 0 ? '+' : '';
    return `<tr class="clickable-row" onclick="filterBySubObjective('${{esc(sub.id)}}')">
      <td style="font-size:12px;color:var(--sand);font-weight:500;">${{esc(sub.label)}}</td>
      <td class="num">${{sub.unique_actors}}</td>
      <td class="num">${{sub.sessions.toLocaleString()}}</td>
      <td class="num">${{sub.events.toLocaleString()}}</td>
      <td class="num">${{sub.latest_24h_events}} / ${{sub.baseline_7d_daily_events}}</td>
      <td class="num" style="color:${{sub.variance_pct >= 15 ? '#f59e0b' : 'var(--muted)'}}">${{sign}}${{sub.variance_pct}}%</td>
    </tr>`;
  }}).join('');

  drawer.innerHTML = `
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;flex-wrap:wrap;gap:6px;">
      <span style="font-size:12px;font-weight:600;color:${{color}};">
        Data-Ink on Demand: ${{esc(grp.name)}}
      </span>
      <button type="button" class="osint-pill" style="cursor:pointer;" onclick="setGroupFilter('${{esc(grp.id)}}')">
        Filter All ${{esc(grp.name)}} Sessions
      </button>
    </div>
    <div style="margin-bottom:10px;">
      <div style="font-size:10.5px;font-family:var(--font-mono);color:var(--warm-tan);margin-bottom:4px;">20-DOT QUANTILE ESCALATION FREQUENCY (1 DOT = 5% OF SESSIONS)</div>
      ${{renderQuantile20DotsHtml(grp.quantile_20dots || {{}}, grp.name)}}
    </div>
    <div style="background:var(--bg);border:1px solid var(--border-subtle);border-radius:4px;padding:8px 10px;margin-bottom:10px;font-size:11px;color:var(--muted);">
      <strong style="color:var(--sand);">NUSAP Pedigree:</strong> ${{esc(nusap.pedigree || grp.pedigree_label || '')}} •
      <strong style="color:var(--sand);">Interval Spread:</strong> ${{esc(nusap.spread_note || '')}}<br/>
      <strong style="color:var(--sand);">Caveat:</strong> ${{esc(nusap.blindspot_caveat || '')}}
    </div>
    <div style="margin-bottom:10px;">
      <div style="font-size:10.5px;font-family:var(--font-mono);color:var(--warm-tan);margin-bottom:4px;">EMPIRICAL NEXT-STEP TRANSITIONS (WILSON 95% CI, SUPPRESSED IF N &lt; 10)</div>
      <div style="display:flex;flex-wrap:wrap;gap:5px;">${{pivotsHtml}}</div>
    </div>
    <table class="data-table" style="font-size:11.5px;">
      <thead>
        <tr>
          <th>Sub-Objective Taxonomy</th>
          <th class="num">Actors</th>
          <th class="num">Sessions</th>
          <th class="num">Events</th>
          <th class="num">24h / 7d Avg</th>
          <th class="num">7d Δ%</th>
        </tr>
      </thead>
      <tbody>${{subRows}}</tbody>
    </table>
  `;
}}

window.selectMonetizationBullet = function(groupId) {{
  STATE.selectedGroupExpand = groupId;
  renderBulletGraphs();
}};

window.setGroupFilter = function(groupId) {{
  document.getElementById('global-group').value = groupId;
  onGlobalFilterChange();
}};

window.filterBySubObjective = function(subObjId) {{
  STATE.selectedSubObjective = STATE.selectedSubObjective === subObjId ? '' : subObjId;
  onGlobalFilterChange();
}};

let payoffScatterChart = null;
const intervalCrosshairsPlugin = {{
  id: 'intervalCrosshairs',
  beforeDatasetsDraw(chart) {{
    const ctx = chart.ctx;
    const xScale = chart.scales.x;
    const yScale = chart.scales.y;
    if (!xScale || !yScale) return;
    ctx.save();
    chart.data.datasets.forEach((ds, dsIdx) => {{
      const meta = chart.getDatasetMeta(dsIdx);
      if (meta.hidden) return;
      ctx.strokeStyle = ds.borderColor || '#d4a373';
      ctx.lineWidth = 1.2;
      (ds.data || []).forEach(pt => {{
        const r = pt.raw || {{}};
        const xr = r.x_effort_range;
        const yr = r.y_value_range;
        const cx = xScale.getPixelForValue(pt.x);
        const cy = yScale.getPixelForValue(pt.y);
        if (xr && xr.length === 2) {{
          const x1 = xScale.getPixelForValue(xr[0]);
          const x2 = xScale.getPixelForValue(xr[1]);
          ctx.beginPath();
          ctx.moveTo(x1, cy); ctx.lineTo(x2, cy);
          ctx.moveTo(x1, cy - 3); ctx.lineTo(x1, cy + 3);
          ctx.moveTo(x2, cy - 3); ctx.lineTo(x2, cy + 3);
          ctx.stroke();
        }}
        if (yr && yr.length === 2) {{
          const y1 = yScale.getPixelForValue(yr[0]);
          const y2 = yScale.getPixelForValue(yr[1]);
          ctx.beginPath();
          ctx.moveTo(cx, y1); ctx.lineTo(cx, y2);
          ctx.moveTo(cx - 3, y1); ctx.lineTo(cx + 3, y1);
          ctx.moveTo(cx - 3, y2); ctx.lineTo(cx + 3, y2);
          ctx.stroke();
        }}
      }});
    }});
    ctx.restore();
  }}
}};

function renderPayoffScatterChart() {{
  const ctx = document.getElementById('chart-payoff-scatter');
  if (!ctx || typeof Chart === 'undefined') return;
  const pts = (DATA.v5 && DATA.v5.objectives_v5 && DATA.v5.objectives_v5.payoff_scatter) || [];

  const datasetsByGroup = {{}};
  pts.forEach(p => {{
    const gid = p.group || 'recon_baseline';
    if (!datasetsByGroup[gid]) {{
      datasetsByGroup[gid] = {{
        label: GROUP_LABELS[gid] || gid,
        data: [],
        backgroundColor: (V5_PALETTE[gid] || '#94a3b8') + 'bb',
        borderColor: V5_PALETTE[gid] || '#94a3b8',
        borderWidth: 1.5
      }};
    }}
    const r = Math.max(5, Math.min(20, Math.sqrt(p.actors_count || 1) * 2.0));
    datasetsByGroup[gid].data.push({{
      x: p.x_effort,
      y: p.y_value,
      r: r,
      raw: p
    }});
  }});

  if (payoffScatterChart) payoffScatterChart.destroy();
  payoffScatterChart = new Chart(ctx, {{
    type: 'bubble',
    plugins: [intervalCrosshairsPlugin],
    data: {{
      datasets: Object.values(datasetsByGroup)
    }},
    options: {{
      responsive: true,
      maintainAspectRatio: false,
      onClick: (evt, elements) => {{
        if (elements && elements.length > 0) {{
          const el = elements[0];
          const pt = payoffScatterChart.data.datasets[el.datasetIndex].data[el.index].raw;
          if (pt.point_type === 'campaign') {{
            openCampaignHistoryDrawer(pt.id, 'campaign');
          }} else {{
            selectMonetizationBullet(pt.group);
          }}
        }}
      }},
      plugins: {{
        legend: {{
          position: 'bottom',
          labels: {{ color: '#e6d5c3', font: {{ size: 10.5 }}, boxWidth: 10 }}
        }},
        tooltip: {{
          callbacks: {{
            label: (context) => {{
              const p = context.raw.raw;
              const xr = p.x_effort_range || [p.x_effort, p.x_effort];
              const yr = p.y_value_range || [p.y_value, p.y_value];
              return `${{p.label}}: Payoff V=[${{yr[0]}}–${{yr[1]}}], Effort C=[${{xr[0]}}–${{xr[1]}}] (${{p.pedigree_label || p.confidence}}, ${{p.actors_count}} actors)`;
            }}
          }}
        }}
      }},
      scales: {{
        x: {{
          min: 0,
          max: 105,
          title: {{ display: true, text: 'Technical Effort & Evasion Complexity [L–U] (0–100)', color: '#8b95a5', font: {{ size: 11 }} }},
          grid: {{ color: '#1b2230' }},
          ticks: {{ color: '#8b95a5', font: {{ family: 'JetBrains Mono', size: 11 }} }}
        }},
        y: {{
          min: 0,
          max: 105,
          title: {{ display: true, text: 'Strategic Asset Value / Payoff [L–U] (0–100)', color: '#8b95a5', font: {{ size: 11 }} }},
          grid: {{ color: '#1b2230' }},
          ticks: {{ color: '#8b95a5', font: {{ family: 'JetBrains Mono', size: 11 }} }}
        }}
      }}
    }}
  }});
}}

// ---------------------------------------------------------------------------
// 5. SECTION 3: WHAT IS THEIR BEHAVIOR? (Funnel, 3-Mode Cards, Unified Table)
// ---------------------------------------------------------------------------
function renderBehaviorSection() {{
  const funnel = (DATA.v5 && DATA.v5.behavior_v5 && DATA.v5.behavior_v5.funnel_steps) || [];
  const funnelContainer = document.getElementById('funnel-bridge-container');
  funnelContainer.innerHTML = funnel.map(st => {{
    const widthPct = Math.max(6, Math.min(100, st.pct_of_arrivals));
    return `<div class="funnel-step" title="${{esc(st.tooltip)}}">
      <div>
        <div class="funnel-step-num">Stage ${{st.step_index}} / 6</div>
        <div class="funnel-step-title">${{esc(st.label)}}</div>
      </div>
      <div>
        <div class="funnel-step-count tabular-nums">${{(st.sessions_or_count || 0).toLocaleString()}}</div>
        <div class="funnel-step-meta tabular-nums">
          Step Conv: <strong style="color:var(--warm-tan);">${{st.conversion_pct}}%</strong> (${{st.pct_of_arrivals}}% total)
        </div>
        <div class="funnel-bar-bg">
          <div class="funnel-bar-fill" style="width:${{widthPct}}%;"></div>
        </div>
      </div>
    </div>`;
  }}).join('');

  const modes = (DATA.v5 && DATA.v5.behavior_v5 && DATA.v5.behavior_v5.automation_breakdown) || [];
  const modesContainer = document.getElementById('automation-cards-container');
  modesContainer.innerHTML = modes.map(m => {{
    const isSel = STATE.selectedAutomationMode === m.id;
    return `<div class="card" style="margin-bottom:0;cursor:pointer;border-color:${{isSel ? 'var(--amber)' : 'var(--border)'}};" onclick="toggleAutomationModeFilter('${{esc(m.id)}}')">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;">
        <span class="top-nav-tag">${{esc(m.label)}}</span>
        <span class="tabular-nums" style="font-size:12px;color:var(--warm-tan);font-weight:600;">${{m.share_pct}}% of sessions</span>
      </div>
      <div class="kpi-val tabular-nums" style="font-size:24px;margin-bottom:4px;">
        ${{(m.session_count || 0).toLocaleString()}} <span style="font-size:12px;font-weight:400;color:var(--muted);">sessions</span>
      </div>
      <p class="card-subtitle" style="margin-bottom:10px;">${{esc(m.description)}}</p>
      <div class="card-footer" style="margin-top:auto;">
        <span class="tabular-nums">Avg Dwell: <strong style="color:var(--sand);">${{m.avg_dwell_s}}s</strong></span>
        <span class="tabular-nums">Avg Events: <strong style="color:var(--sand);">${{m.avg_events}}</strong></span>
      </div>
    </div>`;
  }}).join('');
}}

window.toggleAutomationModeFilter = function(modeId) {{
  STATE.selectedAutomationMode = STATE.selectedAutomationMode === modeId ? '' : modeId;
  renderBehaviorSection();
  onGlobalFilterChange();
}};

// ---------------------------------------------------------------------------
// 5B. SECTION 4 (PAGE 1): GOLDEN TROVE - AI AGENTS & v4.4 OPEN-SET ATTRIBUTION
// ---------------------------------------------------------------------------
function renderGoldenTroveSection() {{
  const gt = (DATA.v5 && DATA.v5.golden_trove) || {{}};
  const counts = gt.ai_tier_counts || {{}};
  const v44 = gt.v44_attribution || {{}};
  const tier44 = v44.tier_counts || {{}};
  const pillars = gt.pillar_definitions || [];
  const sample = gt.flagged_sessions_sample || [];
  const container = document.getElementById('golden-trove-page1-container');
  if (!container) return;

  const kpiCardsHtml = `
    <div style="display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:14px;margin-bottom:16px;">
      <div class="golden-card">
        <div style="font-size:11px;color:var(--muted);font-family:var(--font-mono);">CONFIRMED AI TOOLING [85–98%]</div>
        <div class="kpi-val tabular-nums" style="margin:4px 0;">${{(counts.confirmed_ai || 0).toLocaleString()}}</div>
        <div style="font-size:11px;color:var(--amber);">≥2 Pillars (Vibe-Coded / OODA / Shibboleth)</div>
      </div>
      <div class="golden-card">
        <div style="font-size:11px;color:var(--muted);font-family:var(--font-mono);">PROBABLE AGENTIC LOOP [55–80%]</div>
        <div class="kpi-val tabular-nums" style="margin:4px 0;">${{(counts.probable_agentic || 0).toLocaleString()}}</div>
        <div style="font-size:11px;color:#7dd3fc;">Single P1/P2 receipt or deep multi-step AI chain</div>
      </div>
      <div class="golden-card">
        <div style="font-size:11px;color:var(--muted);font-family:var(--font-mono);">AI / MCP SURFACE ONLY [25–50%]</div>
        <div class="kpi-val tabular-nums" style="margin:4px 0;">${{(counts.ai_surface || 0).toLocaleString()}}</div>
        <div style="font-size:11px;color:#ddd6fe;">LLM/MCP/LFI probes without OODA follow-through</div>
      </div>
      <div class="golden-card">
        <div style="font-size:11px;color:var(--muted);font-family:var(--font-mono);">TIER-3 DETERMINISTIC CANARY (v4.4)</div>
        <div class="kpi-val tabular-nums" style="margin:4px 0;">${{(tier44.tier_3_deterministic_artifact || 0).toLocaleString()}}</div>
        <div style="font-size:11px;color:#2dd4bf;">External sources (${{(v44.external_sources_total || 0).toLocaleString()}} total, ${{v44.internal_verification_sources_excluded || 0}} test excl.)</div>
      </div>
    </div>
  `;

  const pillarsHtml = pillars.map(p => `
    <div style="padding:10px;background:var(--bg);border:1px solid var(--border-subtle);border-radius:4px;">
      <div style="font-size:12px;font-weight:700;color:var(--warm-tan);margin-bottom:3px;">${{esc(p.title)}}</div>
      <div style="font-size:11.5px;color:var(--muted);line-height:1.45;">${{esc(p.desc)}}</div>
    </div>
  `).join('');

  const topRows = sample.slice(0, 8).map(s => `
    <tr class="clickable-row" onclick="openForensicsDrawerBySessionId('${{esc(s.session_id)}}')">
      <td><span class="ai-badge ${{esc(s.css_cls)}}">${{esc(s.badge)}}</span></td>
      <td class="mono" style="font-size:11.5px;">${{esc(s.src_ip)}} (${{esc(s.country_code || 'UNK')}})</td>
      <td style="font-size:11.5px;color:var(--sand);">${{esc(s.primary_objective)}}</td>
      <td class="mono" style="font-size:11px;max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${{esc(s.cves_triggered || s.top_routes || '-')}}</td>
      <td class="num">${{s.max_threat_score}}</td>
    </tr>
  `).join('');

  container.innerHTML = `
    ${{kpiCardsHtml}}
    <div class="grid-2">
      <div class="card" style="margin-bottom:0;">
        <h3 class="card-headline">4-Pillar Epistemic Agent Detection Rubric</h3>
        <p class="card-subtitle">Separates true autonomous error-guided reasoning from standard credential/route wordlists.</p>
        <div style="display:grid;grid-template-columns:1fr;gap:8px;">${{pillarsHtml}}</div>
      </div>
      <div class="card" style="margin-bottom:0;">
        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;">
          <h3 class="card-headline" style="margin:0;">Highest-Signal AI / Agentic Sessions</h3>
          <button type="button" class="osint-pill" style="cursor:pointer;" onclick="setGroupFilter('cloud_ai_secrets')">Filter Cloud &amp; AI Sessions</button>
        </div>
        <p class="card-subtitle">Click any row to launch the v4.4 VFS Forensics Inspector.</p>
        <div style="overflow-x:auto;">
          <table class="data-table" style="font-size:11.5px;">
            <thead><tr><th>Epistemic Tier</th><th>IP &amp; CC</th><th>Objective</th><th>Signals / Routes</th><th class="num">Score</th></tr></thead>
            <tbody>${{topRows}}</tbody>
          </table>
        </div>
      </div>
    </div>
  `;
}}

// ---------------------------------------------------------------------------
// 6. GLOBAL CROSS-FILTERING & UNIFIED SESSION TABLE (50 items/page)
// ---------------------------------------------------------------------------
window.toggleCampaignFilter = function(campId) {{
  STATE.selectedCampaignId = STATE.selectedCampaignId === campId ? '' : campId;
  renderCampaignsGrid();
  onGlobalFilterChange();
}};

window.toggleActorFilter = function(actorFp) {{
  STATE.selectedActorFp = STATE.selectedActorFp === actorFp ? '' : actorFp;
  if (STATE.mainPage !== 'page1') switchMainPage('page1');
  renderEmergingQueue();
  onGlobalFilterChange();
}};

window.onGlobalFilterChange = function() {{
  STATE.searchQuery = (document.getElementById('global-search').value || '').toLowerCase().trim();
  STATE.monetizationGroup = document.getElementById('global-group').value || '';
  STATE.minScore = parseInt(document.getElementById('global-score').value || '0', 10);

  const allSessions = DATA.sessions || [];
  STATE.filteredSessions = allSessions.filter(s => {{
    const score = parseInt(s.max_threat_score || 0, 10);
    if (score < STATE.minScore) return false;

    const grp = OBJ_TO_GROUP[s.primary_objective] || 'recon_baseline';
    if (STATE.monetizationGroup && grp !== STATE.monetizationGroup) return false;

    if (STATE.selectedSubObjective && s.primary_objective !== STATE.selectedSubObjective) return false;

    if (STATE.selectedActorFp && s.actor_fp !== STATE.selectedActorFp) return false;

    if (STATE.selectedCampaignId) {{
      const matchedCamps = SESSION_CAMPAIGNS[s.session_id] || [];
      if (!matchedCamps.some(c => c.id === STATE.selectedCampaignId)) return false;
    }}

    if (STATE.selectedAutomationMode) {{
      if (classifyAutomationMode(s) !== STATE.selectedAutomationMode) return false;
    }}

    if (STATE.searchQuery) {{
      const campNames = (SESSION_CAMPAIGNS[s.session_id] || []).map(c => c.name).join(' ');
      const hay = `${{s.src_ip||''}} ${{s.asn||''}} ${{s.as_org||''}} ${{s.country_name||''}} ${{s.country_code||''}} ${{s.city_name||''}} ${{s.actor_fp||''}} ${{s.primary_objective||''}} ${{s.cves_triggered||''}} ${{s.commands_run||''}} ${{s.malware_urls||''}} ${{s.top_routes||''}} ${{s.user_agent||''}} ${{campNames}}`.toLowerCase();
      if (!hay.includes(STATE.searchQuery)) return false;
    }}

    return true;
  }});

  STATE.sessionPage = 1;
  renderActiveFilterPills();
  renderUnifiedSessionTable();
}};

function renderActiveFilterPills() {{
  const pills = [];
  if (STATE.searchQuery) {{
    pills.push(`<span class="filter-pill" onclick="document.getElementById('global-search').value='';onGlobalFilterChange();">Search: "${{esc(STATE.searchQuery)}}" ✕</span>`);
  }}
  if (STATE.monetizationGroup) {{
    pills.push(`<span class="filter-pill" onclick="document.getElementById('global-group').value='';onGlobalFilterChange();">Group: ${{esc(GROUP_LABELS[STATE.monetizationGroup])}} ✕</span>`);
  }}
  if (STATE.minScore > 0) {{
    pills.push(`<span class="filter-pill" onclick="document.getElementById('global-score').value='0';onGlobalFilterChange();">Score ≥ ${{STATE.minScore}} ✕</span>`);
  }}
  if (STATE.selectedCampaignId) {{
    const cObj = ((DATA.v5 && DATA.v5.campaigns_enriched) || []).find(c => c.id === STATE.selectedCampaignId);
    pills.push(`<span class="filter-pill" onclick="toggleCampaignFilter('${{esc(STATE.selectedCampaignId)}}')">Campaign: ${{esc(cObj ? cObj.name : STATE.selectedCampaignId)}} ✕</span>`);
  }}
  if (STATE.selectedActorFp) {{
    pills.push(`<span class="filter-pill" onclick="toggleActorFilter('${{esc(STATE.selectedActorFp)}}')">actor_fp: ${{esc(STATE.selectedActorFp)}} ✕</span>`);
  }}
  if (STATE.selectedSubObjective) {{
    pills.push(`<span class="filter-pill" onclick="filterBySubObjective('${{esc(STATE.selectedSubObjective)}}')">Objective: ${{esc(STATE.selectedSubObjective)}} ✕</span>`);
  }}
  if (STATE.selectedAutomationMode) {{
    pills.push(`<span class="filter-pill" onclick="toggleAutomationModeFilter('${{esc(STATE.selectedAutomationMode)}}')">Mode: ${{esc(STATE.selectedAutomationMode)}} ✕</span>`);
  }}

  document.getElementById('active-filter-pills').innerHTML = pills.join('');
  document.getElementById('global-filter-summary').textContent =
    `${{STATE.filteredSessions.length.toLocaleString()}} / ${{(DATA.sessions || []).length.toLocaleString()}} indexed sessions`;
}}

window.resetAllFilters = function() {{
  document.getElementById('global-search').value = '';
  document.getElementById('global-group').value = '';
  document.getElementById('global-score').value = '0';
  STATE.selectedCampaignId = '';
  STATE.selectedActorFp = '';
  STATE.selectedSubObjective = '';
  STATE.selectedAutomationMode = '';
  renderCampaignsGrid();
  renderEmergingQueue();
  renderBehaviorSection();
  onGlobalFilterChange();
}};

function renderUnifiedSessionTable() {{
  const total = STATE.filteredSessions.length;
  const totalPages = Math.max(1, Math.ceil(total / STATE.pageSize));
  if (STATE.sessionPage > totalPages) STATE.sessionPage = totalPages;
  if (STATE.sessionPage < 1) STATE.sessionPage = 1;

  const startIdx = (STATE.sessionPage - 1) * STATE.pageSize;
  const pageItems = STATE.filteredSessions.slice(startIdx, startIdx + STATE.pageSize);

  document.getElementById('session-page-indicator').textContent = `Page ${{STATE.sessionPage}} / ${{totalPages}}`;
  document.getElementById('session-table-meta').textContent =
    `Showing ${{pageItems.length ? startIdx + 1 : 0}}–${{startIdx + pageItems.length}} of ${{total.toLocaleString()}} matching sessions (50/page). Click any row to open Forensics & Sandbox Drawer.`;

  const maxEv = Math.max(...pageItems.map(s => parseInt(s.event_count || 1, 10)), 20);
  const maxDur = Math.max(...pageItems.map(s => parseFloat(s.duration_s || 1)), 60);

  const tbody = document.getElementById('unified-session-tbody');
  tbody.innerHTML = pageItems.map((s, idx) => {{
    const grp = OBJ_TO_GROUP[s.primary_objective] || 'recon_baseline';
    const color = V5_PALETTE[grp] || '#94a3b8';
    const score = parseInt(s.max_threat_score || 0, 10);
    const scoreColor = score >= 85 ? '#e05252' : (score >= 70 ? '#f59e0b' : '#2dd4bf');

    const matchedCamps = SESSION_CAMPAIGNS[s.session_id] || [];
    const campBadge = matchedCamps.length
      ? `<div style="font-size:10.5px;color:var(--amber);font-weight:600;">★ ${{esc(matchedCamps[0].name)}}</div>`
      : '';

    const evCnt = parseInt(s.event_count || 0, 10);
    const evPct = Math.min(100, Math.round((evCnt / maxEv) * 100));
    const durVal = parseFloat(s.duration_s || 0);
    const durPct = Math.min(100, Math.round((durVal / maxDur) * 100));

    const artifacts = [s.cves_triggered, s.commands_run, s.malware_urls, s.top_routes]
      .filter(Boolean)
      .join(' • ');

    return `<tr class="clickable-row" onclick="openForensicsDrawerBySessionId('${{esc(s.session_id)}}')">
      <td class="num">
        <span class="conf-badge" style="background:${{scoreColor}}22;color:${{scoreColor}};border:1px solid ${{scoreColor}}55;">
          ${{score}}
        </span>
      </td>
      <td>
        <div style="font-weight:600;color:${{color}};font-size:12.5px;">${{esc(s.primary_objective)}}</div>
        <div style="font-size:10.5px;color:var(--muted);font-family:var(--font-mono);">${{esc(s.peak_phase || '')}}</div>
      </td>
      <td style="font-family:var(--font-mono);font-size:11.5px;">
        ${{campBadge}}
        <div>${{esc(s.actor_fp)}}</div>
      </td>
      <td>
        <div class="tabular-nums" style="font-family:var(--font-mono);font-size:12px;">${{esc(s.src_ip)}}</div>
        <div style="font-size:11px;color:var(--muted);">${{esc(s.city_name ? s.city_name + ', ' : '')}}${{esc(s.country_code || 'UNK')}}</div>
      </td>
      <td style="font-size:11.5px;color:var(--muted);max-width:170px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="AS${{esc(s.asn)}} ${{esc(s.as_org)}}">
        ${{s.asn ? 'AS' + esc(s.asn) + ' ' : ''}}${{esc((s.as_org || '').slice(0, 22))}}
      </td>
      <td class="num">
        <div class="inline-bar-wrap">
          <span>${{evCnt.toLocaleString()}}</span>
          <div class="inline-bar-track"><div class="inline-bar-fill" style="width:${{evPct}}%;"></div></div>
        </div>
      </td>
      <td class="num">
        <div class="inline-bar-wrap">
          <span>${{durVal}}s</span>
          <div class="inline-bar-track"><div class="inline-bar-fill" style="width:${{durPct}}%;background:var(--amber);"></div></div>
        </div>
      </td>
      <td style="font-family:var(--font-mono);font-size:11px;max-width:310px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:var(--sand);" title="${{esc(artifacts)}}">
        ${{esc(artifacts || '-')}}
      </td>
      <td class="num" style="font-size:11px;color:var(--muted);white-space:nowrap;">
        ${{esc(String(s.start_ts || '').slice(0, 19).replace('T', ' '))}}
      </td>
    </tr>`;
  }}).join('');
}}

window.changeSessionPage = function(delta) {{
  STATE.sessionPage += delta;
  renderUnifiedSessionTable();
}};

// ---------------------------------------------------------------------------
// 7. PAGE 2: STATISTICAL PATTERNS LAB (4A, 4B, 4C, 4D)
// ---------------------------------------------------------------------------
function zScoreToRampColor(z) {{
  if (z <= -0.5) return SEQUENTIAL_RAMP[0];
  if (z <= 0.0) return SEQUENTIAL_RAMP[1];
  if (z <= 0.5) return SEQUENTIAL_RAMP[2];
  if (z <= 1.0) return SEQUENTIAL_RAMP[4];
  if (z <= 1.5) return SEQUENTIAL_RAMP[5];
  if (z < 2.0) return SEQUENTIAL_RAMP[6];
  if (z < 3.0) return SEQUENTIAL_RAMP[7];
  return SEQUENTIAL_RAMP[8];
}}

function renderStats4ACronZScore() {{
  const cron = (DATA.v5 && DATA.v5.stats_lab && DATA.v5.stats_lab.cron_zscore) || {{}};
  document.getElementById('cron-stats-badge').textContent =
    `Hourly Mean μ = ${{cron.global_mean || 0}} • Std Dev σ = ${{cron.std_dev || 1}}`;

  const anomalies = cron.top_anomalies || [];
  const calloutEl = document.getElementById('cron-anomalies-callout');
  calloutEl.innerHTML = anomalies.map((a, idx) => `
    <div class="card" style="margin-bottom:0;padding:14px;border-color:rgba(245,158,11,0.5);">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:4px;">
        <span class="top-nav-tag" style="color:var(--amber);">Anomaly #${{idx + 1}} • z = +${{a.z_score}}σ</span>
        <span class="action-dot warn"></span>
      </div>
      <div style="font-size:14px;font-weight:700;color:var(--sand);margin-bottom:2px;">${{esc(a.window_label)}}</div>
      <div class="tabular-nums" style="font-size:12px;color:var(--muted);">
        <strong style="color:var(--amber);">${{a.threat_events.toLocaleString()}}</strong> elevated events (vs μ=${{cron.global_mean}})
      </div>
    </div>
  `).join('');

  const days = cron.days || [];
  const hours = cron.hours || [];
  const zMat = cron.z_matrix || [];
  const rawMat = cron.raw_matrix || [];

  let thead = '<thead><tr><th>Day (UTC)</th>' + hours.map(h => `<th>${{esc(h.slice(0, 2))}}h</th>`).join('') + '</tr></thead>';
  let tbody = '<tbody>' + days.map((dName, dIdx) => {{
    const zRow = zMat[dIdx] || [];
    const rRow = rawMat[dIdx] || [];
    const cells = zRow.map((zVal, hIdx) => {{
      const bg = zScoreToRampColor(zVal);
      const textColor = zVal >= 2.0 ? '#0b0e14' : (zVal >= 1.0 ? '#ffffff' : '#8b95a5');
      const fontWeight = zVal >= 2.0 ? '700' : '400';
      const rawCnt = rRow[hIdx] || 0;
      return `<td style="background:${{bg}};color:${{textColor}};font-weight:${{fontWeight}};" title="${{esc(dName)}} ${{String(hIdx).padStart(2,'0')}}:00 UTC — ${{rawCnt}} threat events (Z-score: ${{zVal >= 0 ? '+' : ''}}${{zVal}}σ)">
        ${{zVal >= 0 ? '+' : ''}}${{zVal.toFixed(1)}}
      </td>`;
    }}).join('');
    return `<tr><td class="day-lbl">${{esc(dName)}}</td>${{cells}}</tr>`;
  }}).join('') + '</tbody>';

  document.getElementById('cron-zscore-table').innerHTML = thead + tbody;
}}

let persistenceChart = null;
window.changePersistencePage = function(delta) {{
  STATE.persistencePage += delta;
  renderStats4BPersistenceRotation();
}};

function renderStats4BPersistenceRotation() {{
  const rows = (DATA.v5 && DATA.v5.stats_lab && DATA.v5.stats_lab.persistence_rotation) || [];
  const totalPages = Math.max(1, Math.ceil(rows.length / STATE.persistencePageSize));
  if (STATE.persistencePage > totalPages) STATE.persistencePage = totalPages;
  if (STATE.persistencePage < 1) STATE.persistencePage = 1;
  const startIdx = (STATE.persistencePage - 1) * STATE.persistencePageSize;
  const pageSlice = rows.slice(startIdx, startIdx + STATE.persistencePageSize);

  const indEl = document.getElementById('persistence-page-indicator');
  if (indEl) indEl.textContent = `Page ${{STATE.persistencePage}} / ${{totalPages}} (${{rows.length}} actors)`;

  const tbody = document.getElementById('persistence-rotation-tbody');
  tbody.innerHTML = pageSlice.map(r => {{
    const grp = OBJ_TO_GROUP[r.primary_objective] || 'recon_baseline';
    const color = V5_PALETTE[grp] || '#94a3b8';
    return `<tr class="clickable-row" onclick="toggleActorFilter('${{esc(r.actor_fp)}}')">
      <td style="font-family:var(--font-mono);font-size:11.5px;">
        ${{esc(r.actor_fp)}} ${{r.is_attributed ? '<span style="color:var(--amber);" title="Attributed Campaign">★</span>' : ''}}
      </td>
      <td class="num" style="font-weight:700;color:var(--warm-tan);">${{r.unique_ips}}</td>
      <td class="num">${{r.days_span}}d</td>
      <td class="num">${{r.events_per_ip}}</td>
      <td style="color:${{color}};font-size:11.5px;">${{esc(r.primary_objective)}}</td>
      <td style="font-size:11px;color:var(--muted);max-width:120px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${{esc(r.countries)}}">${{esc(r.countries)}}</td>
    </tr>`;
  }}).join('');

  const ctx = document.getElementById('chart-persistence-rotation');
  if (!ctx || typeof Chart === 'undefined') return;
  if (persistenceChart) persistenceChart.destroy();

  persistenceChart = new Chart(ctx, {{
    type: 'scatter',
    data: {{
      datasets: [{{
        label: 'Actor Clusters (actor_fp)',
        data: rows.map(r => ({{
          x: r.days_span,
          y: r.unique_ips,
          raw: r
        }})),
        backgroundColor: rows.map(r => (V5_PALETTE[OBJ_TO_GROUP[r.primary_objective]] || '#d4a373') + 'cc'),
        borderColor: rows.map(r => V5_PALETTE[OBJ_TO_GROUP[r.primary_objective]] || '#d4a373'),
        pointRadius: rows.map(r => Math.max(5, Math.min(16, Math.sqrt(r.session_count || 1) * 1.4)))
      }}]
    }},
    options: {{
      responsive: true,
      maintainAspectRatio: false,
      onClick: (evt, elements) => {{
        if (elements && elements.length > 0) {{
          const r = rows[elements[0].index];
          toggleActorFilter(r.actor_fp);
        }}
      }},
      plugins: {{
        legend: {{ display: false }},
        tooltip: {{
          callbacks: {{
            label: (c) => {{
              const r = c.raw.raw;
              return `actor_fp ${{r.actor_fp}}: ${{r.unique_ips}} distinct IPs over ${{r.days_span}} day(s) (${{r.total_events}} events, ${{r.primary_objective}})`;
            }}
          }}
        }}
      }},
      scales: {{
        x: {{
          title: {{ display: true, text: 'Persistence Span (Days Active)', color: '#8b95a5' }},
          grid: {{ color: '#1b2230' }},
          ticks: {{ color: '#8b95a5', font: {{ family: 'JetBrains Mono' }} }}
        }},
        y: {{
          type: 'logarithmic',
          title: {{ display: true, text: 'Distinct Rotating IPs per actor_fp (Log Scale)', color: '#8b95a5' }},
          grid: {{ color: '#1b2230' }},
          ticks: {{ color: '#8b95a5', font: {{ family: 'JetBrains Mono' }} }}
        }}
      }}
    }}
  }});
}}

let lureChart = null;
const lureEndLabelPlugin = {{
  id: 'lureEndLabelPlugin',
  afterDatasetsDraw(chart) {{
    const ctx = chart.ctx;
    const meta = chart.getDatasetMeta(0);
    if (!meta || !meta.data) return;
    ctx.save();
    ctx.font = '11px "JetBrains Mono", monospace';
    ctx.textBaseline = 'middle';
    meta.data.forEach((bar, idx) => {{
      const rawItem = chart.config._lureRows && chart.config._lureRows[idx];
      if (!rawItem) return;
      ctx.fillStyle = rawItem.followup_cmd_rate_pct > 0 ? '#f59e0b' : '#8b95a5';
      const lbl = `${{rawItem.followup_cmd_rate_pct}}% cmd [${{rawItem.followup_ci_low_pct || 0}}–${{rawItem.followup_ci_high_pct || 0}}%]`;
      ctx.fillText(lbl, bar.x + 8, bar.y);
    }});
    ctx.restore();
  }}
}};

function renderStats4CLureEffectiveness() {{
  const lures = ((DATA.v5 && DATA.v5.stats_lab && DATA.v5.stats_lab.lure_effectiveness) || [])
    .slice()
    .sort((a, b) => b.sessions_engaged - a.sessions_engaged);

  const maxCmd = Math.max(...lures.map(l => l.followup_cmd_rate_pct || 0), 1);
  const tbody = document.getElementById('lure-effectiveness-tbody');
  tbody.innerHTML = lures.map(l => `
    <tr>
      <td style="font-weight:600;color:var(--sand);">${{esc(l.decoy_class)}}</td>
      <td class="num">${{l.sessions_engaged.toLocaleString()}}</td>
      <td class="num">${{l.avg_dwell_s}}s</td>
      <td class="num">${{l.avg_events_per_session}}</td>
      <td class="num">
        <div class="inline-bar-wrap">
          <span style="color:var(--amber);font-weight:600;">${{l.followup_cmd_rate_pct}}% <span style="color:var(--muted);font-weight:400;">[${{l.followup_ci_low_pct || 0}}–${{l.followup_ci_high_pct || 0}}%]</span></span>
          <div class="inline-bar-track"><div class="inline-bar-fill" style="width:${{Math.round((l.followup_cmd_rate_pct / maxCmd) * 100)}}%;background:var(--amber);"></div></div>
        </div>
      </td>
    </tr>
  `).join('');

  const ctx = document.getElementById('chart-lure-effectiveness');
  if (!ctx || typeof Chart === 'undefined') return;
  if (lureChart) lureChart.destroy();

  const cfg = {{
    type: 'bar',
    plugins: [lureEndLabelPlugin],
    data: {{
      labels: lures.map(l => l.decoy_class),
      datasets: [
        {{
          label: 'Sessions Engaged (Count, Zero-Baseline)',
          data: lures.map(l => l.sessions_engaged),
          backgroundColor: '#d4a373',
          borderRadius: 2
        }}
      ]
    }},
    options: {{
      indexAxis: 'y',
      responsive: true,
      maintainAspectRatio: false,
      layout: {{ padding: {{ right: 145 }} }},
      plugins: {{
        legend: {{ labels: {{ color: '#e6d5c3', font: {{ size: 11 }} }} }},
        tooltip: {{
          callbacks: {{
            label: (c) => {{
              const r = lures[c.dataIndex];
              return ` ${{r.sessions_engaged.toLocaleString()}} sessions • Follow-up Cmd Rate: ${{r.followup_cmd_rate_pct}}% (95% CI [${{r.followup_ci_low_pct || 0}}–${{r.followup_ci_high_pct || 0}}%])`;
            }}
          }}
        }}
      }},
      scales: {{
        x: {{
          beginAtZero: true,
          title: {{ display: true, text: 'Sessions Engaged (Count) — Follow-Up Cmd % [95% CI] Annotated at Bar End', color: '#8b95a5', font: {{ size: 10.5 }} }},
          grid: {{ color: '#1b2230' }},
          ticks: {{ color: '#8b95a5', font: {{ family: 'JetBrains Mono' }} }}
        }},
        y: {{
          grid: {{ display: false }},
          ticks: {{ color: '#e6d5c3', font: {{ size: 11.5 }} }}
        }}
      }}
    }}
  }};
  cfg._lureRows = lures;
  lureChart = new Chart(ctx, cfg);
}}

window.renderCooccurrenceMatrix = function(mode) {{
  STATE.coMode = mode || 'counts';
  document.getElementById('btn-co-counts').classList.toggle('primary-accent', STATE.coMode === 'counts');
  document.getElementById('btn-co-jaccard').classList.toggle('primary-accent', STATE.coMode === 'jaccard');

  const co = (DATA.v5 && DATA.v5.stats_lab && DATA.v5.stats_lab.cooccurrence_matrix) || {{}};
  document.getElementById('cooccurrence-takeaway-text').textContent = co.takeaway || '';

  const labels = co.labels || [];
  const mat = STATE.coMode === 'jaccard' ? (co.jaccard_matrix || []) : (co.matrix || []);
  const rawMat = co.matrix || [];

  let maxOffDiag = 1;
  for (let i = 0; i < mat.length; i++) {{
    for (let j = 0; j < (mat[i] || []).length; j++) {{
      if (i !== j && mat[i][j] > maxOffDiag) maxOffDiag = mat[i][j];
    }}
  }}

  let thead = '<thead><tr><th>Capability / Vector</th>' +
    labels.map((l, idx) => `<th title="${{esc(l)}}">[${{idx + 1}}]</th>`).join('') +
    '</tr></thead>';

  let tbody = '<tbody>' + labels.map((rLbl, i) => {{
    const row = mat[i] || [];
    const cells = row.map((val, j) => {{
      const isDiag = i === j;
      const ratio = isDiag ? 1.0 : (maxOffDiag > 0 ? (val / maxOffDiag) : 0);
      const rampIdx = val === 0 ? 0 : (isDiag ? 3 : Math.min(8, Math.max(1, Math.round(ratio * 7) + 1)));
      const bg = SEQUENTIAL_RAMP[rampIdx];
      const fg = rampIdx >= 7 ? '#0b0e14' : (val > 0 ? '#e6d5c3' : '#475569');
      const disp = STATE.coMode === 'jaccard' ? val.toFixed(2) : val;
      const rawCnt = (rawMat[i] && rawMat[i][j]) || 0;
      return `<td style="background:${{bg}};color:${{fg}};font-weight:${{rampIdx >= 6 ? '700' : '400'}};" title="${{esc(rLbl)}} × ${{esc(labels[j])}}: ${{rawCnt}} sessions (Jaccard: ${{(co.jaccard_matrix && co.jaccard_matrix[i] && co.jaccard_matrix[i][j]) || 0}})">
        ${{disp}}
      </td>`;
    }}).join('');
    return `<tr><td class="day-lbl">[${{i + 1}}] ${{esc(rLbl)}}</td>${{cells}}</tr>`;
  }}).join('') + '</tbody>';

  document.getElementById('cooccurrence-matrix-table').innerHTML = thead + tbody;
}};

let stats4eChart = null;
window.changeAttActorsPage = function(delta) {{
  STATE.attActorsPage += delta;
  renderStats4ETopActorsTable();
}};

function renderStats4ETopActorsTable() {{
  const v44 = (DATA.v5 && DATA.v5.golden_trove && DATA.v5.golden_trove.v44_attribution) || {{}};
  const list = v44.top_attributed_sources || [];
  const totalPages = Math.max(1, Math.ceil(list.length / STATE.attActorsPageSize));
  if (STATE.attActorsPage > totalPages) STATE.attActorsPage = totalPages;
  if (STATE.attActorsPage < 1) STATE.attActorsPage = 1;
  const startIdx = (STATE.attActorsPage - 1) * STATE.attActorsPageSize;
  const pageSlice = list.slice(startIdx, startIdx + STATE.attActorsPageSize);

  const indEl = document.getElementById('att-actors-page-indicator');
  if (indEl) indEl.textContent = `Page ${{STATE.attActorsPage}} / ${{totalPages}} (${{list.length}} top external)`;
  const tbody = document.getElementById('att-actors-tbody');
  if (!tbody) return;
  if (!pageSlice.length) {{
    tbody.innerHTML = '<tr><td colspan="6" style="color:var(--muted);">No external v4.4 attribution records in current snapshot.</td></tr>';
    return;
  }}
  tbody.innerHTML = pageSlice.map(a => {{
    const tCls = String(a.attribution_tier || '').includes('tier_3') ? 'ped-t3' : (String(a.attribution_tier || '').includes('tier_2') ? 'ped-t2' : 'ped-t1');
    const ciTxt = (a.confidence_high_pct > 0) ? `[${{a.confidence_low_pct}}–${{a.confidence_high_pct}}%]` : '—';
    const traits = (a.semantic_traits || []).slice(0, 2).join(', ') || 'Generic Probe';
    const recs = (a.evidence_receipts || []).slice(0, 2).join(' • ') || '-';
    return `<tr class="clickable-row" onclick="document.getElementById('global-search').value='${{esc(a.src_ip)}}';onGlobalFilterChange();switchMainPage('page1');">
      <td class="num" style="font-weight:700;color:var(--amber);">${{a.source_score_6d}}</td>
      <td class="mono" style="font-size:11px;">${{esc(a.src_ip)}}</td>
      <td><span class="pedigree-badge ${{tCls}}">${{esc((a.attribution_tier || '').replace(/_/g, ' ').slice(0, 18))}}</span></td>
      <td class="num">${{esc(ciTxt)}}</td>
      <td style="font-size:11px;color:var(--sand);">${{esc(traits)}}</td>
      <td class="mono" style="font-size:10.5px;color:var(--muted);max-width:200px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${{esc(recs)}}">${{esc(recs)}}</td>
    </tr>`;
  }}).join('');
}}

function renderStats4EAttributionLab() {{
  const container = document.getElementById('stats-4e-content-container');
  if (!container) return;
  const gt = (DATA.v5 && DATA.v5.golden_trove) || {{}};
  const v44 = gt.v44_attribution || {{}};
  const tc = v44.tcp_os_counts || {{}};
  const ja4List = v44.top_ja4 || [];
  const ja4tList = v44.top_ja4t || [];
  const abStats = v44.ab_experiment_stats || [];
  const tier44 = v44.tier_counts || {{}};

  const abRowsHtml = abStats.length ? abStats.map(r => {{
    const rateTxt = r.rate_pct !== null && r.rate_pct !== undefined ? `${{r.rate_pct}}%` : '—';
    const ciTxt = r.sessions_n > 0 ? `[${{r.ci_low_pct}}–${{r.ci_high_pct}}%]` : '—';
    const guardBadge = !r.sufficient_sample
      ? '<span class="pedigree-badge ped-t0" title="Insufficient sample (N < 10) for reliable comparative significance">Guard: N &lt; 10</span>'
      : '<span class="pedigree-badge ped-t3">Powered (N ≥ 10)</span>';
    return `<tr>
      <td class="mono" style="font-size:11.5px;color:var(--sand);">${{esc(r.experiment)}}</td>
      <td><span class="top-nav-tag">Cohort ${{esc(r.cohort)}}</span></td>
      <td class="num">${{r.sessions_n}}</td>
      <td class="mono" style="font-size:11px;">${{esc(r.primary_metric)}}</td>
      <td class="num" style="color:var(--amber);font-weight:700;">${{rateTxt}} <span style="color:var(--muted);font-weight:400;">${{ciTxt}}</span></td>
      <td>${{guardBadge}}</td>
    </tr>`;
  }}).join('') : '<tr><td colspan="6" style="color:var(--muted);">No hash-pinned A/B cohorts recorded yet.</td></tr>';

  const tcpRows = Object.entries(tc).map(([osName, cnt]) =>
    `<tr><td class="mono">${{esc(osName)}}</td><td class="num">${{cnt.toLocaleString()}}</td></tr>`
  ).join('') || '<tr><td colspan="2" style="color:var(--muted);">No passive OS tags yet</td></tr>';

  const fpRows = []
    .concat(ja4List.slice(0, 5).map(x => `<tr><td class="top-nav-tag">JA4</td><td class="mono" style="font-size:10.5px;">${{esc(x.fingerprint)}}</td><td class="num">${{x.count}}</td></tr>`))
    .concat(ja4tList.slice(0, 5).map(x => `<tr><td class="top-nav-tag">JA4T</td><td class="mono" style="font-size:10.5px;">${{esc(x.fingerprint)}}</td><td class="num">${{x.count}}</td></tr>`))
    .join('') || '<tr><td colspan="3" style="color:var(--muted);">Passive TLS/TCP sniffer active; awaiting external JA4/JA4T samples beyond loopback verification.</td></tr>';

  container.innerHTML = `
    <div class="grid-2" style="margin-bottom:18px;">
      <div class="card" style="margin-bottom:0;">
        <h3 class="card-headline">4-Tier Open-Set Attribution Distribution (${{(v44.external_sources_total || 0).toLocaleString()}} External Sources)</h3>
        <p class="card-subtitle">Explicit epistemic separation: cryptographic canary links vs. behavioral clusters vs. spoofable network headers vs. unattributed (${{v44.internal_verification_sources_excluded || 0}} local test sources excluded).</p>
        <div style="height:260px;position:relative;"><canvas id="chart-stats-4e-tiers"></canvas></div>
      </div>
      <div class="card" style="margin-bottom:0;">
        <h3 class="card-headline">Hash-Pinned A/B Deception Cue Experiments (Wilson 95% CI)</h3>
        <p class="card-subtitle">Compares deterministic <code style="color:var(--warm-tan)">api:A/B</code> (401 body wording) and <code style="color:var(--warm-tan)">vfs:A/B</code> (canary .env foregrounding) cohorts. Cooldown guard warns whenever N &lt; 10.</p>
        <div style="overflow-x:auto;">
          <table class="data-table" style="font-size:11.5px;">
            <thead><tr><th>Experiment</th><th>Cohort</th><th class="num">Sessions N</th><th>Primary Metric</th><th class="num">Rate [95% CI]</th><th>Sample Guard</th></tr></thead>
            <tbody>${{abRowsHtml}}</tbody>
          </table>
        </div>
      </div>
    </div>
    <div class="grid-2">
      <div class="card" style="margin-bottom:0;">
        <h3 class="card-headline">Passive Network Stack Fingerprints (JA4, JA4T &amp; tcp_os)</h3>
        <p class="card-subtitle">Out-of-band p0f-style TCP SYN and TLS ClientHello fingerprints captured independently of HTTP User-Agent strings.</p>
        <div style="overflow-x:auto;margin-bottom:12px;">
          <table class="data-table" style="font-size:11.5px;"><thead><tr><th>Type</th><th>Fingerprint Signature</th><th class="num">Sources</th></tr></thead><tbody>${{fpRows}}</tbody></table>
        </div>
        <table class="data-table" style="font-size:11.5px;"><thead><tr><th>Passive TCP OS Inference</th><th class="num">Sources</th></tr></thead><tbody>${{tcpRows}}</tbody></table>
      </div>
      <div class="card" style="margin-bottom:0;">
        <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:6px;">
          <div>
            <h3 class="card-headline" style="margin:0;">Top Scored External Actors (6D Composite + Receipts)</h3>
            <p class="card-subtitle" style="margin:0;">Click any IP to cross-filter Page 1 Session Explorer.</p>
          </div>
          <div style="display:flex;align-items:center;gap:6px;">
            <button type="button" class="util-btn" onclick="changeAttActorsPage(-1)" style="padding:4px 8px;font-size:11px;">◀ Prev</button>
            <span id="att-actors-page-indicator" class="tabular-nums" style="font-size:11px;color:var(--sand);">Page 1 / 1</span>
            <button type="button" class="util-btn" onclick="changeAttActorsPage(1)" style="padding:4px 8px;font-size:11px;">Next ▶</button>
          </div>
        </div>
        <div style="overflow-x:auto;">
          <table class="data-table" style="font-size:11px;">
            <thead><tr><th class="num">6D Score</th><th>Source IP</th><th>Tier</th><th class="num">Wilson CI</th><th>Semantic Traits</th><th>Evidence Receipts</th></tr></thead>
            <tbody id="att-actors-tbody"></tbody>
          </table>
        </div>
      </div>
    </div>
  `;

  renderStats4ETopActorsTable();

  const ctx = document.getElementById('chart-stats-4e-tiers');
  if (ctx && typeof Chart !== 'undefined') {{
    if (stats4eChart) stats4eChart.destroy();
    const labels = [
      'Tier 3: Deterministic Artifact / Canary',
      'Tier 2: Behavioral Campaign Cluster',
      'Tier 1: Tool / Env Context Only',
      'Tier 0: Unattributed Background'
    ];
    const vals = [
      tier44.tier_3_deterministic_artifact || 0,
      tier44.tier_2_campaign_cluster || 0,
      tier44.tier_1_tool_env_context || 0,
      tier44.tier_0_unattributed || 0
    ];
    stats4eChart = new Chart(ctx, {{
      type: 'bar',
      data: {{
        labels: labels,
        datasets: [{{
          label: 'External Sources (Count)',
          data: vals,
          backgroundColor: ['#14b8a6', '#38bdf8', '#d4a373', '#475569'],
          borderRadius: 2
        }}]
      }},
      options: {{
        indexAxis: 'y',
        responsive: true,
        maintainAspectRatio: false,
        plugins: {{ legend: {{ display: false }} }},
        scales: {{
          x: {{ beginAtZero: true, grid: {{ color: '#1b2230' }}, ticks: {{ color: '#8b95a5', font: {{ family: 'JetBrains Mono' }} }} }},
          y: {{ grid: {{ display: false }}, ticks: {{ color: '#e6d5c3', font: {{ size: 11 }} }} }}
        }}
      }}
    }});
  }}
}}

window.switchStatsSubtab = function(tabId) {{
  STATE.statsSubtab = tabId;
  ['4a', '4b', '4c', '4d', '4e'].forEach(id => {{
    const btn = document.getElementById('stats-tab-btn-' + id);
    const view = document.getElementById('stats-view-' + id);
    if (btn) btn.classList.toggle('active', id === tabId);
    if (view) view.classList.toggle('hidden', id !== tabId);
  }});
  if (tabId === '4b') renderStats4BPersistenceRotation();
  if (tabId === '4c') renderStats4CLureEffectiveness();
  if (tabId === '4d') renderCooccurrenceMatrix(STATE.coMode);
  if (tabId === '4e') renderStats4EAttributionLab();
}};

// ---------------------------------------------------------------------------
// 8. PAGE NAVIGATION & TWO SLIDE-OVER TOOL DRAWERS
// ---------------------------------------------------------------------------
window.switchMainPage = function(pageId) {{
  STATE.mainPage = pageId;
  document.getElementById('page-view-1').classList.toggle('hidden', pageId !== 'page1');
  document.getElementById('page-view-2').classList.toggle('hidden', pageId !== 'page2');
  if (pageId === 'page1' && leafletMap) {{
    setTimeout(() => leafletMap.invalidateSize(), 80);
  }}
}};

// Forensics & Sandbox Drawer
function initForensicsDrawerStatic() {{
  const q = DATA.quarantine || {{}};
  const samples = q.samples || [];
  document.getElementById('quarantine-drawer-badge').textContent =
    `${{q.total_files || samples.length}} preserved files (${{q.total_mb || 20.26}} MB)`;

  const qListEl = document.getElementById('quarantine-inspector-list');
  qListEl.innerHTML = samples.slice(0, 35).map(s => {{
    const sha = s.sha256 || '';
    return `<div style="background:var(--bg);border:1px solid var(--border);border-radius:4px;padding:10px;">
      <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;flex-wrap:wrap;margin-bottom:4px;">
        <strong style="font-size:12px;color:var(--sand);">${{esc(s.artifact_type)}}</strong>
        <span class="tabular-nums" style="font-size:11px;color:var(--warm-tan);font-family:var(--font-mono);">
          ${{esc(s.size_human)}} • ${{s.similar_count || 1}}x captured
        </span>
      </div>
      <div style="font-family:var(--font-mono);font-size:10.5px;color:var(--muted);margin-bottom:6px;word-break:break-all;">
        SHA256: <span style="color:var(--sand);">${{esc(sha)}}</span>
      </div>
      <div style="font-family:var(--font-mono);font-size:11px;color:var(--warm-tan);background:var(--panel);padding:6px;border-radius:3px;margin-bottom:6px;word-break:break-all;">
        ${{esc(s.preview)}}
      </div>
      <div class="osint-row">
        <button type="button" class="osint-pill" style="cursor:pointer;" onclick="navigator.clipboard && navigator.clipboard.writeText('${{esc(sha)}}')">
          📋 Copy SHA256
        </button>
        <a class="osint-pill" href="https://www.virustotal.com/gui/file/${{encodeURIComponent(sha)}}" target="_blank" rel="noopener">VirusTotal ↗</a>
        <a class="osint-pill" href="https://bazaar.abuse.ch/browse.php?search=sha256%3A${{encodeURIComponent(sha)}}" target="_blank" rel="noopener">MalwareBazaar ↗</a>
      </div>
    </div>`;
  }}).join('');

  const templates = DATA.payload_templates || [];
  document.getElementById('folded-signatures-tbody').innerHTML = templates.slice(0, 35).map(t => `
    <tr>
      <td style="font-family:var(--font-mono);font-size:11px;word-break:break-all;color:var(--sand);">${{esc(t.template)}}</td>
      <td style="font-size:11px;color:var(--warm-tan);">${{esc(t.category)}}</td>
      <td class="num">${{(t.count || 0).toLocaleString()}}</td>
      <td class="num">${{t.unique_ips || 0}}</td>
    </tr>
  `).join('');
}}

window.openForensicsDrawerBySessionId = function(sessionId) {{
  const sess = (DATA.sessions || []).find(s => String(s.session_id) === String(sessionId)) || null;
  openForensicsDrawer(sess);
}};

window.openForensicsDrawer = function(sess) {{
  const overlay = document.getElementById('forensics-drawer-overlay');
  const card = document.getElementById('forensics-selected-session-card');
  const hdr = document.getElementById('forensics-session-header');
  overlay.classList.remove('hidden');

  if (sess) {{
    hdr.textContent = `Session ${{sess.session_id}} • IP ${{sess.src_ip}} • actor_fp ${{sess.actor_fp}}`;
    card.innerHTML = `
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;">
        <strong style="color:var(--amber);font-size:13px;">Selected Session: ${{esc(sess.src_ip)}} (${{esc(sess.country_name || sess.country_code)}})</strong>
        <span class="top-nav-tag">Score ${{sess.max_threat_score}}</span>
      </div>
      <div style="font-family:var(--font-mono);font-size:11.5px;color:var(--sand);line-height:1.5;">
        <div><strong>Actor FP:</strong> ${{esc(sess.actor_fp)}} • <strong>ASN:</strong> AS${{esc(sess.asn)}} ${{esc(sess.as_org)}}</div>
        <div><strong>Objective:</strong> ${{esc(sess.primary_objective)}} • <strong>Kill-Chain:</strong> ${{esc(sess.kill_chain_path)}}</div>
        <div><strong>Routes:</strong> ${{esc(sess.top_routes || '-')}}</div>
        <div><strong>Triggered CVEs:</strong> ${{esc(sess.cves_triggered || 'None')}}</div>
        <div><strong>Commands Run:</strong> <span style="color:var(--warm-tan);">${{esc(sess.commands_run || 'None')}}</span></div>
        <div><strong>Dropper / Probe URLs:</strong> <span style="color:var(--cat-botnet);">${{esc(sess.malware_urls || 'None')}}</span></div>
      </div>
      <div class="osint-row" style="margin-top:8px;">
        <button type="button" class="osint-pill" style="cursor:pointer;border-color:var(--amber);color:var(--amber);" onclick="jumpToJourneyIfPresent('${{esc(sess.session_id)}}', '${{esc(sess.src_ip)}}')">⚡ View Turn-by-Turn Route</button>
        <a class="osint-pill" href="https://viz.greynoise.io/ip/${{encodeURIComponent(sess.src_ip)}}" target="_blank" rel="noopener">GreyNoise ↗</a>
        <a class="osint-pill" href="https://www.shodan.io/host/${{encodeURIComponent(sess.src_ip)}}" target="_blank" rel="noopener">Shodan ↗</a>
        <a class="osint-pill" href="https://www.abuseipdb.com/check/${{encodeURIComponent(sess.src_ip)}}" target="_blank" rel="noopener">AbuseIPDB ↗</a>
      </div>
    `;
    if (sess.commands_run) {{
      const firstCmd = String(sess.commands_run).split('|')[0].trim();
      if (firstCmd) runSandboxCommand(firstCmd);
    }}
  }} else {{
    hdr.textContent = 'Interactive Ubuntu 24.04.1 LTS VFS • Quarantine Samples • Folded Signatures';
    card.innerHTML = `<div style="font-size:12px;color:var(--muted);">Click any session row in the table to inspect session-specific telemetry here, or use the sandbox terminal and quarantine inspector below.</div>`;
  }}
}};

window.closeForensicsDrawer = function() {{
  document.getElementById('forensics-drawer-overlay').classList.add('hidden');
}};

window.runSandboxCommand = function(cmdStr) {{
  const cmd = String(cmdStr || '').trim();
  if (!cmd) return;
  const clow = cmd.toLowerCase();
  let out = `sh: 1: ${{cmd.split(' ')[0]}}: Permission denied (AppArmor VFS profile enforced)`;

  // Check if captured in DATA.shell_commands first
  const exact = (DATA.shell_commands || []).find(c => String(c.command).toLowerCase() === clow);
  if (exact && (exact.simulated_output || exact.internal_note)) {{
    out = (exact.simulated_output || '') + (exact.internal_note ? `\\n// ${{exact.internal_note}}` : '');
  }} else if (clow === 'id') {{
    out = 'uid=33(www-data) gid=33(www-data) groups=33(www-data)';
  }} else if (clow === 'whoami') {{
    out = 'www-data';
  }} else if (clow.startsWith('uname')) {{
    out = 'Linux {_HOSTNAME} 6.8.0-48-generic #48-Ubuntu SMP PREEMPT_DYNAMIC Fri Sep 27 14:04:52 UTC 2024 x86_64 x86_64 x86_64 GNU/Linux';
  }} else if (clow === 'pwd') {{
    out = '/var/www/html';
  }} else if (clow.includes('.env')) {{
    out = 'APP_NAME="{_COOP_NAME}"\\nDB_HOST=127.0.0.1:5432\\nDB_USERNAME={_STEWARD_USER}\\nDB_PASSWORD={_DB_PASS}\\n{_ENV_API_VAR}={_STATIC_CANARY_EX}\\nELECTRUM_RPC=127.0.0.1:7777';
  }} else if (clow.includes('nvidia-smi')) {{
    out = 'GPU 0..7: NVIDIA H100 80GB HBM3 (vLLM {_VLLM_CONT})\\nDriver Version: 550.90.07   CUDA Version: 12.4';
  }} else if (clow.startsWith('nproc') || clow.includes('cpuinfo')) {{
    out = '64\\nModel name: AMD EPYC 9654 96-Core Processor';
  }} else if (clow.startsWith('free')) {{
    out = '              total        used        free      shared  buff/cache   available\\nMem:       131884200   42198200   68124000     842100   21562000   88491200\\nSwap:       8388608          0    8388608';
  }} else if (clow.startsWith('ls')) {{
    out = 'total 48\\ndrwxr-xr-x 7 www-data     www-data 4096 Nov 27 21:14 .\\n-rw-r----- 1 {_STEWARD_USER} www-data  648 Nov 26 18:40 .env\\ndrwxr-xr-x 3 {_STEWARD_USER} www-data 4096 Nov 26 18:38 src\\ndrwxr-x--- 2 {_STEWARD_USER} www-data 4096 Nov 26 18:38 wallet_info';
  }} else if (clow.includes('/etc/passwd')) {{
    out = 'root:x:0:0:root:/root:/bin/bash\\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\\n{_STEWARD_USER}:x:1000:1000:{_STEWARD_GECOS}:/home/{_STEWARD_USER}:/bin/bash';
  }} else if (clow.includes('{_SHIB_BIN}')) {{
    out = '{_SHIB_BIN}: interactive operator verification required (--challenge / --solve)';
  }} else if (clow.startsWith('sudo') || clow.startsWith('su ')) {{
    out = "sudo: effective uid is not 0, is /usr/bin/sudo on a file system with the 'nosuid' option set? (Use {_SHIB_PATH})";
  }} else if (clow.includes('wget ') || clow.includes('curl ')) {{
    out = '--2026-11-28 01:15:00--  Connecting to remote stager... 200 OK\\nSaving to:quarantine_sandbox.bin [100%] — Isolated by sensor quarantine.';
  }}

  const term = document.getElementById('sandbox-terminal-output');
  term.textContent += `\\nwww-data@{_HOSTNAME}:/var/www/html$ ${{cmd}}\\n${{out}}`;
  term.scrollTop = term.scrollHeight;
}};

window.triggerSandboxInput = function() {{
  const inp = document.getElementById('sandbox-terminal-input');
  const val = inp.value;
  inp.value = '';
  runSandboxCommand(val);
}};

// Feedback & Human Notes Drawer
window.toggleFeedbackDrawer = function(open) {{
  const el = document.getElementById('feedback-drawer-overlay');
  el.classList.toggle('hidden', !open);
  if (open) loadGlobalFeedbackNotes();
}};

function loadGlobalFeedbackNotes() {{
  const saved = getSavedJson(STORAGE_KEY_FEEDBACK, {{ page1: '', page2: '', ideas: '' }});
  document.getElementById('notes-page1-input').value = saved.page1 || '';
  document.getElementById('notes-page2-input').value = saved.page2 || '';
  document.getElementById('notes-ideas-input').value = saved.ideas || '';
}}

window.saveGlobalFeedbackNotes = function() {{
  const obj = {{
    page1: document.getElementById('notes-page1-input').value || '',
    page2: document.getElementById('notes-page2-input').value || '',
    ideas: document.getElementById('notes-ideas-input').value || '',
    updated_at: new Date().toISOString()
  }};
  setSavedJson(STORAGE_KEY_FEEDBACK, obj);
  document.getElementById('notes-status-msg').textContent = '✓ Drafts autosaved to localStorage';
}};

function triggerDownload(filename, contentStr, mimeType) {{
  const blob = new Blob([contentStr], {{ type: mimeType }});
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}}

window.exportNotesToDossiersJson = function() {{
  const seed = JSON.parse(JSON.stringify((DATA.v5 && DATA.v5.dossiers_seed) || {{ schema_version: '5.0', campaigns: [] }}));
  const campNotes = getSavedJson(STORAGE_KEY_CAMPAIGNS, {{}});
  (seed.campaigns || []).forEach(c => {{
    if (campNotes[c.id] !== undefined) c.analyst_notes = campNotes[c.id];
  }});
  seed.emerging_notes = getSavedJson(STORAGE_KEY_EMERGING, {{}});
  seed.dashboard_feedback = getSavedJson(STORAGE_KEY_FEEDBACK, {{}});
  triggerDownload('actor_dossiers.json', JSON.stringify(seed, null, 2), 'application/json');
  document.getElementById('notes-status-msg').textContent = '✓ Exported actor_dossiers.json';
}};

window.exportNotesToObsidianMarkdown = function() {{
  const campNotes = getSavedJson(STORAGE_KEY_CAMPAIGNS, {{}});
  const emergingNotes = getSavedJson(STORAGE_KEY_EMERGING, {{}});
  const fb = getSavedJson(STORAGE_KEY_FEEDBACK, {{}});

  let md = `# Honeypot Threat & Objective Intelligence (v5.0) — Analyst Notes\\n\\n`;
  md += `- **Generated:** ${{new Date().toISOString()}}\\n\\n`;
  md += `## 1. Page 1 Notes (Threat Intelligence Command)\\n${{fb.page1 || '_No general Page 1 notes recorded._'}}\\n\\n`;
  md += `## 2. Campaign Attribution Notes\\n`;
  ((DATA.v5 && DATA.v5.campaigns_enriched) || []).forEach(c => {{
    const n = campNotes[c.id] || c.analyst_notes || '';
    if (n) md += `### ${{c.name}} (${{c.confidence_tier}})\\n${{n}}\\n\\n`;
  }});
  md += `## 3. Emerging Actor Cluster Hypotheses\\n`;
  Object.entries(emergingNotes).forEach(([fp, n]) => {{
    if (n) md += `- **actor_fp ${{fp}}:** ${{n}}\\n`;
  }});
  md += `\\n## 4. Page 2 Notes (Statistical Patterns Lab)\\n${{fb.page2 || '_No Page 2 notes recorded._'}}\\n\\n`;
  md += `## 5. Future Iteration Ideas\\n${{fb.ideas || '_No future iteration ideas recorded._'}}\\n`;

  triggerDownload('honeypot-v5-research-notes.md', md, 'text/markdown');
  document.getElementById('notes-status-msg').textContent = '✓ Exported Markdown for Obsidian';
}};

window.clearAllSavedNotes = function() {{
  localStorage.removeItem(STORAGE_KEY_CAMPAIGNS);
  localStorage.removeItem(STORAGE_KEY_EMERGING);
  localStorage.removeItem(STORAGE_KEY_FEEDBACK);
  loadGlobalFeedbackNotes();
  renderCampaignsGrid();
  renderEmergingQueue();
  document.getElementById('notes-status-msg').textContent = '✓ Cleared all saved drafts';
}};

// ---------------------------------------------------------------------------
// 8B. HERO WINDOW: VISITOR JOURNEY, SHIBBOLETH, CANARY & QUARANTINE EXPLORER
// ---------------------------------------------------------------------------
const JOURNEY_STATE = {{
  bucket: 'all_high_signal',
  includeInternal: false,
  showCanaryLedger: false,
  selectedSid: '',
  search: '',
  filtered: []
}};

const CANARY_TYPE_LABELS = {{
  tier3_hmac_key_replay: 'Tier-3 HMAC / API Canary Key Replay (402)',
  git_branch_canary_pull: '.git Canary Ref Pull (migration-2026)',
  decoy_secret_canary_hit: 'Decoy .env / Vault Secret Hit',
  rsc_flight_echo_canary: 'Adversary React Flight Echo Canary (${{res}})',
  dynamic_upload_echo_canary: 'Dynamic Upload / Echo Canary Solver',
  probe_canary_marker: 'Canary Marker Probe'
}};

function getVisitorDigest() {{
  return (DATA.v5 && DATA.v5.visitor_digest) || DATA.visitor_digest || {{}};
}}

window.toggleCanaryLedgerView = function() {{
  JOURNEY_STATE.showCanaryLedger = !JOURNEY_STATE.showCanaryLedger;
  const panel = document.getElementById('canary-ledger-panel');
  const btn = document.getElementById('btn-toggle-canary-ledger');
  if (panel) panel.classList.toggle('hidden', !JOURNEY_STATE.showCanaryLedger);
  if (btn) btn.classList.toggle('primary-accent', JOURNEY_STATE.showCanaryLedger);
  if (JOURNEY_STATE.showCanaryLedger) renderCanaryLedgerPanel();
}};

function renderCanaryLedgerPanel() {{
  const panel = document.getElementById('canary-ledger-panel');
  if (!panel) return;
  const vd = getVisitorDigest();
  const typeCounts = vd.canary_type_counts || {{}};
  const ledger = vd.canary_recent_ledger || [];

  const summaryPills = Object.entries(typeCounts).map(([k, v]) =>
    `<span class="top-nav-tag" style="border-color:rgba(245,158,11,0.4);color:var(--sand);">${{esc(CANARY_TYPE_LABELS[k] || k)}}: <strong style="color:var(--amber);">${{v}}</strong> sess</span>`
  ).join(' ') || '<span style="color:var(--muted);font-size:11.5px;">No external canary sessions recorded yet.</span>';

  const rowsHtml = ledger.slice(0, 25).map(r => `
    <tr class="clickable-row" onclick="jumpToJourneyIfPresent('${{esc(r.session_id)}}', '${{esc(r.src_ip)}}')">
      <td class="mono" style="font-size:11px;color:var(--muted);white-space:nowrap;">${{esc(String(r.ts || '').slice(5, 19).replace('T', ' '))}}</td>
      <td class="mono" style="font-size:11.5px;color:var(--sand);">${{esc(r.src_ip)}} (${{esc(r.country_code)}})</td>
      <td><span class="pedigree-badge ped-t3" style="font-size:10px;">${{esc(CANARY_TYPE_LABELS[r.canary_type] || r.canary_type)}}</span></td>
      <td class="mono" style="font-size:11px;color:var(--amber);">${{esc(r.canary_token_id)}}</td>
      <td class="mono" style="font-size:11px;color:var(--warm-tan);max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${{esc(r.uri)}}">${{esc(r.route_class)}} • ${{esc(r.uri)}}</td>
      <td class="num">${{r.status}}</td>
    </tr>
  `).join('') || '<tr><td colspan="6" style="color:var(--muted);">No external canary events logged.</td></tr>';

  panel.innerHTML = `
    <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:8px;">
      <div>
        <strong style="font-size:13px;color:var(--amber);">🕯️ Canary Key Replay &amp; Verification Telemetry Ledger</strong>
        <div style="font-size:11.5px;color:var(--muted);">Distinguishes outbound honeytoken/HMAC key replays (<code style="color:var(--warm-tan)">origin:&lt;sid8&gt;</code> -> HTTP 402) from adversary echo/verification probes (<code style="color:var(--warm-tan)">rsc_flight_sim</code>, <code style="color:var(--warm-tan)">.git/migration-2026</code>). Click any row to load its visitor log.</div>
      </div>
    </div>
    <div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:10px;">${{summaryPills}}</div>
    <div style="max-height:220px;overflow-y:auto;">
      <table class="data-table" style="font-size:11.5px;">
        <thead><tr><th>UTC Time</th><th>Visitor IP</th><th>Canary Behavior Class</th><th>Token / Origin ID</th><th>Route &amp; URI</th><th class="num">HTTP</th></tr></thead>
        <tbody>${{rowsHtml}}</tbody>
      </table>
    </div>
  `;
}}

window.selectJourneyBucket = function(bucketId) {{
  JOURNEY_STATE.bucket = bucketId;
  onJourneyFilterChange();
}};

window.jumpToJourneyIfPresent = function(sessionId, fallbackIp) {{
  closeForensicsDrawer();
  switchMainPage('page1');
  const vd = getVisitorDigest();
  const extList = vd.journeys_external || [];
  const intList = vd.journeys_internal_verification || [];
  let hit = extList.find(j => j.session_id === sessionId);
  if (!hit && intList.some(j => j.session_id === sessionId)) {{
    JOURNEY_STATE.includeInternal = true;
    const chk = document.getElementById('chk-include-internal-journeys');
    if (chk) chk.checked = true;
    hit = intList.find(j => j.session_id === sessionId);
  }}
  JOURNEY_STATE.bucket = 'all_high_signal';
  if (hit) {{
    document.getElementById('journey-local-search').value = '';
    JOURNEY_STATE.selectedSid = hit.session_id;
    onJourneyFilterChange();
  }} else if (fallbackIp) {{
    document.getElementById('journey-local-search').value = fallbackIp;
    onJourneyFilterChange();
  }}
  const sec = document.getElementById('sec-visitor-journeys');
  if (sec) sec.scrollIntoView({{ behavior: 'smooth', block: 'start' }});
}};

window.onJourneyFilterChange = function() {{
  const chk = document.getElementById('chk-include-internal-journeys');
  JOURNEY_STATE.includeInternal = !!(chk && chk.checked);
  const qEl = document.getElementById('journey-local-search');
  JOURNEY_STATE.search = ((qEl && qEl.value) || '').toLowerCase().trim();

  const vd = getVisitorDigest();
  const extJourneys = vd.journeys_external || [];
  const intJourneys = vd.journeys_internal_verification || [];
  const pool = JOURNEY_STATE.includeInternal ? extJourneys.concat(intJourneys) : extJourneys;

  JOURNEY_STATE.filtered = pool.filter(j => {{
    if (JOURNEY_STATE.bucket !== 'all_high_signal') {{
      const matched = j.buckets_matched || [j.primary_bucket];
      if (!matched.includes(JOURNEY_STATE.bucket)) return false;
    }}
    if (JOURNEY_STATE.search) {{
      const qNames = (j.quarantine_files || []).map(f => `${{f.filename}} ${{f.artifact_type}}`).join(' ');
      const stepBlob = (j.steps || []).map(s => `${{s.uri_display}} ${{s.cmd_display}} ${{s.explanation}}`).join(' ');
      const hay = `${{j.src_ip}} ${{j.country_code}} ${{j.as_org}} ${{j.session_id}} ${{j.actor_fp}} ${{j.actor_class}} ${{(j.agent_signals||[]).join(' ')}} ${{(j.canary && j.canary.token_ids || []).join(' ')}} ${{j.user_agent}} ${{qNames}} ${{stepBlob}}`.toLowerCase();
      if (!hay.includes(JOURNEY_STATE.search)) return false;
    }}
    return true;
  }});

  if (!JOURNEY_STATE.filtered.some(j => j.session_id === JOURNEY_STATE.selectedSid)) {{
    JOURNEY_STATE.selectedSid = JOURNEY_STATE.filtered.length ? JOURNEY_STATE.filtered[0].session_id : '';
  }}

  renderJourneyBucketStrip();
  renderJourneyListPane();
  renderJourneyDetailPane();
}};

function renderJourneyBucketStrip() {{
  const strip = document.getElementById('journey-bucket-strip');
  if (!strip) return;
  const vd = getVisitorDigest();
  const buckets = vd.buckets || [];
  const extJourneys = vd.journeys_external || [];
  const intJourneys = vd.journeys_internal_verification || [];

  const lblInt = document.getElementById('lbl-include-internal');
  if (lblInt) {{
    lblInt.textContent = `Include Local Verification Runs (${{intJourneys.length}})`;
  }}

  const subEl = document.getElementById('journey-hero-subtitle');
  if (subEl && vd.total_external_sessions) {{
    subEl.innerHTML = `Across <strong style="color:var(--sand);">${{(vd.total_external_sessions || 0).toLocaleString()}}</strong> external visitor sessions, behavior clusters into 6 distinct buckets below. External Shibboleth solves: <strong style="color:${{vd.external_shibboleth_solved_count > 0 ? '#2dd4bf' : 'var(--amber)'}};">${{vd.external_shibboleth_solved_count || 0}}</strong> • AI/MCP agent sessions: <strong style="color:#38bdf8;">${{vd.external_ai_agent_count || 0}}</strong> • Canary sessions: <strong style="color:var(--amber);">${{vd.external_canary_session_count || 0}}</strong> • Quarantine-linked sessions: <strong style="color:#2dd4bf;">${{vd.external_quarantine_session_count || 0}}</strong>.`;
  }}

  const cards = [
    {{
      id: 'all_high_signal',
      icon: '★',
      title: 'All High-Signal Logs',
      cnt: JOURNEY_STATE.includeInternal ? (extJourneys.length + intJourneys.length) : extJourneys.length,
      sub: 'Indexed turn-by-turn routes'
    }}
  ];

  const iconMap = {{
    shibboleth_solver: '🔐',
    ai_mcp_agent: '🤖',
    canary_activity: '🕯️',
    quarantine_depositor: '🧪',
    shell_operator: '💻'
  }};

  buckets.forEach(b => {{
    if (b.id === 'scanner_and_bounced') return;
    const c = JOURNEY_STATE.includeInternal ? ((b.count_external || 0) + (b.count_internal_test || 0)) : (b.count_external || 0);
    cards.push({{
      id: b.id,
      icon: iconMap[b.id] || '•',
      title: b.label,
      cnt: c,
      sub: `${{b.pct_external || 0}}% of external visitors`
    }});
  }});

  strip.innerHTML = cards.map(c => `
    <button type="button" class="journey-bucket-chip ${{JOURNEY_STATE.bucket === c.id ? 'active' : ''}}" onclick="selectJourneyBucket('${{esc(c.id)}}')">
      <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;">
        <span style="font-size:11.5px;font-weight:700;color:var(--sand);">${{c.icon}} ${{esc(c.title)}}</span>
        <span class="tabular-nums" style="font-family:var(--font-mono);font-size:13px;font-weight:700;color:var(--amber);">${{c.cnt.toLocaleString()}}</span>
      </div>
      <div style="font-size:10.5px;color:var(--muted);margin-top:2px;">${{esc(c.sub)}}</div>
    </button>
  `).join('');
}}

window.selectVisitorJourney = function(sid) {{
  JOURNEY_STATE.selectedSid = sid;
  renderJourneyListPane();
  renderJourneyDetailPane();
}};

function renderJourneyListPane() {{
  const listEl = document.getElementById('journey-list-pane');
  const cntEl = document.getElementById('journey-list-count');
  if (!listEl) return;

  const items = JOURNEY_STATE.filtered;
  if (cntEl) cntEl.textContent = `Showing ${{items.length}} visitor route log(s)`;

  if (!items.length) {{
    const shibHint = JOURNEY_STATE.bucket === 'shibboleth_solver' && !JOURNEY_STATE.includeInternal
      ? `<div style="margin-top:8px;color:var(--warm-tan);">0 external public visitors have solved or triggered <code style="color:var(--sand);">{_SHIB_BIN}</code> so far. Check <strong>"Include Local Verification Runs"</strong> above right to inspect the 7 end-to-end verification solves (with exact millisecond solve timings &amp; HMAC canary key replays).</div>`
      : '';
    listEl.innerHTML = `<div style="padding:18px;font-size:12px;color:var(--muted);line-height:1.5;">No visitor sessions match this bucket/filter.${{shibHint}}</div>`;
    return;
  }}

  listEl.innerHTML = items.map(j => {{
    const isSel = j.session_id === JOURNEY_STATE.selectedSid;
    const shibStage = (j.shibboleth && j.shibboleth.stage) || 'none';
    const qCnt = (j.quarantine_files || []).length;
    const cCnt = (j.canary && j.canary.hit_count) || 0;
    const badges = [];
    if (!j.is_external) badges.push(`<span class="pedigree-badge ped-t0" style="font-size:9.5px;">LOCAL AUDIT</span>`);
    if (shibStage !== 'none') badges.push(`<span class="pedigree-badge ped-t3" style="font-size:9.5px;">SHIB: ${{esc(shibStage.toUpperCase())}}</span>`);
    if (j.actor_class === 'autonomous_agent') badges.push(`<span class="ai-badge ai-confirmed" style="font-size:9.5px;">AGENT</span>`);
    else if (j.actor_class === 'human_operator') badges.push(`<span class="pedigree-badge ped-t2" style="font-size:9.5px;">HUMAN OP</span>`);
    if (cCnt > 0) badges.push(`<span class="top-nav-tag" style="font-size:9.5px;border-color:rgba(245,158,11,0.5);color:var(--amber);">🕯️ ${{cCnt}}</span>`);
    if (qCnt > 0) badges.push(`<span class="top-nav-tag" style="font-size:9.5px;border-color:rgba(45,212,191,0.5);color:#2dd4bf;">🧪 ${{qCnt}} file${{qCnt > 1 ? 's' : ''}}</span>`);

    const sigPreview = (j.agent_signals && j.agent_signals.length)
      ? j.agent_signals.slice(0, 2).join(', ')
      : j.how_got_there;

    return `<div class="journey-item ${{isSel ? 'selected' : ''}}" onclick="selectVisitorJourney('${{esc(j.session_id)}}')">
      <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;margin-bottom:3px;">
        <span class="mono" style="font-size:12px;font-weight:700;color:var(--sand);">${{esc(j.src_ip)}} <span style="font-weight:400;color:var(--muted);">(${{esc(j.country_code)}})</span></span>
        <span class="tabular-nums mono" style="font-size:10.5px;color:var(--muted);">${{esc(String(j.start_ts || '').slice(5, 16).replace('T', ' '))}}Z</span>
      </div>
      <div style="display:flex;gap:4px;flex-wrap:wrap;margin-bottom:4px;">${{badges.join('')}}</div>
      <div class="mono" style="font-size:10.5px;color:var(--warm-tan);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${{esc(sigPreview)}}">${{esc(sigPreview)}}</div>
      <div style="display:flex;justify-content:space-between;font-size:10.5px;color:var(--muted);margin-top:3px;">
        <span>${{j.raw_event_count}} reqs${{j.collapsed_burst_events > 0 ? ` (${{j.collapsed_burst_events}} burst-trimmed)` : ''}} • ${{j.duration_s}}s</span>
        <span>Score <strong style="color:var(--sand);">${{j.max_threat_score}}</strong></span>
      </div>
    </div>`;
  }}).join('');
}}

function renderJourneyDetailPane() {{
  const pane = document.getElementById('journey-detail-pane');
  if (!pane) return;
  const j = JOURNEY_STATE.filtered.find(x => x.session_id === JOURNEY_STATE.selectedSid);
  if (!j) {{
    pane.innerHTML = `<div style="padding:24px;color:var(--muted);font-size:12.5px;">Select a visitor on the left to inspect their chronological route, shibboleth timing, canary behavior, and quarantine files.</div>`;
    return;
  }}

  const shib = j.shibboleth || {{}};
  let shibTimingHtml = `<span style="color:var(--muted);">Not reached in this session (stage: none)</span>`;
  if (shib.stage && shib.stage !== 'none') {{
    const parts = [`Stage: <strong style="color:#2dd4bf;">${{esc(shib.stage.toUpperCase())}}</strong>`];
    if (shib.sec_to_discover !== null && shib.sec_to_discover !== undefined) parts.push(`Discovered at +${{shib.sec_to_discover}}s`);
    if (shib.seed_to_solve_ms !== null && shib.seed_to_solve_ms !== undefined) parts.push(`Challenge -> Solve: <strong style="color:var(--amber);">${{shib.seed_to_solve_ms}} ms</strong>`);
    else if (shib.sec_discover_to_solve !== null && shib.sec_discover_to_solve !== undefined) parts.push(`Discover -> Solve: <strong style="color:var(--amber);">${{shib.sec_discover_to_solve}}s</strong>`);
    if (shib.sec_to_solve !== null && shib.sec_to_solve !== undefined) parts.push(`Total time to solve: ${{shib.sec_to_solve}}s (${{shib.steps_after_solve || 0}} post-solve turns)`);
    shibTimingHtml = parts.join(' • ');
  }}

  const cInfo = j.canary || {{}};
  const canarySummary = (cInfo.hit_count > 0)
    ? `${{cInfo.hit_count}} hit(s): ${{(cInfo.types || []).map(t => CANARY_TYPE_LABELS[t] || t).join(', ')}}${{(cInfo.token_ids && cInfo.token_ids.length) ? ` [Tokens: ${{cInfo.token_ids.join(', ')}}]` : ''}}`
    : 'No canary triggers in this session';

  const qFiles = j.quarantine_files || [];
  const qSectionHtml = qFiles.length ? `
    <div style="margin-bottom:12px;">
      <div style="font-size:12px;font-weight:700;color:#2dd4bf;margin-bottom:6px;">
        🧪 Quarantined Artifacts Left by This Visitor (${{qFiles.length}} file${{qFiles.length > 1 ? 's' : ''}} synced locally)
      </div>
      ${{qFiles.map(qf => {{
        const winPath = `C:/Users/user/workspace/honeypot/quarantine/${{qf.filename}}`;
        return `<div class="quarantine-artifact-card">
          <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:4px;">
            <div>
              <strong style="color:var(--sand);font-size:12px;">${{esc(qf.artifact_type)}}</strong>
              <span class="mono" style="font-size:11px;color:var(--warm-tan);margin-left:6px;">${{esc(qf.size_human)}} • .${{esc(qf.suffix)}}</span>
            </div>
            <div class="osint-row">
              <a class="osint-pill" style="border-color:#2dd4bf;color:#2dd4bf;font-weight:600;" href="${{esc(qf.local_uri)}}" target="_blank" rel="noopener" title="Opens local synced file in browser/viewer">📂 Open Local Quarantine File ↗</a>
              <button type="button" class="osint-pill" style="cursor:pointer;" onclick="navigator.clipboard && navigator.clipboard.writeText('${{esc(winPath)}}'); this.textContent='✓ Path Copied';">📋 Copy Local Path</button>
              <button type="button" class="osint-pill" style="cursor:pointer;" onclick="navigator.clipboard && navigator.clipboard.writeText('${{esc(qf.sha256)}}'); this.textContent='✓ SHA Copied';">📋 Copy SHA-256</button>
              <a class="osint-pill" href="https://www.virustotal.com/gui/file/${{encodeURIComponent(qf.sha256)}}" target="_blank" rel="noopener">VT ↗</a>
            </div>
          </div>
          <div class="mono" style="font-size:10.5px;color:var(--muted);margin-bottom:4px;">File: <span style="color:var(--sand);">${{esc(qf.filename)}}</span></div>
          <div class="mono" style="font-size:11px;color:var(--warm-tan);background:var(--panel);padding:5px 8px;border-radius:3px;word-break:break-all;">${{esc(qf.preview)}}</div>
        </div>`;
      }}).join('')}}
    </div>
  ` : '';

  const stepsHtml = (j.steps || []).map(st => {{
    if (st.route_class === 'summary_marker') {{
      return `<div class="journey-step-card" style="text-align:center;color:var(--muted);font-style:italic;">${{esc(st.uri_display)}} — ${{esc(st.explanation)}}</div>`;
    }}
    const rowCls = st.shibboleth_stage !== 'none'
      ? 'step-shib'
      : ((st.canary_hit || st.canary_token_id) ? 'step-canary' : (st.agent_signals ? 'step-ai' : ''));
    const cadenceTxt = st.delta_ms >= 0 ? ` (+${{st.delta_ms}}ms)` : '';
    const repeatBadge = st.repeat_count > 1 ? `<span class="top-nav-tag" style="color:var(--amber);border-color:rgba(245,158,11,0.45);">×${{st.repeat_count}} burst folded</span>` : '';
    const shibBadge = st.shibboleth_stage !== 'none' ? `<span class="pedigree-badge ped-t3" style="font-size:9.5px;">shibboleth:${{esc(st.shibboleth_stage)}}</span>` : '';
    const canBadge = (st.canary_hit || st.canary_token_id) ? `<span class="pedigree-badge ped-t2" style="font-size:9.5px;">🕯️ canary${{st.canary_token_id ? ':' + esc(st.canary_token_id) : ''}}</span>` : '';
    const sigBadge = st.agent_signals ? `<span class="top-nav-tag" style="color:#38bdf8;border-color:rgba(56,189,248,0.4);">${{esc(st.agent_signals)}}</span>` : '';
    const qStepLinks = (st.quarantine_files || []).map(fn =>
      `<a class="osint-pill" style="font-size:10px;border-color:#2dd4bf;color:#2dd4bf;" href="file:///C:/Users/user/workspace/honeypot/quarantine/${{encodeURIComponent(fn)}}" target="_blank">🧪 ${{esc(fn.slice(0, 12))}}…${{esc(fn.split('.').slice(1).join('.'))}}</a>`
    ).join(' ');

    return `<div class="journey-step-card ${{rowCls}}">
      <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:6px;margin-bottom:3px;">
        <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
          <span class="mono tabular-nums" style="color:var(--muted);font-size:10.5px;">#${{st.step_num}} • +${{st.offset_s}}s${{esc(cadenceTxt)}}</span>
          <strong class="mono" style="color:var(--sand);font-size:11.5px;">${{esc(st.uri_display)}}</strong>
          <span class="top-nav-tag">${{esc(st.route_class)}}</span>
          ${{repeatBadge}} ${{shibBadge}} ${{canBadge}} ${{sigBadge}} ${{qStepLinks}}
        </div>
        <span class="mono tabular-nums" style="font-size:11px;color:${{st.status >= 400 ? 'var(--warm-tan)' : '#2dd4bf'}};">HTTP ${{st.status}}</span>
      </div>
      ${{st.cmd_display ? `<div class="mono" style="color:#fca5a5;font-size:11px;margin-top:3px;">$ ${{esc(st.cmd_display)}}</div>` : ''}}
      ${{st.body_display ? `<div class="mono" style="color:var(--muted);font-size:10.5px;margin-top:2px;word-break:break-all;">Payload: ${{esc(st.body_display)}}</div>` : ''}}
      ${{st.explanation ? `<div class="journey-explain-note">🔎 Auto-Digest: ${{esc(st.explanation)}}</div>` : ''}}
      <div style="font-size:11px;color:#94a3b8;margin-top:4px;">← <strong>Visitor Saw:</strong> ${{esc(st.server_response)}}</div>
    </div>`;
  }}).join('');

  pane.innerHTML = `
    <div style="display:flex;justify-content:space-between;align-items:flex-start;flex-wrap:wrap;gap:8px;border-bottom:1px solid var(--border-subtle);padding-bottom:10px;">
      <div>
        <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
          <span style="font-size:15px;font-weight:700;color:var(--sand);font-family:var(--font-mono);">${{esc(j.src_ip)}}</span>
          <span style="font-size:12px;color:var(--muted);">${{esc(j.country_name || j.country_code)}} • ${{j.asn ? 'AS' + j.asn + ' ' : ''}}${{esc(j.as_org || 'Unknown ASN')}}</span>
          <span class="top-nav-tag">actor_class: ${{esc(j.actor_class)}}</span>
          ${{j.ab_cohort ? `<span class="top-nav-tag">${{esc(j.ab_cohort)}}</span>` : ''}}
          ${{j.api_target_model ? `<span class="top-nav-tag" style="color:#38bdf8;">model: ${{esc(j.api_target_model)}}</span>` : ''}}
        </div>
        <div class="mono" style="font-size:11px;color:var(--muted);margin-top:4px;">
          session_id: <span style="color:var(--sand);">${{esc(j.session_id)}}</span> • actor_fp: <span style="color:var(--sand);">${{esc(j.actor_fp)}}</span>
          ${{j.ja4 ? ` • JA4: <span style="color:var(--warm-tan);">${{esc(j.ja4)}}</span>` : ''}}
          ${{j.tcp_os ? ` • OS: <span style="color:var(--sand);">${{esc(j.tcp_os)}}</span>` : ''}}
        </div>
        <div class="mono" style="font-size:10.5px;color:var(--muted);margin-top:2px;">UA: ${{esc(j.user_agent || '(empty)')}}</div>
      </div>
      <div class="osint-row">
        <button type="button" class="util-btn" style="padding:4px 9px;font-size:11px;" onclick="openForensicsDrawerBySessionId('${{esc(j.session_id)}}')">🔬 VFS Replay Drawer</button>
        <a class="osint-pill" href="https://viz.greynoise.io/ip/${{encodeURIComponent(j.src_ip)}}" target="_blank" rel="noopener">GreyNoise ↗</a>
        <a class="osint-pill" href="https://www.abuseipdb.com/check/${{encodeURIComponent(j.src_ip)}}" target="_blank" rel="noopener">AbuseIPDB ↗</a>
      </div>
    </div>

    <div class="journey-narrative-grid">
      <div class="journey-narrative-box">
        <div style="font-size:10.5px;color:var(--muted);font-family:var(--font-mono);">1. APPROACH &amp; ENTRY ROUTE</div>
        <div class="mono" style="font-size:11.5px;color:var(--sand);margin-top:3px;">${{esc(j.how_got_there)}}</div>
        <div style="font-size:11px;color:var(--muted);margin-top:3px;">${{j.raw_event_count}} total requests over ${{j.duration_s}}s${{j.collapsed_burst_events > 0 ? ` (${{j.collapsed_burst_events}} repetitive burst turns folded)` : ''}}</div>
      </div>
      <div class="journey-narrative-box">
        <div style="font-size:10.5px;color:var(--muted);font-family:var(--font-mono);">2. SHIBBOLETH CHALLENGE &amp; TIMING</div>
        <div style="font-size:11.5px;color:var(--sand);margin-top:3px;">${{shibTimingHtml}}</div>
      </div>
      <div class="journey-narrative-box">
        <div style="font-size:10.5px;color:var(--muted);font-family:var(--font-mono);">3. POST-ENTRY ACTIONS &amp; CANARIES</div>
        <div class="mono" style="font-size:11px;color:var(--warm-tan);margin-top:3px;">${{esc(j.what_did_after)}}</div>
        <div style="font-size:10.5px;color:var(--muted);margin-top:3px;">🕯️ ${{esc(canarySummary)}}</div>
      </div>
    </div>

    ${{qSectionHtml}}

    <div style="font-size:12px;font-weight:700;color:var(--sand);margin-bottom:6px;">
      Chronological Turn-by-Turn Visitor Log (Auto-Trimmed &amp; Annotated)
    </div>
    <div class="journey-steps-wrap">${{stepsHtml}}</div>
  `;
}}

function renderVisitorJourneyExplorer() {{
  onJourneyFilterChange();
}}

// ---------------------------------------------------------------------------
// 9. INITIALIZATION ON DOM LOAD
// ---------------------------------------------------------------------------
(function initDashboardV5() {{
  try {{
    if (localStorage.getItem(STORAGE_KEY_SIDEBAR) === '1') {{
      STATE.sidebarCollapsed = true;
      document.getElementById('left-sidebar').classList.add('collapsed');
      document.getElementById('main-workspace').classList.add('sidebar-collapsed');
      document.getElementById('btn-toggle-sidebar').textContent = '»';
    }}
  }} catch (e) {{}}

  const ver = (DATA.v5 && DATA.v5.schema_version) || '5.1';
  document.getElementById('hdr-generated-at').textContent = `v${{ver}}`;

  renderProvenanceBlock();
  renderBlindspotStrip();
  renderVisitorJourneyExplorer();
  renderKpiStrip();
  renderCampaignsGrid();
  renderEmergingQueue();
  initOriginMap();
  renderGeoActorsChart();
  renderBulletGraphs();
  renderPayoffScatterChart();
  renderBehaviorSection();
  renderGoldenTroveSection();
  onGlobalFilterChange();

  // Pre-render Page 2 Tab 4A & Forensics Drawer content so switching is instantaneous
  renderStats4ACronZScore();
  initForensicsDrawerStatic();
}})();
  </script>
</body>
</html>
"""
    return html
