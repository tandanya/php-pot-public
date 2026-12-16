"""ui_v5_tokens.py - UI/UX Design Tokens & CSS for Honeypot Threat Lab V5.

Codifies the user's "Palantir Foundry x Warm Sand/Amber Threat Lab Matte" aesthetic,
strict <= 6 colorblind-safe categorical palette, monotonic sequential ramp,
and typography/data-ink rules.
"""

from typing import Dict, List

# -----------------------------------------------------------------------------
# 1. CATEGORICAL PALETTE (Strict <= 6 Colorblind-Safe Hues)
# -----------------------------------------------------------------------------
V5_PALETTE: Dict[str, str] = {
    "compute_cryptojack": "#f59e0b",  # Burnt Amber - cryptominer_deployment
    "botnet_ddos": "#e05252",         # Terracotta Coral - botnet_recruitment
    "cloud_ai_secrets": "#38bdf8",    # Sky Cyan - ai_agent_credential_theft, secret_harvest, ssrf_cloud_metadata, crypto_wallet_theft
    "code_exec_webshell": "#14b8a6",  # Teal - rce_shell, webshell_implant
    "enterprise_data": "#a78bfa",     # Muted Violet - db_exfiltration, account_takeover, source_code_theft
    "recon_baseline": "#94a3b8",      # Muted Slate-Sand - api_recon, mass_scan, benign_crawler
}

# -----------------------------------------------------------------------------
# 2. OBJECTIVE TO GROUP MAPPING (All 14 primary_objective strings -> 6 groups)
# -----------------------------------------------------------------------------
OBJ_TO_GROUP: Dict[str, str] = {
    "cryptominer_deployment": "compute_cryptojack",
    "botnet_recruitment": "botnet_ddos",
    "ai_agent_credential_theft": "cloud_ai_secrets",
    "secret_harvest": "cloud_ai_secrets",
    "ssrf_cloud_metadata": "cloud_ai_secrets",
    "crypto_wallet_theft": "cloud_ai_secrets",
    "rce_shell": "code_exec_webshell",
    "webshell_implant": "code_exec_webshell",
    "db_exfiltration": "enterprise_data",
    "account_takeover": "enterprise_data",
    "source_code_theft": "enterprise_data",
    "api_recon": "recon_baseline",
    "mass_scan": "recon_baseline",
    "benign_crawler": "recon_baseline",
}

# -----------------------------------------------------------------------------
# 3. SEQUENTIAL RAMP (Monotonic Dark-to-Warm-Amber Luminance Ramp, Zero Rainbow)
# -----------------------------------------------------------------------------
SEQUENTIAL_RAMP: List[str] = [
    "#11161f",  # Step 0: Panel background baseline
    "#1a2230",  # Step 1: Deep slate base
    "#283548",  # Step 2: Slate blue step
    "#3d4d65",  # Step 3: Context mid-tone
    "#627590",  # Step 4: Light slate grey
    "#8e7f72",  # Step 5: Muted sand-tan transition
    "#c69a68",  # Step 6: Warm ochre tan
    "#f59e0b",  # Step 7: Vivid Burnt Amber
    "#fde68a",  # Step 8: Pale warm highlight
]

# -----------------------------------------------------------------------------
# 4. STRUCTURAL ACCENT PALETTE (Warm Sand / Amber / Slate Foundations)
# -----------------------------------------------------------------------------
V5_STRUCTURAL: Dict[str, str] = {
    "bg": "#0b0e14",
    "panel": "#11161f",
    "panel_elev": "#161d29",
    "panel_popover": "#1e2638",
    "border": "#232c3b",
    "border_subtle": "#1b2230",
    "sand": "#e6d5c3",
    "warm_tan": "#d4a373",
    "amber": "#f59e0b",
    "terracotta": "#e07a5f",
    "muted": "#8b95a5",
    "context_grey": "#475569",
    "grid_grey": "#2d3748",
}

# -----------------------------------------------------------------------------
# 5. COMPLETE CSS MODULE (Data-Ink, Typography, Components)
# -----------------------------------------------------------------------------
V5_CSS: str = """/* Honeypot Threat Lab V5 - Palantir Foundry x Warm Sand/Amber Threat Lab Matte */
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600&display=swap');

:root {
  --bg: #0b0e14;
  --panel: #11161f;
  --panel-elev: #161d29;
  --panel-popover: #1e2638;
  --border: #232c3b;
  --border-subtle: #1b2230;
  
  /* Warm Sand / Amber / Terracotta Accents */
  --sand: #e6d5c3;
  --warm-tan: #d4a373;
  --amber: #f59e0b;
  --terracotta: #e07a5f;
  
  /* Context Grey Hierarchy */
  --muted: #8b95a5;
  --context-grey: #475569;
  --grid-grey: #2d3748;
  
  /* Categorical Telemetry Colors */
  --cat-cryptojack: #f59e0b;
  --cat-botnet: #e05252;
  --cat-secrets: #38bdf8;
  --cat-webshell: #14b8a6;
  --cat-enterprise: #a78bfa;
  --cat-recon: #94a3b8;
  
  /* Typography Families */
  --font-sans: 'Inter', -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  --font-mono: 'JetBrains Mono', ui-monospace, "SF Mono", Menlo, Consolas, monospace;
}

/* Global Reset & Base Canvas */
*, *::before, *::after {
  box-sizing: border-box;
}

body, html {
  margin: 0;
  padding: 0;
  background-color: var(--bg);
  color: var(--sand);
  font-family: var(--font-sans);
  font-size: 14px;
  line-height: 1.5;
  -webkit-font-smoothing: antialiased;
  -moz-osx-font-smoothing: grayscale;
}

/* Tabular Numerals Enforcement */
.tabular-nums, .num, .kpi-val, td.num, th.num, .bullet-val {
  font-family: var(--font-mono);
  font-variant-numeric: tabular-nums lining-nums;
}

/* Top Navigation Bar */
.top-nav {
  display: flex;
  align-items: center;
  justify-content: space-between;
  height: 52px;
  padding: 0 20px;
  background-color: var(--panel);
  border-bottom: 1px solid var(--border);
  position: sticky;
  top: 0;
  z-index: 100;
}

.top-nav-brand {
  display: flex;
  align-items: center;
  gap: 12px;
  font-weight: 600;
  font-size: 15px;
  color: var(--sand);
  letter-spacing: -0.01em;
}

.top-nav-tag {
  font-family: var(--font-mono);
  font-size: 11px;
  font-weight: 500;
  padding: 2px 7px;
  background: var(--panel-elev);
  border: 1px solid var(--border);
  border-radius: 3px;
  color: var(--warm-tan);
}

.top-nav-actions {
  display: flex;
  align-items: center;
  gap: 16px;
}

/* Page View Canvas (Zero Nested Scrollbars on Main Screen) */
.page-view {
  padding: 20px;
  max-width: 1600px;
  margin: 0 auto;
}

/* Subtab Navigation Bar */
.subtab-bar {
  display: flex;
  gap: 4px;
  border-bottom: 1px solid var(--border);
  margin-bottom: 20px;
}

.subtab-item {
  padding: 8px 16px;
  font-size: 13px;
  font-weight: 500;
  color: var(--muted);
  cursor: pointer;
  border-bottom: 2px solid transparent;
  transition: color 0.15s ease, border-color 0.15s ease;
  user-select: none;
}

.subtab-item:hover {
  color: var(--sand);
}

.subtab-item.active {
  color: var(--sand);
  border-bottom-color: var(--warm-tan);
}

/* KPI Strip & Cards */
.kpi-strip {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
  gap: 16px;
  margin-bottom: 20px;
}

.kpi-card {
  background-color: var(--panel);
  border: 1px solid var(--border);
  border-radius: 4px;
  padding: 16px;
  display: flex;
  flex-direction: column;
  position: relative;
  box-shadow: none;
}

.kpi-card:hover {
  border-color: var(--warm-tan);
}

.kpi-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 6px;
}

.kpi-title {
  font-size: 12px;
  font-weight: 500;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: var(--muted);
}

.kpi-val {
  font-size: 26px;
  font-weight: 600;
  color: var(--sand);
  line-height: 1.1;
  margin-bottom: 6px;
}

.kpi-benchmark {
  font-size: 12px;
  color: var(--muted);
  display: flex;
  align-items: center;
  gap: 6px;
}

.kpi-delta-positive {
  color: var(--cat-webshell);
}

.kpi-delta-negative {
  color: var(--cat-botnet);
}

/* Action Dot (Exception-based Alerting) */
.action-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  display: inline-block;
  background-color: var(--muted);
  flex-shrink: 0;
}

.action-dot.alert {
  background-color: var(--cat-botnet);
  box-shadow: 0 0 6px rgba(224, 82, 82, 0.4);
}

.action-dot.warn {
  background-color: var(--amber);
  box-shadow: 0 0 6px rgba(245, 158, 11, 0.4);
}

.action-dot.stable {
  background-color: var(--context-grey);
}

/* Stephen Few Bullet Graphs */
.bullet-row {
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 6px 0;
}

.bullet-label {
  font-size: 12px;
  width: 140px;
  color: var(--sand);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.bullet-track {
  flex: 1;
  height: 16px;
  background-color: var(--border-subtle);
  border: 1px solid var(--border);
  position: relative;
  border-radius: 2px;
  overflow: hidden;
}

.bullet-band {
  position: absolute;
  top: 0;
  bottom: 0;
  left: 0;
  background-color: rgba(255, 255, 255, 0.03);
}

.bullet-bar {
  position: absolute;
  top: 3px;
  bottom: 3px;
  left: 0;
  background-color: var(--warm-tan);
  border-radius: 1px;
}

.bullet-target {
  position: absolute;
  top: 0;
  bottom: 0;
  width: 2px;
  background-color: #ffffff;
  z-index: 2;
}

.bullet-val {
  font-size: 12px;
  width: 60px;
  text-align: right;
  color: var(--sand);
}

/* Card Hierarchy & Data-Ink */
.card {
  background-color: var(--panel);
  border: 1px solid var(--border);
  border-radius: 4px;
  padding: 18px;
  margin-bottom: 20px;
  position: relative;
}

.card-headline {
  font-size: 15px;
  font-weight: 600;
  color: var(--sand);
  margin: 0 0 4px 0;
  letter-spacing: -0.01em;
}

.card-subtitle {
  font-size: 12px;
  color: var(--muted);
  margin: 0 0 16px 0;
  line-height: 1.4;
}

.card-footer {
  margin-top: 14px;
  padding-top: 10px;
  border-top: 1px solid var(--border-subtle);
  font-size: 11px;
  color: var(--context-grey);
  display: flex;
  justify-content: space-between;
  align-items: center;
}

/* Badges & Pills */
.osint-pill {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  font-family: var(--font-mono);
  font-size: 11px;
  padding: 2px 8px;
  border-radius: 3px;
  background-color: var(--panel-elev);
  border: 1px solid var(--border);
  color: var(--sand);
}

.conf-badge {
  display: inline-block;
  font-family: var(--font-mono);
  font-size: 10px;
  font-weight: 600;
  padding: 1px 6px;
  border-radius: 2px;
  text-transform: uppercase;
}

.conf-high {
  background-color: rgba(20, 184, 166, 0.15);
  color: #2dd4bf;
  border: 1px solid rgba(20, 184, 166, 0.3);
}

.conf-med {
  background-color: rgba(245, 158, 11, 0.15);
  color: #fbbf24;
  border: 1px solid rgba(245, 158, 11, 0.3);
}

.conf-low {
  background-color: rgba(148, 163, 184, 0.15);
  color: #cbd5e1;
  border: 1px solid rgba(148, 163, 184, 0.3);
}

/* Student-Friendly Hint Tip & Glossary */
.hint-tip {
  display: inline-flex;
  align-items: center;
  font-size: 11px;
  color: var(--warm-tan);
  cursor: help;
  border-bottom: 1px dotted var(--warm-tan);
}

/* Clean Structured Data Table */
.data-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 13px;
  text-align: left;
}

.data-table th {
  padding: 10px 12px;
  font-weight: 600;
  font-size: 11px;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: var(--muted);
  border-bottom: 1px solid var(--border);
  background-color: var(--panel);
}

.data-table td {
  padding: 10px 12px;
  border-bottom: 1px solid var(--border-subtle);
  color: var(--sand);
}

.data-table tr:hover td {
  background-color: var(--panel-elev);
}

.data-table td.num, .data-table th.num {
  text-align: right;
  font-family: var(--font-mono);
  font-variant-numeric: tabular-nums lining-nums;
}

/* Drawer Overlay & Slide-out Forensics Drawer */
.drawer-overlay {
  position: fixed;
  top: 0;
  left: 0;
  right: 0;
  bottom: 0;
  background-color: rgba(11, 14, 20, 0.7);
  backdrop-filter: blur(2px);
  z-index: 1000;
  display: flex;
  justify-content: flex-end;
}

.forensics-drawer {
  width: 620px;
  max-width: 90vw;
  height: 100vh;
  background-color: var(--panel-elev);
  border-left: 1px solid var(--border);
  display: flex;
  flex-direction: column;
  padding: 24px;
  overflow-y: auto;
  box-shadow: -8px 0 24px rgba(0, 0, 0, 0.4);
}

.drawer-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  padding-bottom: 16px;
  border-bottom: 1px solid var(--border);
  margin-bottom: 20px;
}

.drawer-title {
  font-size: 17px;
  font-weight: 600;
  color: var(--sand);
}

.drawer-close {
  background: none;
  border: none;
  color: var(--muted);
  font-size: 20px;
  cursor: pointer;
  padding: 4px;
}

.drawer-close:hover {
  color: var(--sand);
}

/* Forensics Terminal Box */
.terminal-box {
  background-color: var(--bg);
  border: 1px solid var(--border);
  border-radius: 4px;
  padding: 14px;
  font-family: var(--font-mono);
  font-size: 12px;
  color: var(--sand);
  line-height: 1.6;
  white-space: pre-wrap;
  word-break: break-all;
  overflow-x: auto;
  margin: 12px 0;
}

/* Notes Modal & Pad */
.notes-modal {
  background-color: var(--panel-elev);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 20px;
  max-width: 600px;
  width: 100%;
}

.notes-pad {
  width: 100%;
  min-height: 140px;
  background-color: var(--bg);
  border: 1px solid var(--border);
  border-radius: 4px;
  color: var(--sand);
  font-family: var(--font-mono);
  font-size: 13px;
  padding: 12px;
  resize: vertical;
  outline: none;
}

.notes-pad:focus {
  border-color: var(--warm-tan);
}

/* ========================================================================= */
/* v5.1 UPGRADES: LEFT SIDEBAR, UNCERTAINTY DOTPLOTS & GOLDEN TROVE AI       */
/* ========================================================================= */
.app-shell {
  display: flex;
  min-height: 100vh;
  background-color: var(--bg);
}

.left-sidebar {
  width: 248px;
  flex-shrink: 0;
  background-color: var(--panel);
  border-right: 1px solid var(--border);
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  position: fixed;
  top: 0;
  left: 0;
  bottom: 0;
  z-index: 120;
  transition: width 0.18s ease;
  overflow-y: auto;
}

.left-sidebar.collapsed {
  width: 58px;
}

.left-sidebar.collapsed .hide-when-collapsed {
  display: none !important;
}

.main-workspace {
  flex: 1;
  margin-left: 248px;
  padding: 26px 32px 48px 32px;
  max-width: calc(100vw - 248px);
  transition: margin-left 0.18s ease, max-width 0.18s ease;
}

.main-workspace.sidebar-collapsed {
  margin-left: 58px;
  max-width: calc(100vw - 58px);
}

@media (max-width: 960px) {
  .left-sidebar {
    width: 58px;
  }
  .left-sidebar .hide-when-collapsed {
    display: none !important;
  }
  .main-workspace {
    margin-left: 58px;
    max-width: calc(100vw - 58px);
    padding: 18px;
  }
}

.sb-brand {
  padding: 16px 14px 12px 14px;
  border-bottom: 1px solid var(--border);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.sb-provenance {
  padding: 12px 14px;
  border-bottom: 1px solid var(--border);
  background-color: rgba(11, 14, 20, 0.45);
  font-size: 11px;
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.sb-prov-row {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 6px;
  color: var(--muted);
}

.sb-nav-group {
  padding: 12px 10px 6px 10px;
}

.sb-nav-label {
  font-size: 10px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  color: var(--context-grey);
  padding: 0 8px 6px 8px;
}

.sb-nav-item {
  display: flex;
  align-items: center;
  gap: 10px;
  width: 100%;
  text-align: left;
  background: transparent;
  border: 1px solid transparent;
  color: var(--muted);
  padding: 8px 10px;
  border-radius: 4px;
  font-size: 12.5px;
  font-weight: 500;
  font-family: var(--font-sans);
  cursor: pointer;
  margin-bottom: 3px;
  transition: all 0.14s ease;
}

.sb-nav-item:hover {
  color: var(--sand);
  background-color: var(--panel-elev);
}

.sb-nav-item.active {
  color: var(--sand);
  background-color: var(--panel-elev);
  border-color: var(--warm-tan);
  font-weight: 600;
}

.sb-nav-item.golden-trove {
  color: #fde68a;
  border-color: rgba(245, 158, 11, 0.35);
  background-color: rgba(245, 158, 11, 0.08);
}

.sb-nav-item.golden-trove:hover,
.sb-nav-item.golden-trove.active {
  border-color: var(--amber);
  background-color: rgba(245, 158, 11, 0.16);
}

.sb-footer {
  padding: 12px 10px;
  border-top: 1px solid var(--border);
  display: flex;
  flex-direction: column;
  gap: 6px;
}

/* Completeness & Blindspot Strip */
.blindspot-strip {
  background-color: var(--panel);
  border: 1px solid var(--border);
  border-left: 3px solid var(--warm-tan);
  border-radius: 4px;
  padding: 10px 16px;
  margin-bottom: 20px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 14px;
  flex-wrap: wrap;
}

.blindspot-metrics {
  display: flex;
  align-items: center;
  gap: 18px;
  flex-wrap: wrap;
  font-size: 11.5px;
}

/* Quantile Dotplot (Padilla & Hullman 20-dot frequency grid) */
.qdot-grid {
  display: inline-grid;
  grid-template-columns: repeat(10, 10px);
  grid-template-rows: repeat(2, 10px);
  gap: 4px;
  padding: 6px 8px;
  background-color: var(--bg);
  border: 1px solid var(--border-subtle);
  border-radius: 4px;
}

.qdot {
  width: 9px;
  height: 9px;
  border-radius: 50%;
  background-color: var(--border);
}

.qdot.escalated {
  background-color: var(--amber);
}

.qdot.lure-only {
  background-color: var(--cat-secrets);
}

.qdot.unobserved {
  background-color: transparent;
  border: 1px dashed var(--context-grey);
}

/* Deliberate Emptiness & Unobserved Intent Box */
.empty-intent-box {
  border: 1px dashed var(--context-grey);
  background-color: rgba(11, 14, 20, 0.4);
  border-radius: 4px;
  padding: 10px 14px;
  color: var(--muted);
  font-size: 12px;
}

/* AI / Agentic Presence Epistemic Badges */
.ai-badge {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  font-family: var(--font-mono);
  font-size: 10.5px;
  font-weight: 600;
  padding: 2px 7px;
  border-radius: 3px;
}

.ai-confirmed {
  background-color: rgba(245, 158, 11, 0.18);
  color: #fde68a;
  border: 1px solid rgba(245, 158, 11, 0.5);
}

.ai-probable {
  background-color: rgba(56, 189, 248, 0.15);
  color: #7dd3fc;
  border: 1px solid rgba(56, 189, 248, 0.4);
}

.ai-surface {
  background-color: rgba(167, 139, 250, 0.15);
  color: #ddd6fe;
  border: 1px solid rgba(167, 139, 250, 0.35);
}

.ai-none {
  background-color: rgba(71, 85, 105, 0.18);
  color: var(--muted);
  border: 1px solid var(--border);
}

/* [L-U] Interval Bars & Evidence Pedigree Badges */
.interval-track {
  position: relative;
  height: 7px;
  background-color: var(--border-subtle);
  border-radius: 2px;
  overflow: hidden;
}

.interval-band {
  position: absolute;
  top: 0;
  bottom: 0;
  border-radius: 2px;
  opacity: 0.78;
}

.interval-mid {
  position: absolute;
  top: -1px;
  bottom: -1px;
  width: 2px;
  background-color: var(--sand);
}

.pedigree-badge {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  font-family: var(--font-mono);
  font-size: 10px;
  font-weight: 600;
  padding: 2px 6px;
  border-radius: 3px;
  border: 1px solid var(--border);
}

.ped-t3 {
  color: #2dd4bf;
  border-color: rgba(20, 184, 166, 0.45);
  background: rgba(20, 184, 166, 0.10);
}

.ped-t2 {
  color: #7dd3fc;
  border-color: rgba(56, 189, 248, 0.40);
  background: rgba(56, 189, 248, 0.08);
}

.ped-t1 {
  color: var(--warm-tan);
  border-color: rgba(212, 163, 115, 0.40);
  background: rgba(212, 163, 115, 0.08);
}

.ped-t0 {
  color: var(--muted);
  border-style: dashed;
  border-color: var(--context-grey);
  background: transparent;
}

/* Plain-Language Entry & Shell Playbook Flow */
.playbook-wrap {
  background-color: var(--bg);
  border: 1px solid var(--border-subtle);
  border-radius: 4px;
  padding: 8px 10px;
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.playbook-entry-line {
  font-size: 11.5px;
  color: var(--sand);
  line-height: 1.4;
}

.playbook-flow {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 5px;
}

.playbook-step-pill {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  font-family: var(--font-mono);
  font-size: 10.5px;
  color: var(--sand);
  background-color: var(--panel-elev);
  border: 1px solid var(--border);
  border-radius: 3px;
  padding: 2px 7px;
}

.playbook-step-pill .step-idx {
  color: var(--amber);
  font-weight: 700;
}

.playbook-step-arrow {
  color: var(--warm-tan);
  font-size: 10px;
  font-family: var(--font-mono);
}

.playbook-step-empty {
  display: inline-flex;
  align-items: center;
  font-family: var(--font-mono);
  font-size: 10.5px;
  color: var(--muted);
  border: 1px dashed var(--context-grey);
  border-radius: 3px;
  padding: 2px 8px;
}

/* Centered Sync Pipeline Modal (Zero Drop Shadow) */
.sync-modal-overlay {
  position: fixed;
  inset: 0;
  background-color: rgba(5, 7, 11, 0.78);
  z-index: 260;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 20px;
}

.sync-modal-card {
  width: 620px;
  max-width: 96vw;
  background-color: var(--panel-elev);
  border: 1px solid var(--border);
  border-radius: 4px;
  padding: 20px;
  display: flex;
  flex-direction: column;
  gap: 12px;
}
"""
