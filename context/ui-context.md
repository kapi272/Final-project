# UI Context — Obsidian Stone & Signal Volt Design System

> **Notice:** This document completely replaces the legacy cyber-navy / pastel palette system. All UI refactoring must derive tokens, typography, surface contrast, and layout geometry exclusively from this specification.

---

## 1. Visual World & Design Thesis

**"Field Engineering Workbench"** — A quiet, tactile, zero-noise security operations interface built for long-duration monitoring under both dim SOC lighting (**Dark Mode: Graphite Stone**) and bright lab/evaluation rooms (**Light Mode: Mineral Paper**).

### Directional Principles (Adapted from Reference Study & Impeccable `Operate` Mode)
1. **Flat Matte Surface Discipline:** Strictly eliminates generic AI-generated visual tropes—no purple/indigo gradients, no neon radial glows, no heavy frosted glassmorphism (`backdrop-filter`), and no glowing card borders. Hierarchy comes from deliberate neutral luminance steps, hairline `1px` borders, and crisp typographic contrast.
2. **Asymmetric Operational Rhythm:** Avoids repetitive 3-column centered card grids. Uses horizontal hairline-divided KPI strips, an **asymmetric 8 / 4 main operational split** (primary asset mesh / node telemetry paired beside compact tactical controls or live threat dial), and clean list rows with inline status pills.
3. **One Hero Contrast Direction + Signal Semantics:** High-craft obsidian/graphite anchors paired with one sharp technical **Signal Chartreuse-Olive** highlight accent (`#cde634` in Dark / `#171a16` primary ink + `#a8c21d` micro-signal in Light), reserving color strictly for real system states (healthy, probe/trap, exploit/quarantine).
4. **Tactile Instrument Details:** Uses **segmented vertical tick meters**, **diagonal-hatched empty tracks** (`repeating-linear-gradient(-45deg, ...)`), baseline-aligned `tabular-nums` ratios (`1 / 1`, `4 / 4`), and crisp step transitions (`180ms cubic-bezier(0.22, 1, 0.36, 1)`).

---

## 2. Color Tokens (CSS Custom Properties)

Implemented via CSS variables on `:root` (`html.dark` and `html.light`) so every view, modal, and dynamic DOM element inherits consistent surface and semantic tokens without `!important` hacks or color leakage.

| Token | Light Mode (`html.light` — Mineral Paper) | Dark Mode (`html.dark` — Graphite Stone) | Role & Semantic Usage |
| :--- | :--- | :--- | :--- |
| `--bg-canvas` | `#eceee9` (Warm Mineral Stone) | `#111311` (Matte Charcoal Obsidian) | Outer application canvas / frame |
| `--bg-surface` | `#ffffff` (Crisp Chalk) | `#191c19` (Elevated Graphite) | Primary cards, workspace panels, modals |
| `--bg-surface-alt` | `#f5f6f2` (Alabaster Wash) | `#141714` (Recessed Slate) | Secondary header bands, filter bars, alternating panels |
| `--bg-well` | `#e4e6e0` (Pressed Stone) | `#0c0e0c` (Deep Instrument Well) | Terminal console, code blocks, form wells, pill tracks |
| `--bg-hatch` | `rgba(24, 27, 23, 0.055)` | `rgba(255, 255, 255, 0.045)` | 45° hatched pattern for zero-state / empty bar tracks |
| `--border-default` | `#d4d7cf` (Stone Hairline) | `#282d28` (Graphite Rule) | Standard 1px panel boundaries & table dividers |
| `--border-subtle` | `#e3e5df` (Soft Divider) | `#1f241f` (Micro Rule) | Row separators, KPI hairline dividers |
| `--border-strong` | `#9ca196` (Focused Steel) | `#3e453e` (Active Bezel) | Active inputs, hover elevation borders |
| `--ink-primary` | `#161815` (Carbon Ink) | `#f2f3ee` (Warm Chalk) | Headings, metric figures, active text |
| `--ink-secondary` | `#4c5149` (Olive Slate) | `#9ea49b` (Ash Grey) | Subtitles, descriptions, table headers |
| `--ink-muted` | `#747970` (Stone Muted) | `#6f756d` (Dim Graphite) | Micro labels, placeholders, timestamps |
| `--accent-primary` | `#171a16` (Solid Carbon CTA) | `#cfe838` (Signal Volt Lime) | Primary action buttons, selected tabs, active highlights |
| `--accent-ink` | `#ffffff` | `#121410` | Text rendered on solid `--accent-primary` fills |
| `--accent-tint` | `rgba(181, 207, 24, 0.18)` | `rgba(207, 232, 56, 0.14)` | Quiet pill tint for active modes/markers |
| `--status-healthy` | `#1d7a4c` | `#4cc38a` | Online sensors, healthy SSH/MQTT, armed mesh |
| `--status-healthy-bg` | `rgba(29, 122, 76, 0.10)` | `rgba(76, 195, 138, 0.12)` | Healthy badge tint |
| `--status-warning` | `#b86814` | `#e5a93b` | Honeypot probes, auth traps, syncing state |
| `--status-warning-bg` | `rgba(184, 104, 20, 0.11)` | `rgba(229, 169, 59, 0.13)` | Warning / probe badge tint |
| `--status-threat` | `#c83e2b` | `#ea6452` | Critical exploits, Netfilter drops, quarantined devices |
| `--status-threat-bg` | `rgba(200, 62, 43, 0.10)` | `rgba(234, 100, 82, 0.14)` | Threat / quarantine badge tint |
| `--status-info` | `#2b6b84` | `#63b3cf` | Informational system logs & protocol tags (zero purple/indigo) |
| `--status-info-bg` | `rgba(43, 107, 132, 0.10)` | `rgba(99, 179, 207, 0.12)` | Info badge tint |

### Prohibited Color Patterns
- **Zero Purple / Violet / Indigo gradients or badges** anywhere in CSS, charts, or avatars (`#6366f1`, `#818cf8`, `#8b5cf6`, `#a855f7` strictly banned).
- **Zero Gaussian glow orbs / colored neon box-shadows** (`box-shadow: 0 0 24px ...` banned; use crisp `1px solid` border contrast or tight `0 1px 2px rgba(...)` surface lift only).

---

## 3. Typography & Hierarchy

### Font Stack
- **UI Sans (`--font-sans`):** `'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif` — clean neo-grotesque workhorse face for navigation, headings, buttons, and descriptions.
- **Telemetry Mono (`--font-mono`):** `'JetBrains Mono', ui-monospace, 'SFMono-Regular', Menlo, monospace` — used strictly for IP addresses, port bindings, session IDs, payloads, timestamps, and live console streams.

### Fixed Type Scale (`Operate` Discipline)
- **Workspace Title:** `1.125rem` (`18px`), weight `600`, tracking `-0.02em`
- **Primary KPI / Dial Metric:** `1.875rem` (`30px`), weight `600`, tracking `-0.03em`, `font-variant-numeric: tabular-nums`
- **Section Heading:** `0.8125rem` (`13px`), weight `600`, normal case or compact `0.04em` tracking (avoid loud all-caps walls)
- **Body / Table Cell:** `0.8125rem` (`13px`), weight `400–500`, line-height `1.45`
- **Micro Metadata / Table Column Headers:** `0.6875rem` (`11px`), weight `600`, tracking `0.05em` uppercase
- **Telemetry Console Line:** `0.75rem` (`12px`) monospace, `tabular-nums`, `1.5` line-height

---

## 4. Layout Structure & Spatial Rhythm

### Global Application Frame
1. **Top Command Bar (Compact Editorial Strip):**
   - Left: Brand shield mark + product title + release tag (`v3.1.1-SOC`) + current **Traffic Mode** segmented pill (`Simulated | Live`).
   - Center: Segmented capsule workspace tabs (**Live Operations**, **Mitigation Ledger** `[badge]`, **Activity Logs** `[badge]`, **Users & Sessions**, **About & Architecture**).
   - Right: Operator identity pill (`soc_admin` / Sign Out), Theme segmented switch (`Dark | Light`), and compact SSE Live indicator dot (`STREAM LIVE`).
2. **Secondary Utility Bar (Contextual Action Rail):**
   - Houses operational triggers (**Analytics & Forensics**, **Verify & Drill**, **Reset All Bans**, **Reset Database**) separated cleanly from workspace navigation by a hairline rule.

### Workspace Layouts (`#workspace-panel-*`)
- **Live Operations (`#workspace-panel-soc`):**
  1. **Unified Horizontal Telemetry Strip:** A single framed surface divided internally by vertical `1px` hairlines (`Active Drops`, `Honeypot Traps`, `Mesh Online Ratio` e.g. `4 / 4` or `1 / 1`, `Policy Status` + compact **4-state severity chips** `[C][H][M][L]`). Replaces 4 heavy detached KPI cards.
  2. **Asymmetric 8 / 4 Operational Split:**
     - **Left (`lg:col-span-8`):** Active Topology / Device Mesh (`#section-simulated-topology` in Simulated Mode, `#section-live-devices` in Live Mode) rendered as a structured, high-clarity 2-column hardware/node list with crisp status dots, inline controls, and endpoint strip (`MQTT :1883`, `Webhook :8050`, `Cowrie/Cam Guard :2222 / :2223 / :8088`).
     - **Right (`lg:col-span-4`):**
       - In **Simulated Mode:** Stacked **Red-Team Intrusion Simulator** compact action list (horizontal target selector + trigger row per vector instead of 5 equal cards).
       - In **Live Mode:** **Deception Threat Gauge & Perimeter Guard Panel** showing real-time segmented threat ratio gauge, active perimeter listeners (`2222`, `2223`, `1883`, `8088`, `8554`), and quick Watchdog status.
  3. **Honeypot Threat Intelligence Strip (2-Column Asymmetric Split):**
     - Left: **Attack Vector Distribution** with diagonal-hatched empty tracks and crisp `2px`-gap segmented tick meters (`SSH Brute-Force`, `Terminal Exploits`, `Reconnaissance Probes`).
     - Right: **Intercepted Credentials & Attack Surface** concise tabular digest (`Top Usernames`, `Top Passwords`, `Ports Target`).
- **Mitigation Ledger (`#workspace-panel-mitigations`):** Full-width structured audit table with crisp row hover states, inline `[Unban]` pills, and clear empty-state guidance.
- **Activity Logs (`#workspace-panel-logs`):** High-contrast recessed `--bg-well` SIEM stream with pill category filters (`ALL`, `HONEYPOT`, `MITIGATION`, `QUARANTINE`, `IOT MESH`, `SYSTEM`), `IST` aligned columns, and export modal trigger.
- **Users & Sessions (`#workspace-panel-users`):** Hairline-divided operator roster and live session table with explicit RBAC badges (`admin`, `operator`, `analyst`).
- **About & Architecture (`#workspace-panel-about`):** Structured documentation reader tabs (`65–75ch` editorial measure) preserving `.diagram-showcase-frame` framing around generated architectural diagrams.

---

## 5. Components & Interaction Craft

- **Buttons & Pills:** Single consistent geometry (`rounded-md` `6px` for standard actions, `rounded-full` for segmented mode/nav capsules). Solid `--accent-primary` strictly reserved for 1 primary CTA per zone + active pill selection. Secondary actions use subtle `1px solid var(--border-default)` hairline frames.
- **Cards & Tables:** Crisp `rounded-xl` (`12px`) outer panel containers with `1px solid var(--border-default)`; nested tiles use `rounded-lg` (`8px`). Zero drop-shadow halos; hover adds subtle border strengthening (`--border-strong`).
- **Motion Physics:** Fast `180ms cubic-bezier(0.22, 1, 0.36, 1)` transitions on tab switches, pill toggles, bar fills, and modal reveals. State dots pulse subtly (`opacity` only, no massive expanding glow rings). Strictly respects `@media (prefers-reduced-motion: reduce)`.
- **Security & DOM Integrity Invariants:**
  - Preserve every existing element ID, onclick hook, SSE listener, RBAC guard, and API payload schema verbatim across refactoring.
  - Strictly prevent DOM XSS (`textContent` / `createSafeElement` for all attacker-controlled values — never `innerHTML`).
  - Maintain WCAG AA contrast (`>= 4.5:1` body text, `>= 3:1` UI borders) across both Graphite Stone (Dark) and Mineral Paper (Light) themes.
