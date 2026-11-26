import os

css = """/* ==========================================================================
   PHISHGUARD — THREAT INTELLIGENCE SYSTEM
   Ultra-Modern Modern Cyber Security Theme
   ========================================================================== */

@import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500;600;700&family=Plus+Jakarta+Sans:wght@400;500;600;700;800&display=swap');

/* ==========================================================================
   1. DESIGN SYSTEM & VARIABLES
   ========================================================================== */
:root {
  color-scheme: dark;

  /* Color Palette */
  --bg-dark:         #070a0f;
  --bg-gradient:     radial-gradient(circle at 50% 0%, #0d1527 0%, #070a0f 70%);
  --panel:           rgba(15, 23, 36, 0.75);
  --panel-solid:     #0f1724;
  --panel-raised:    rgba(22, 33, 50, 0.65);
  --panel-hover:     rgba(28, 43, 65, 0.85);

  /* Borders & Dividers */
  --border:          rgba(255, 255, 255, 0.08);
  --border-soft:     rgba(255, 255, 255, 0.04);
  --border-strong:   rgba(255, 255, 255, 0.16);

  /* Text Hierarchy */
  --text:            #e2e8f0;
  --text-bright:     #ffffff;
  --muted:           #94a3b8;
  --dim:             #64748b;

  /* Brand Accents & Status Colors */
  --mint:            #00f5a0;
  --cyan:            #00f2fe;
  --mint-bg:         rgba(0, 245, 160, 0.08);
  --mint-border:     rgba(0, 245, 160, 0.25);
  --mint-glow:       rgba(0, 245, 160, 0.25);

  --amber:           #ffb703;
  --amber-bg:        rgba(255, 183, 3, 0.1);
  --amber-border:    rgba(255, 183, 3, 0.3);

  --red:             #ff2a5f;
  --red-bg:          rgba(255, 42, 95, 0.1);
  --red-border:      rgba(255, 42, 95, 0.3);

  --purple:          #a855f7;
  --purple-bg:       rgba(168, 85, 247, 0.1);

  /* Typography */
  --font-main:       'Plus Jakarta Sans', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
  --font-mono:       'JetBrains Mono', 'Cascadia Code', Consolas, monospace;

  /* Geometry & Animation */
  --radius-sm:       6px;
  --radius-md:       12px;
  --radius-lg:       18px;
  --radius-full:     9999px;
  --speed:           0.2s cubic-bezier(0.16, 1, 0.3, 1);
  --shadow-main:     0 12px 32px rgba(0, 0, 0, 0.35);
  --glass-backdrop:  blur(16px) saturate(180%);
}

/* ==========================================================================
   2. GLOBAL BASE & RESET
   ========================================================================== */
*, *::before, *::after {
  box-sizing: border-box;
}

html {
  scroll-behavior: smooth;
  background-color: var(--bg-dark);
}

body {
  margin: 0;
  min-width: 320px;
  min-height: 100vh;
  background: var(--bg-dark);
  background-image: var(--bg-gradient);
  background-attachment: fixed;
  color: var(--text);
  font-family: var(--font-main);
  font-size: 14px;
  line-height: 1.6;
  -webkit-font-smoothing: antialiased;
  -moz-osx-font-smoothing: grayscale;
}

/* Custom Scrollbars */
::-webkit-scrollbar {
  width: 8px;
  height: 8px;
}
::-webkit-scrollbar-track {
  background: rgba(7, 10, 15, 0.5);
}
::-webkit-scrollbar-thumb {
  background: rgba(255, 255, 255, 0.12);
  border-radius: var(--radius-full);
}
::-webkit-scrollbar-thumb:hover {
  background: rgba(255, 255, 255, 0.25);
}

button, input {
  font-family: inherit;
}
button {
  color: inherit;
  cursor: pointer;
  border: none;
  background: none;
}
a {
  color: inherit;
  text-decoration: none;
}
h1, h2, h3, h4, p {
  margin-top: 0;
}

svg {
  width: 18px;
  height: 18px;
  fill: none;
  stroke: currentColor;
  stroke-width: 1.8;
  stroke-linecap: round;
  stroke-linejoin: round;
  flex-shrink: 0;
}

:focus-visible {
  outline: 2px solid var(--mint);
  outline-offset: 3px;
}

.app-shell {
  display: flex;
  min-height: 100vh;
  position: relative;
}

/* ==========================================================================
   3. SIDEBAR NAVIGATION
   ========================================================================== */
.sidebar {
  position: fixed;
  top: 0;
  bottom: 0;
  left: 0;
  width: 260px;
  z-index: 20;
  display: flex;
  flex-direction: column;
  padding: 28px 18px 20px;
  background: rgba(10, 15, 25, 0.85);
  backdrop-filter: var(--glass-backdrop);
  border-right: 1px solid var(--border);
}

/* Brand Header */
.brand {
  display: flex;
  align-items: center;
  gap: 14px;
  margin: 0 4px 36px;
  padding: 6px;
  border-radius: var(--radius-md);
  transition: transform var(--speed);
}
.brand:hover {
  transform: translateY(-1px);
}

.brand-mark {
  display: flex;
  align-items: center;
  justify-content: center;
  width: 44px;
  height: 44px;
  background: linear-gradient(135deg, var(--mint), var(--cyan));
  border-radius: 12px;
  box-shadow: 0 0 20px var(--mint-glow);
  color: var(--bg-dark);
}
.brand-mark svg {
  width: 26px;
  height: 26px;
  stroke: #070a0f;
  stroke-width: 2.2;
}

.brand-copy {
  font-size: 20px;
  font-weight: 800;
  letter-spacing: -0.5px;
  line-height: 1.1;
  color: var(--text-bright);
}
.brand-copy > span {
  color: var(--mint);
}
.brand-copy small {
  display: block;
  margin-top: 4px;
  color: var(--dim);
  font: 700 9.5px var(--font-mono);
  letter-spacing: 1.5px;
}

/* Side Section Label */
.side-label {
  margin: 0 12px 10px;
  color: var(--dim);
  font: 700 10px var(--font-mono);
  letter-spacing: 1.5px;
}

/* Nav Menu */
.side-nav {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.nav-link {
  display: flex;
  align-items: center;
  gap: 12px;
  height: 44px;
  padding: 0 14px;
  border: 1px solid transparent;
  border-radius: var(--radius-md);
  color: var(--muted);
  font-size: 13.5px;
  font-weight: 600;
  transition: all var(--speed);
}
.nav-link:hover {
  background: var(--panel-raised);
  color: var(--text-bright);
  border-color: var(--border);
}
.nav-link.active {
  background: var(--mint-bg);
  border-color: var(--mint-border);
  color: var(--mint);
  box-shadow: inset 0 0 12px rgba(0, 245, 160, 0.05);
}
.nav-link > span:nth-of-type(1) {
  flex: 1;
}

.nav-indicator {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: var(--mint);
  box-shadow: 0 0 8px var(--mint);
}

.nav-count {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-width: 22px;
  height: 20px;
  padding: 0 6px;
  border-radius: var(--radius-full);
  background: rgba(255, 255, 255, 0.08);
  color: var(--muted);
  font: 700 10.5px var(--font-mono);
}

.ai-badge {
  background: var(--mint-bg) !important;
  color: var(--mint) !important;
  border: 1px solid var(--mint-border);
}

/* Sidebar Bottom Footer Widget */
.sidebar-bottom {
  margin-top: auto;
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.privacy-card {
  padding: 16px;
  background: var(--panel-raised);
  border: 1px solid var(--mint-border);
  border-radius: var(--radius-md);
  box-shadow: 0 4px 16px rgba(0,0,0,0.2);
}
.privacy-icon {
  display: flex;
  align-items: center;
  height: 24px;
  margin-bottom: 8px;
  color: var(--mint);
}
.privacy-card strong {
  display: block;
  font-size: 12.5px;
  font-weight: 700;
  color: var(--text-bright);
}
.privacy-card p {
  margin: 4px 0 0;
  color: var(--muted);
  font-size: 11.5px;
  line-height: 1.5;
}

.sidebar-version {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 0 4px;
  color: var(--dim);
  font: 11px var(--font-mono);
}
.sidebar-version > span:last-child {
  margin-left: auto;
  background: rgba(255, 255, 255, 0.05);
  padding: 2px 6px;
  border-radius: 4px;
}

.status-dot {
  display: inline-block;
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: var(--mint);
  box-shadow: 0 0 10px var(--mint);
  animation: pulse 2s infinite;
}

@keyframes pulse {
  0% { transform: scale(0.95); box-shadow: 0 0 0 0 rgba(0, 245, 160, 0.7); }
  70% { transform: scale(1); box-shadow: 0 0 0 8px rgba(0, 245, 160, 0); }
  100% { transform: scale(0.95); box-shadow: 0 0 0 0 rgba(0, 245, 160, 0); }
}

/* ==========================================================================
   4. TOP BAR & HEADER
   ========================================================================== */
.main-content {
  flex: 1;
  margin-left: 260px;
  min-height: 100vh;
  display: flex;
  flex-direction: column;
}

.topbar {
  position: sticky;
  top: 0;
  z-index: 15;
  display: flex;
  align-items: center;
  justify-content: space-between;
  height: 64px;
  padding: 0 40px;
  background: rgba(7, 10, 15, 0.8);
  backdrop-filter: var(--glass-backdrop);
  border-bottom: 1px solid var(--border);
}

.breadcrumb {
  display: flex;
  align-items: center;
  gap: 8px;
  color: var(--dim);
  font-size: 13px;
  font-weight: 500;
}
.crumb-slash {
  color: var(--border-strong);
}
.breadcrumb strong {
  color: var(--text-bright);
  font-weight: 600;
}

.mobile-nav {
  display: none;
}

.topbar-right {
  display: flex;
  align-items: center;
  gap: 16px;
}

.live-status {
  display: flex;
  align-items: center;
  gap: 8px;
  color: var(--mint);
  font: 700 10.5px var(--font-mono);
  letter-spacing: 0.8px;
  background: var(--mint-bg);
  border: 1px solid var(--mint-border);
  padding: 5px 12px;
  border-radius: var(--radius-full);
}

.topbar-divider {
  width: 1px;
  height: 20px;
  background: var(--border);
}

.user-avatar {
  display: flex;
  align-items: center;
  justify-content: center;
  width: 34px;
  height: 34px;
  background: linear-gradient(135deg, var(--mint-bg), var(--panel-raised));
  border: 1px solid var(--mint-border);
  border-radius: var(--radius-full);
  color: var(--mint);
  font: 700 11px var(--font-mono);
  box-shadow: 0 0 10px rgba(0, 245, 160, 0.15);
}

/* ==========================================================================
   5. CONTENT CONTAINER & PAGE HEADINGS
   ========================================================================== */
.content-wrap {
  max-width: 1200px;
  width: 100%;
  margin: 0 auto;
  padding: 40px 40px 60px;
}

.page-heading {
  display: flex;
  align-items: flex-end;
  justify-content: space-between;
  gap: 24px;
  margin-bottom: 32px;
}

.eyebrow {
  display: flex;
  align-items: center;
  gap: 8px;
  color: var(--mint);
  font: 700 11px var(--font-mono);
  letter-spacing: 1.5px;
  margin-bottom: 8px;
}
.eyebrow-line {
  width: 20px;
  height: 2px;
  background: var(--mint);
  border-radius: 2px;
}
.eyebrow-index {
  margin-left: auto;
  color: var(--dim);
}

h1 {
  margin: 0 0 12px;
  font-size: clamp(36px, 4.5vw, 52px);
  font-weight: 800;
  line-height: 1.05;
  letter-spacing: -2px;
  color: var(--text-bright);
}
h1 span {
  background: linear-gradient(135deg, var(--mint), var(--cyan));
  -webkit-background-clip: text;
  -webkit-text-fill-color: transparent;
}

.heading-description {
  max-width: 540px;
  margin: 0;
  color: var(--muted);
  font-size: 15px;
  line-height: 1.6;
}

.scan-counter {
  display: flex;
  align-items: center;
  gap: 16px;
  padding: 14px 20px;
  background: var(--panel);
  backdrop-filter: var(--glass-backdrop);
  border: 1px solid var(--border);
  border-radius: var(--radius-md);
  box-shadow: var(--shadow-main);
}
.counter-icon {
  display: flex;
  align-items: center;
  justify-content: center;
  width: 42px;
  height: 42px;
  background: var(--mint-bg);
  border: 1px solid var(--mint-border);
  border-radius: var(--radius-sm);
  color: var(--mint);
}
.counter-icon svg {
  width: 22px;
  height: 22px;
}
.scan-counter strong {
  display: block;
  font: 800 22px/1 var(--font-mono);
  color: var(--text-bright);
}
.scan-counter small {
  display: block;
  margin-top: 4px;
  color: var(--dim);
  font: 700 9.5px var(--font-mono);
  letter-spacing: 1px;
}

/* ==========================================================================
   6. SCANNER CARD (URL INPUT FORM)
   ========================================================================== */
.analyzer-card,
.result-card,
.history-card,
.ai-assistant-card {
  background: var(--panel);
  backdrop-filter: var(--glass-backdrop);
  border: 1px solid var(--border);
  border-radius: var(--radius-lg);
  box-shadow: var(--shadow-main);
  transition: border-color var(--speed);
}

.analyzer-card {
  padding: 28px 32px 24px;
}

.card-topline {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  margin-bottom: 24px;
}
.card-title-group {
  display: flex;
  align-items: flex-start;
  gap: 14px;
}
.step-number {
  display: flex;
  align-items: center;
  justify-content: center;
  width: 32px;
  height: 30px;
  background: var(--mint-bg);
  border: 1px solid var(--mint-border);
  border-radius: var(--radius-sm);
  color: var(--mint);
  font: 700 12px var(--font-mono);
}
.card-title-group h2 {
  margin: 0 0 4px;
  font-size: 18px;
  font-weight: 700;
  color: var(--text-bright);
  letter-spacing: -0.3px;
}
.card-title-group p {
  margin: 0;
  color: var(--muted);
  font-size: 13px;
}

.local-badge {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 6px 12px;
  background: var(--panel-raised);
  border: 1px solid var(--mint-border);
  border-radius: var(--radius-full);
  color: var(--mint);
  font: 700 10px var(--font-mono);
  letter-spacing: 0.8px;
}
.local-badge span {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: var(--mint);
  box-shadow: 0 0 8px var(--mint);
}

.input-label {
  display: block;
  margin-bottom: 10px;
  color: var(--dim);
  font: 700 11px var(--font-mono);
  letter-spacing: 1.2px;
}

.input-row {
  display: flex;
  align-items: center;
  min-height: 56px;
  padding: 5px;
  background: var(--bg-dark);
  border: 1px solid var(--border-strong);
  border-radius: var(--radius-md);
  transition: all var(--speed);
}
.input-row:focus-within {
  border-color: var(--mint);
  box-shadow: 0 0 0 4px var(--mint-glow), 0 0 20px rgba(0, 245, 160, 0.1);
}

.input-prefix {
  display: flex;
  align-items: center;
  margin-left: 14px;
  color: var(--dim);
}

#url-input {
  flex: 1;
  min-width: 0;
  padding: 0 14px;
  background: transparent;
  border: none;
  outline: none;
  color: var(--text-bright);
  font: 14px var(--font-mono);
}
#url-input::placeholder {
  color: var(--dim);
}

.input-controls {
  display: flex;
  align-items: center;
  gap: 6px;
  margin-right: 8px;
}

.input-action-btn {
  display: flex;
  align-items: center;
  gap: 6px;
  height: 36px;
  padding: 0 12px;
  background: var(--panel-raised);
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  color: var(--muted);
  font-size: 12px;
  font-weight: 600;
  transition: all var(--speed);
}
.input-action-btn:hover {
  background: var(--panel-hover);
  border-color: var(--border-strong);
  color: var(--text-bright);
}

.scan-button {
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 10px;
  min-width: 150px;
  height: 46px;
  padding: 0 22px;
  background: linear-gradient(135deg, var(--mint), var(--cyan));
  border: none;
  border-radius: var(--radius-sm);
  color: #070a0f;
  font-size: 13.5px;
  font-weight: 800;
  box-shadow: 0 4px 20px var(--mint-glow);
  transition: all var(--speed);
}
.scan-button:hover {
  filter: brightness(1.15);
  transform: translateY(-1px);
  box-shadow: 0 6px 26px rgba(0, 245, 160, 0.4);
}
.scan-button:active {
  transform: translateY(1px);
}
.scan-button svg {
  stroke: #070a0f;
  stroke-width: 2.5;
}

.input-meta {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-top: 12px;
  color: var(--dim);
  font-size: 12px;
}

kbd {
  margin-left: 4px;
  padding: 2px 7px;
  background: var(--panel-raised);
  border: 1px solid var(--border-strong);
  border-radius: 4px;
  color: var(--muted);
  font: 11px var(--font-mono);
}

.form-error {
  margin: 12px 0 0;
  padding: 10px 14px;
  background: var(--red-bg);
  border: 1px solid var(--red-border);
  border-radius: var(--radius-sm);
  color: var(--red);
  font-size: 12.5px;
  font-weight: 600;
}
.form-error:empty {
  display: none;
}

/* Example Scenarios */
.try-examples {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px;
  margin-top: 20px;
  padding-top: 16px;
  border-top: 1px solid var(--border-soft);
}
.try-examples > span {
  color: var(--dim);
  font: 700 10px var(--font-mono);
  letter-spacing: 1px;
}
.try-examples button {
  padding: 4px 10px;
  background: var(--panel-raised);
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  color: var(--muted);
  font-size: 12px;
  transition: all var(--speed);
}
.try-examples button:hover {
  border-color: var(--mint-border);
  color: var(--mint);
  background: var(--mint-bg);
}
.try-examples i {
  width: 3px;
  height: 3px;
  border-radius: 50%;
  background: var(--dim);
}

/* ==========================================================================
   7. RESULTS SECTION & THREAT VERDICT
   ========================================================================== */
.results-section {
  margin-top: 40px;
}

.results-heading,
.section-heading {
  display: flex;
  align-items: flex-end;
  justify-content: space-between;
  gap: 16px;
  margin-bottom: 20px;
}
.results-heading h2,
.section-heading h2 {
  margin: 4px 0 0;
  font-size: 24px;
  font-weight: 800;
  letter-spacing: -0.5px;
  color: var(--text-bright);
}

.results-actions,
.history-actions {
  display: flex;
  align-items: center;
  gap: 10px;
}

.text-button {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  padding: 8px 14px;
  background: var(--panel-raised);
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  color: var(--muted);
  font-size: 12.5px;
  font-weight: 600;
  transition: all var(--speed);
}
.text-button:hover {
  background: var(--panel-hover);
  border-color: var(--border-strong);
  color: var(--text-bright);
}
.text-button-danger:hover {
  background: var(--red-bg);
  border-color: var(--red-border);
  color: var(--red);
}

.result-grid {
  display: grid;
  grid-template-columns: 1.15fr 0.85fr;
  gap: 20px;
}

.result-card {
  padding: 26px;
}

.result-card-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 16px;
}

.card-overline {
  color: var(--dim);
  font: 700 11px var(--font-mono);
  letter-spacing: 1.2px;
}

/* Dynamic Risk Verdict Colors */
.verdict-card {
  --result-color: var(--mint);
  --result-tint: var(--mint-bg);
  --result-border: var(--mint-border);
}
.verdict-card[data-risk="medium"] {
  --result-color: var(--amber);
  --result-tint: var(--amber-bg);
  --result-border: var(--amber-border);
}
.verdict-card[data-risk="high"] {
  --result-color: var(--red);
  --result-tint: var(--red-bg);
  --result-border: var(--red-border);
}

.verdict-icon {
  display: flex;
  align-items: center;
  justify-content: center;
  width: 36px;
  height: 36px;
  background: var(--result-tint);
  border: 1px solid var(--result-border);
  border-radius: 50%;
  color: var(--result-color);
}

.verdict-content {
  display: flex;
  align-items: center;
  gap: 24px;
  padding: 20px 0;
}

.score-ring {
  position: relative;
  flex: 0 0 auto;
  display: flex;
  align-items: center;
  justify-content: center;
  width: 104px;
  height: 104px;
  background: conic-gradient(
    var(--result-color) var(--score-angle, 0deg),
    rgba(255, 255, 255, 0.08) var(--score-angle, 0deg)
  );
  border-radius: 50%;
  box-shadow: 0 0 20px rgba(0, 0, 0, 0.4);
  transition: background 0.4s cubic-bezier(0.16, 1, 0.3, 1);
}
.score-ring::before {
  content: "";
  position: absolute;
  width: 86px;
  height: 86px;
  background: var(--panel-solid);
  border-radius: 50%;
}
.score-ring > div {
  position: relative;
  display: flex;
  flex-direction: column;
  align-items: center;
}
.score-ring strong {
  font: 800 28px/1 var(--font-mono);
  color: var(--text-bright);
}
.score-ring small {
  margin-top: 4px;
  color: var(--dim);
  font: 700 9px var(--font-mono);
  letter-spacing: 1px;
}

.verdict-copy h3 {
  margin: 0 0 6px;
  color: var(--result-color);
  font-size: 22px;
  font-weight: 800;
  letter-spacing: -0.4px;
}
.verdict-copy p {
  margin: 0 0 10px;
  color: var(--muted);
  font-size: 13.5px;
  line-height: 1.55;
}

.confidence-chip {
  display: inline-block;
  padding: 4px 10px;
  background: var(--panel-raised);
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  color: var(--muted);
  font: 11px var(--font-mono);
}

.verdict-advice {
  margin: 18px 0;
  padding: 14px 16px;
  background: var(--panel-raised);
  border: 1px solid var(--border-soft);
  border-left: 4px solid var(--result-color);
  border-radius: var(--radius-sm);
}
.advice-heading {
  display: block;
  margin-bottom: 6px;
  color: var(--text-bright);
  font-size: 13px;
  font-weight: 700;
}
.advice-text {
  margin: 0;
  color: var(--muted);
  font-size: 13px;
  line-height: 1.6;
}

.assessed-url {
  padding-top: 16px;
  border-top: 1px solid var(--border-soft);
}
.assessed-url-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
}
.assessed-url-header > span {
  color: var(--dim);
  font: 700 10.5px var(--font-mono);
  letter-spacing: 1px;
}
.mini-copy-btn {
  padding: 3px 10px;
  background: var(--panel-raised);
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  color: var(--muted);
  font-size: 11px;
  transition: all var(--speed);
}
.mini-copy-btn:hover {
  background: var(--panel-hover);
  color: var(--text-bright);
}
.assessed-url p {
  margin: 8px 0 0;
  font: 12.5px/1.6 var(--font-mono);
  color: var(--mint);
  word-break: break-all;
}

/* Signals Card */
.signals-total {
  padding: 3px 10px;
  background: var(--panel-raised);
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  color: var(--muted);
  font: 700 11px var(--font-mono);
}
.signals-instruction {
  margin: 8px 0 14px;
  color: var(--dim);
  font-size: 12.5px;
}

.signal-list {
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.signal-item {
  background: var(--panel-raised);
  border: 1px solid var(--border-soft);
  border-radius: var(--radius-sm);
  overflow: hidden;
  transition: all var(--speed);
}
.signal-item:hover {
  border-color: var(--border-strong);
}

.signal-row-summary {
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 10px 14px;
  cursor: pointer;
}

.signal-state {
  display: flex;
  align-items: center;
  justify-content: center;
  width: 22px;
  height: 22px;
  border-radius: 50%;
  font-weight: 800;
  font-size: 11px;
}
.signal-state.pass    { background: var(--mint-bg); color: var(--mint); border: 1px solid var(--mint-border); }
.signal-state.warn    { background: var(--amber-bg); color: var(--amber); border: 1px solid var(--amber-border); }
.signal-state.neutral { background: rgba(255, 255, 255, 0.05); color: var(--dim); border: 1px solid var(--border); }

.signal-label {
  flex: 1;
  font-size: 13px;
  font-weight: 600;
  color: var(--text-bright);
}
.signal-detail {
  color: var(--muted);
  font: 11.5px var(--font-mono);
}
.signal-chevron {
  color: var(--dim);
  font-size: 9px;
  transition: transform var(--speed);
}

.signal-why {
  display: none;
  padding: 12px 16px;
  background: rgba(7, 10, 15, 0.6);
  border-top: 1px solid var(--border-soft);
  color: var(--muted);
  font-size: 12.5px;
  line-height: 1.6;
}
.signal-item.open .signal-why {
  display: block;
}
.signal-item.open .signal-chevron {
  transform: rotate(180deg);
}

.signals-note {
  margin-top: 16px;
  color: var(--dim);
  font-size: 11.5px;
}

/* ==========================================================================
   8. HISTORY SECTION
   ========================================================================== */
.history-section {
  margin-top: 48px;
}

.history-card {
  overflow: hidden;
}

.history-table-head,
.history-row {
  display: grid;
  grid-template-columns: minmax(0, 1fr) 140px 100px 90px 70px;
  align-items: center;
  gap: 12px;
  padding: 0 20px;
}

.history-table-head {
  height: 42px;
  background: var(--panel-raised);
  border-bottom: 1px solid var(--border);
  color: var(--dim);
  font: 700 11px var(--font-mono);
  letter-spacing: 1px;
}

.history-row {
  height: 52px;
  border-bottom: 1px solid var(--border-soft);
  transition: background var(--speed);
}
.history-row:hover {
  background: var(--panel-hover);
}
.history-row:last-child {
  border-bottom: none;
}

.history-url {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  color: var(--text-bright);
  font: 13px var(--font-mono);
  text-align: left;
}
.history-url:hover {
  color: var(--mint);
  text-decoration: underline;
}

.history-verdict {
  display: flex;
  align-items: center;
  gap: 8px;
  color: var(--muted);
  font-size: 12.5px;
  font-weight: 500;
}
.history-verdict i {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  background: var(--mint);
}
.history-verdict.medium i { background: var(--amber); }
.history-verdict.high i { background: var(--red); }

.history-score {
  font: 700 13px var(--font-mono);
}
.history-score.low { color: var(--mint); }
.history-score.medium { color: var(--amber); }
.history-score.high { color: var(--red); }

.history-time {
  color: var(--dim);
  font: 11.5px var(--font-mono);
}

.history-actions-cell {
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 4px;
}

.history-btn {
  display: flex;
  align-items: center;
  justify-content: center;
  width: 30px;
  height: 30px;
  border-radius: var(--radius-sm);
  color: var(--muted);
  transition: all var(--speed);
}
.history-btn:hover {
  background: var(--panel-raised);
  color: var(--text-bright);
}
.history-btn.delete-btn:hover {
  background: var(--red-bg);
  color: var(--red);
}

.empty-history {
  padding: 40px;
  text-align: center;
  color: var(--muted);
}
.empty-icon {
  font-size: 24px;
  color: var(--dim);
  margin-bottom: 8px;
}

/* ==========================================================================
   9. HOW IT WORKS & FOOTER
   ========================================================================== */
.how-section {
  display: grid;
  grid-template-columns: 0.8fr 1.2fr;
  align-items: center;
  gap: 48px;
  margin-top: 56px;
  padding-top: 40px;
  border-top: 1px solid var(--border);
}

.how-heading h2 {
  margin: 8px 0 12px;
  font-size: 24px;
  font-weight: 800;
  color: var(--text-bright);
}
.how-heading p {
  color: var(--muted);
  font-size: 14px;
  line-height: 1.6;
}

.method-steps {
  display: grid;
  grid-template-columns: repeat(3, 1fr);
  gap: 16px;
}
.method-steps > div {
  padding: 18px;
  background: var(--panel);
  border: 1px solid var(--border);
  border-top: 3px solid var(--mint);
  border-radius: var(--radius-md);
}
.method-steps > div > span {
  display: block;
  margin-bottom: 8px;
  color: var(--mint);
  font: 700 11px var(--font-mono);
}
.method-steps strong {
  display: block;
  font-size: 14px;
  font-weight: 700;
  color: var(--text-bright);
  margin-bottom: 6px;
}
.method-steps p {
  margin: 0;
  color: var(--muted);
  font-size: 12px;
  line-height: 1.55;
}

footer {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-top: 56px;
  padding-top: 20px;
  border-top: 1px solid var(--border-soft);
  color: var(--dim);
  font: 11.5px var(--font-mono);
}
.footer-dot { color: var(--mint); }

/* ==========================================================================
   10. AI SECURITY ASSISTANT SECTION
   ========================================================================== */
.ai-assistant-section {
  margin-top: 48px;
}

.ai-assistant-card {
  padding: 28px;
}

.ai-chat-header {
  display: flex;
  align-items: center;
  gap: 16px;
  padding-bottom: 20px;
  border-bottom: 1px solid var(--border);
  margin-bottom: 20px;
}
.ai-avatar {
  width: 48px;
  height: 48px;
  display: flex;
  align-items: center;
  justify-content: center;
  font-size: 26px;
  background: var(--mint-bg);
  border: 1px solid var(--mint-border);
  border-radius: 50%;
  box-shadow: 0 0 15px rgba(0, 245, 160, 0.15);
}
.ai-chat-header strong {
  display: block;
  font-size: 16px;
  font-weight: 700;
  color: var(--text-bright);
}
.ai-chat-header p {
  margin: 2px 0 0;
  font-size: 13px;
  color: var(--muted);
}
.ai-status {
  margin-left: auto;
  display: flex;
  align-items: center;
  gap: 8px;
  font: 700 11px var(--font-mono);
  color: var(--mint);
  background: var(--mint-bg);
  border: 1px solid var(--mint-border);
  padding: 6px 14px;
  border-radius: var(--radius-full);
}

.ai-chat-messages {
  max-height: 360px;
  overflow-y: auto;
  display: flex;
  flex-direction: column;
  gap: 14px;
  padding-right: 6px;
  margin-bottom: 20px;
}

.ai-msg {
  display: flex;
  max-width: 85%;
}
.ai-msg.user {
  margin-left: auto;
}
.ai-msg.assistant {
  margin-right: auto;
}

.ai-msg .msg-bubble {
  padding: 14px 18px;
  border-radius: var(--radius-md);
  font-size: 13.5px;
  line-height: 1.6;
}
.ai-msg.user .msg-bubble {
  background: linear-gradient(135deg, #103328, #184838);
  color: var(--text-bright);
  border: 1px solid var(--mint-border);
  border-top-right-radius: 2px;
}
.ai-msg.assistant .msg-bubble {
  background: var(--panel-raised);
  color: var(--text);
  border: 1px solid var(--border);
  border-top-left-radius: 2px;
}

.ai-quick-prompts {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  margin-bottom: 20px;
}
.ai-prompt-btn {
  background: var(--panel-raised);
  border: 1px solid var(--border);
  color: var(--muted);
  padding: 8px 14px;
  border-radius: var(--radius-full);
  font-size: 12px;
  font-weight: 500;
  transition: all var(--speed);
}
.ai-prompt-btn:hover {
  background: var(--panel-hover);
  border-color: var(--mint-border);
  color: var(--mint);
}

.ai-chat-form {
  display: flex;
  gap: 12px;
}
.ai-chat-form input {
  flex: 1;
  background: var(--bg-dark);
  border: 1px solid var(--border-strong);
  border-radius: var(--radius-md);
  padding: 12px 18px;
  color: var(--text-bright);
  font-size: 14px;
  transition: all var(--speed);
}
.ai-chat-form input:focus {
  outline: none;
  border-color: var(--mint);
  box-shadow: 0 0 0 3px var(--mint-glow);
}
.ai-send-btn {
  background: linear-gradient(135deg, var(--mint), var(--cyan));
  color: #070a0f;
  border: none;
  border-radius: var(--radius-md);
  width: 48px;
  display: flex;
  align-items: center;
  justify-content: center;
  transition: all var(--speed);
}
.ai-send-btn svg {
  fill: #070a0f;
  width: 20px;
  height: 20px;
}
.ai-send-btn:hover {
  filter: brightness(1.15);
  transform: translateY(-1px);
}

.ai-explain-btn {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  margin-top: 12px;
  background: var(--mint-bg);
  border: 1px solid var(--mint-border);
  color: var(--mint);
  padding: 8px 14px;
  border-radius: var(--radius-sm);
  font-size: 12.5px;
  font-weight: 700;
  cursor: pointer;
  transition: all var(--speed);
}
.ai-explain-btn:hover {
  background: rgba(0, 245, 160, 0.18);
}

/* ==========================================================================
   11. TOAST NOTIFICATION
   ========================================================================== */
.toast {
  position: fixed;
  right: 28px;
  bottom: 28px;
  z-index: 1000;
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 14px 22px;
  background: var(--panel-solid);
  border: 1px solid var(--border-strong);
  border-left: 4px solid var(--mint);
  border-radius: var(--radius-md);
  box-shadow: 0 10px 30px rgba(0, 0, 0, 0.5);
  font-size: 13.5px;
  font-weight: 600;
  color: var(--text-bright);
  opacity: 0;
  transform: translateY(100%);
  pointer-events: none;
  transition: transform 0.3s cubic-bezier(0.16, 1, 0.3, 1), opacity 0.3s ease;
}
.toast.show {
  opacity: 1;
  transform: translateY(0);
  pointer-events: auto;
}

/* ==========================================================================
   12. RESPONSIVE BREAKPOINTS
   ========================================================================== */
@media (max-width: 1080px) {
  .sidebar { width: 220px; }
  .main-content { margin-left: 220px; }
  .content-wrap { padding: 30px 24px; }
  .how-section { grid-template-columns: 1fr; gap: 28px; }
  .result-grid { grid-template-columns: 1fr; }
}

@media (max-width: 768px) {
  .sidebar {
    width: 100%;
    height: 60px;
    bottom: auto;
    flex-direction: row;
    align-items: center;
    padding: 0 16px;
    border-right: none;
    border-bottom: 1px solid var(--border);
  }
  .brand { margin: 0; }
  .side-label, .side-nav, .sidebar-bottom { display: none; }

  .main-content {
    margin-left: 0;
    padding-top: 60px;
  }
  .topbar {
    height: 52px;
    padding: 0 16px;
  }
  .breadcrumb { display: none; }
  .mobile-nav {
    display: flex;
    gap: 6px;
    overflow-x: auto;
  }
  .mobile-nav-link {
    padding: 6px 12px;
    border-radius: var(--radius-sm);
    color: var(--muted);
    font-size: 12.5px;
    font-weight: 600;
    white-space: nowrap;
  }
  .mobile-nav-link.active {
    background: var(--mint-bg);
    color: var(--mint);
  }

  .content-wrap { padding: 24px 16px 40px; }
  .page-heading {
    flex-direction: column;
    align-items: flex-start;
  }
  .scan-counter { width: 100%; }

  .method-steps { grid-template-columns: 1fr; }
}

@media (max-width: 540px) {
  .input-row {
    flex-direction: column;
    height: auto;
    padding: 8px;
    gap: 8px;
  }
  .input-prefix { display: none; }
  #url-input { width: 100%; padding: 8px; }
  .input-controls { width: 100%; justify-content: flex-end; margin-right: 0; }
  .scan-button { width: 100%; }

  .history-table-head, .history-row {
    grid-template-columns: minmax(0, 1fr) 90px 60px;
    padding: 0 12px;
  }
  .history-table-head > :nth-child(3),
  .history-table-head > :nth-child(4),
  .history-row > :nth-child(3),
  .history-row > :nth-child(4) {
    display: none;
  }

  footer { flex-direction: column; gap: 8px; align-items: flex-start; }
}
"""

target = r"C:\Users\shakt\OneDrive\Desktop\capston project\styles1.css"
with open(target, "w", encoding="utf-8") as f:
    f.write(css)

print("Updated styles1.css successfully!")
