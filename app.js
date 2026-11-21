/**
 * PhishGuard — URL Threat Analysis Engine
 * Client-side heuristic URL analyzer for detecting phishing indicators.
 * 
 * Analyzes URL structure only:
 * - Does not make external network requests
 * - Does not open destination websites or follow redirects
 * - Operates 100% locally in the browser for complete privacy
 */

"use strict";

/* ==========================================================================
   1. CONSTANTS & CONFIGURATION
   ========================================================================== */

const STORAGE_KEY = "phishguard.scan-history.v1";
const MAX_HISTORY = 10;
const ANALYSIS_DELAY_MS = 240; // Brief micro-delay for smooth visual feedback

/* ==========================================================================
   2. DOM ELEMENT REFERENCES
   ========================================================================== */

const form = document.querySelector("#scan-form");
const input = document.querySelector("#url-input");
const submitBtn = document.querySelector("#submit-btn");
const buttonLabel = document.querySelector("#button-label");
const clearInputBtn = document.querySelector("#clear-input-btn");
const pasteBtn = document.querySelector("#paste-btn");
const errorMessage = document.querySelector("#form-error");

const resultsSection = document.querySelector("#results");
const verdictCard = document.querySelector("#verdict-card");
const verdictIcon = document.querySelector("#verdict-icon");
const verdictTitle = document.querySelector("#verdict-title");
const verdictDescription = document.querySelector("#verdict-description");
const adviceText = document.querySelector("#advice-text");
const riskScore = document.querySelector("#risk-score");
const scoreRing = document.querySelector("#score-ring");
const signalCount = document.querySelector("#signal-count");
const assessedUrl = document.querySelector("#assessed-url");
const resultTime = document.querySelector("#result-time");
const signalsTotal = document.querySelector("#signals-total");
const signalList = document.querySelector("#signal-list");

const copyReportBtn = document.querySelector("#copy-report-btn");
const copyUrlBtn = document.querySelector("#copy-url-btn");
const clearResultBtn = document.querySelector("#clear-result");

const historyList = document.querySelector("#history-list");
const emptyHistory = document.querySelector("#empty-history");
const historyCountBadge = document.querySelector("#history-count");
const mobileHistoryBadge = document.querySelector("#mobile-history-count");
const totalScansCounter = document.querySelector("#total-scans");
const clearHistoryBtn = document.querySelector("#clear-history");
const exportHistoryBtn = document.querySelector("#export-history-btn");

const toastElement = document.querySelector("#toast");
const topbarCurrentView = document.querySelector("#topbar-current-view");

/* Keep active scan result in memory for quick sharing/copying */
let currentAnalysisResult = null;
let toastTimeoutId = null;

/* ==========================================================================
   3. HEURISTIC SIGNAL DEFINITIONS
   ========================================================================== */

/**
 * Brands commonly impersonated in phishing campaigns, paired with the
 * registrable domains they legitimately use. A host is only treated as
 * official when it equals the domain or is a true subdomain of it, so
 * lookalikes such as "secure-paypal.com" or "myapple.com" are still flagged.
 */
const BRANDS = [
  { name: "paypal", domains: ["paypal.com", "paypal.me"] },
  { name: "google", domains: ["google.com"] },
  { name: "apple", domains: ["apple.com", "icloud.com"] },
  { name: "microsoft", domains: ["microsoft.com", "microsoftonline.com", "live.com", "office.com"] },
  { name: "amazon", domains: ["amazon.com", "amazon.co.uk"] },
  { name: "netflix", domains: ["netflix.com"] },
  { name: "facebook", domains: ["facebook.com", "fb.com"] },
  { name: "instagram", domains: ["instagram.com"] },
  { name: "chase", domains: ["chase.com"] },
  { name: "wellsfargo", domains: ["wellsfargo.com"] },
  { name: "citibank", domains: ["citibank.com", "citi.com"] },
  { name: "bankofamerica", domains: ["bankofamerica.com"] },
];

/**
 * Returns true when the hostname is the brand's official domain or a
 * subdomain of it (e.g. accounts.google.com). Prefix/suffix lookalikes
 * like "secure-paypal.com" intentionally do NOT match.
 *
 * @param {string} host
 * @param {string[]} domains
 * @returns {boolean}
 */
function isOfficialBrandDomain(host, domains) {
  return domains.some((domain) => host === domain || host.endsWith(`.${domain}`));
}

/**
 * Heuristic rules applied to candidate URLs.
 * Each signal has a weight, checking logic, and human-friendly explanation.
 */
const signals = [
  {
    id: "https",
    label: "Secure Connection (HTTPS)",
    score: 15,
    check: (url) => url.protocol !== "https:",
    positive: "HTTPS enabled",
    negative: "Insecure (No HTTPS)",
    why: "HTTPS encrypts the communication channel between your browser and the website. Unencrypted HTTP connections expose data to eavesdropping and are a major red flag for modern login pages.",
  },
  {
    id: "ip",
    label: "Host Identity (Domain vs IP)",
    score: 25,
    check: (url) => /^\d{1,3}(?:\.\d{1,3}){3}$/.test(url.hostname) || url.hostname.startsWith("["),
    positive: "Named domain used",
    negative: "Raw IP address used as host",
    why: "Legitimate businesses use registered domain names (e.g. google.com). Attackers frequently host phishing pages directly on raw IP addresses to bypass domain registration and reputation checks.",
  },
  {
    id: "punycode",
    label: "Internationalized Domain (Punycode)",
    score: 25,
    check: (url) => url.hostname.toLowerCase().includes("xn--"),
    positive: "Standard character set",
    negative: "Punycode (xn--) detected",
    why: "Punycode allows international characters in web addresses. Attackers exploit this for 'homograph attacks'—swapping Latin letters for identical-looking Cyrillic or Greek characters to impersonate trusted sites.",
  },
  {
    id: "at-symbol",
    label: "Misleading Authority (@ delimiter)",
    score: 25,
    check: (url) => Boolean(url.username || url.password),
    positive: "No embedded credentials",
    negative: "@ symbol detected in URL authority",
    why: "In URL specifications, text before an '@' symbol represents login credentials, not the host. Attackers use 'https://paypal.com@evil-site.com' to deceive users into thinking they are visiting PayPal.",
  },
  {
    id: "brand-bait",
    label: "Brand Impersonation & Login Bait",
    score: 26,
    check: (url) => {
      const host = url.hostname.toLowerCase();
      const actionKeywords = /login|signin|verify|secure|account|update|confirm|password|auth|recovery/i.test(url.href);
      if (!actionKeywords) return false;
      return BRANDS.some((brand) => host.includes(brand.name) && !isOfficialBrandDomain(host, brand.domains));
    },
    positive: "No brand spoofing patterns detected",
    negative: "Brand name combined with sign-in keywords",
    why: "Phishing kits commonly register domains like 'paypal-security-verification.com' or 'appleid-login-support.com' to impersonate well-known companies and capture entered credentials.",
  },
  {
    id: "shortener",
    label: "URL Shortener Service",
    score: 12,
    check: (url) => ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "buff.ly", "ow.ly", "cutt.ly", "rb.gy"].includes(url.hostname.toLowerCase()),
    positive: "Direct destination host",
    negative: "Shortened link redirector",
    why: "URL shorteners conceal the true destination address. Phishers frequently use them in SMS ('smishing') and email to prevent recipients and security filters from inspecting the final landing page.",
  },
  {
    id: "suspicious-terms",
    label: "Urgency & Credential Bait Keywords",
    score: 14,
    check: (url) => /verify|suspend|urgent|credential|wallet|payment|webscr|account-(?:unlock|suspend|verify)|security-alert|pass-expired/i.test(url.href),
    positive: "No obvious urgency terms",
    negative: "High-urgency keywords detected",
    why: "Social engineering relies on panic and urgency ('account suspended', 'verify identity immediately') to bypass rational judgment. Phishing URLs frequently mirror this language in their path.",
  },
  {
    id: "subdomains",
    label: "Excessive Subdomain Depth",
    score: 15,
    check: (url) => url.hostname.split(".").length > 4,
    positive: "Standard subdomain hierarchy",
    negative: "More than 4 subdomain segments",
    why: "Deeply nested subdomains (e.g. login.secure.myaccount.update.attacker.com) are often designed to push the attacker's actual registered domain off-screen in mobile and browser address bars.",
  },
  {
    id: "length",
    label: "Unusually Long URL",
    score: 12,
    check: (url) => url.href.length > 100,
    positive: "Normal character length",
    negative: "Exceeds 100 characters",
    why: "Long URLs are often crafted to hide suspicious domain parameters, embed malicious redirect tokens, or push query strings beyond visible screen limits.",
  },
  {
    id: "encoded",
    label: "Percent-Encoded Obfuscation",
    score: 10,
    check: (url) => (url.href.match(/%[0-9a-f]{2}/gi) || []).length >= 2,
    positive: "Standard plaintext representation",
    negative: "Multiple percent-encoded characters",
    why: "Percent-encoding converts characters into hexadecimal codes (e.g., %2F for '/'). Attackers use heavy encoding to evade keyword-based security scanners.",
  },
  {
    id: "port",
    label: "Non-Standard Port Number",
    score: 12,
    check: (url) => Boolean(url.port && !["80", "443"].includes(url.port)),
    positive: "Standard web port (80/443)",
    negative: "Non-standard port specified",
    why: "Legitimate websites nearly always use the standard web ports (80 for HTTP, 443 for HTTPS). Custom port numbers often indicate temporary test servers or rogue phishing endpoints.",
  },
  {
    id: "hyphens",
    label: "Multiple Domain Hyphens",
    score: 10,
    check: (url) => (url.hostname.match(/-/g) || []).length >= 2,
    positive: "Clean domain structure",
    negative: "Multiple hyphens in domain name",
    why: "Scammers often string multiple keywords together with hyphens (e.g. 'microsoft-office365-login-verify.com') to create convincing lookalike domains.",
  },
];

/* ==========================================================================
   4. URL VALIDATION & NORMALIZATION
   ========================================================================== */

/**
 * Validates and normalizes user input into a parsed URL object.
 * Automatically adds 'https://' protocol if omitted by the user.
 * 
 * @param {string} value - Raw input text from the search box
 * @returns {{ url?: URL, normalizedText?: string, error?: string }}
 */
function parseInput(value) {
  const candidate = value.trim();
  if (!candidate) {
    return { error: "Please enter a URL to analyze." };
  }
  if (/\s/.test(candidate)) {
    return { error: "URLs cannot contain whitespace. Please check and try again." };
  }

  // Prepend https:// if no protocol scheme is present
  const hasScheme = /^[a-z][a-z\d+.-]*:\/\//i.test(candidate);
  const normalizedText = hasScheme ? candidate : `https://${candidate}`;

  let parsedUrl;
  try {
    parsedUrl = new URL(normalizedText);
  } catch {
    return { error: "That does not appear to be a valid web address. Example: https://example.com" };
  }

  if (!["http:", "https:"].includes(parsedUrl.protocol)) {
    return { error: "Only web addresses starting with HTTP or HTTPS can be analyzed." };
  }

  if (!parsedUrl.hostname || !parsedUrl.hostname.includes(".")) {
    return { error: "Please provide a complete web address including domain extension (e.g. example.com)." };
  }

  return { url: parsedUrl, normalizedText };
}

/* ==========================================================================
   5. SECURITY ANALYSIS ENGINE
   ========================================================================== */

/**
 * Maps a 0–100 risk score onto a severity level.
 * Shared by live analysis and normalized history entries so the two
 * can never disagree.
 *
 * @param {number} score
 * @returns {"low"|"medium"|"high"}
 */
function getRiskLevel(score) {
  return score >= 50 ? "high" : score >= 25 ? "medium" : "low";
}

/**
 * Runs all heuristic signal checks against the provided URL.
 * Aggregates weighted scores and determines threat severity level.
 * 
 * @param {URL} url - Parsed URL instance
 * @returns {Object} Comprehensive analysis report
 */
function analyzeUrl(url) {
  const evaluatedSignals = signals.map((signal) => {
    const triggered = signal.check(url);
    const detail = signal.id === "port" && triggered
      ? `Port ${url.port}`
      : triggered ? signal.negative : signal.positive;

    return {
      id: signal.id,
      label: signal.label,
      triggered,
      detail,
      weight: signal.score,
      why: signal.why,
    };
  });

  const rawScore = evaluatedSignals.reduce(
    (total, sig) => total + (sig.triggered ? sig.weight : 0),
    0
  );
  const score = Math.min(100, rawScore);
  const risk = getRiskLevel(score);
  const flaggedCount = evaluatedSignals.filter((s) => s.triggered).length;

  return {
    url: url.href,
    hostname: url.hostname,
    score,
    risk,
    signals: evaluatedSignals,
    flagged: flaggedCount,
    time: new Date().toISOString(),
  };
}

/**
 * Provides human-oriented verdict title, description, and security guidance.
 * 
 * @param {string} risk - "low" | "medium" | "high"
 * @returns {{ title: string, description: string, advice: string }}
 */
function getVerdictDetails(risk) {
  if (risk === "high") {
    return {
      title: "High Risk Detected",
      description: "Multiple strong phishing indicators found. This link exhibits characteristics typical of credential-harvesting attacks.",
      advice: "Do NOT click this link, open attachments, or input passwords/personal data. If received via email or message, report it to your IT security team.",
    };
  }
  if (risk === "medium") {
    return {
      title: "Suspicious — Exercise Caution",
      description: "Some cautionary patterns were identified. The URL anatomy deviates from standard safe conventions.",
      advice: "Independently verify the sender's identity. If you need to access this service, navigate to it manually via bookmarks or official search results.",
    };
  }
  return {
    title: "Low Risk Indicators",
    description: "Few or no common structural phishing patterns were identified in the URL anatomy.",
    advice: "While no obvious structural red flags were found, always verify the source before providing sensitive information or credentials.",
  };
}

/**
 * Returns accessible SVG icon markup for the specified risk level.
 * 
 * @param {string} risk - "low" | "medium" | "high"
 * @returns {string} SVG string
 */
function getVerdictIcon(risk) {
  if (risk === "high" || risk === "medium") {
    return '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 8v5m0 3h.01M10.3 3.9 2.8 17a2 2 0 0 0 1.7 3h15a2 2 0 0 0 1.7-3l-7.5-13.1a2 2 0 0 0-3.4 0Z" /></svg>';
  }
  return '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="m5 12 4.5 4.5L19 7" /></svg>';
}

/* ==========================================================================
   6. STORAGE & HISTORY MANAGER
   ========================================================================== */

/**
 * Validates a single stored history entry and rebuilds any missing data.
 * Legacy or hand-edited entries may lack `signals`/`risk`/`time`; instead of
 * letting those crash rendering, the URL is re-analyzed to restore them.
 *
 * @param {unknown} item
 * @returns {Object|null} Normalized history entry, or null if unusable
 */
function normalizeHistoryItem(item) {
  if (!item || typeof item !== "object") return null;
  if (typeof item.url !== "string" || typeof item.score !== "number" || !Number.isFinite(item.score)) return null;

  let url;
  try {
    url = new URL(item.url);
  } catch {
    return null;
  }
  if (!["http:", "https:"].includes(url.protocol)) return null;

  const score = Math.min(100, Math.max(0, Math.round(item.score)));
  const risk = getRiskLevel(score);

  const storedSignals = Array.isArray(item.signals)
    ? item.signals.filter((sig) => sig
        && typeof sig.id === "string"
        && typeof sig.label === "string"
        && typeof sig.detail === "string"
        && typeof sig.why === "string"
        && typeof sig.triggered === "boolean")
    : [];

  let evaluatedSignals = storedSignals;
  if (evaluatedSignals.length === 0) {
    evaluatedSignals = analyzeUrl(url).signals;
  }

  const time = typeof item.time === "string" && Number.isFinite(new Date(item.time).getTime())
    ? item.time
    : new Date().toISOString();

  return {
    url: url.href,
    hostname: typeof item.hostname === "string" && item.hostname ? item.hostname : url.hostname,
    score,
    risk,
    signals: evaluatedSignals,
    flagged: evaluatedSignals.filter((sig) => sig.triggered).length,
    time,
  };
}

/**
 * Reads scan history array from browser localStorage safely.
 * 
 * @returns {Array<Object>}
 */
function readHistory() {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed)
      ? parsed.map(normalizeHistoryItem).filter(Boolean).slice(0, MAX_HISTORY)
      : [];
  } catch {
    return [];
  }
}

/**
 * Persists updated scan history to localStorage.
 * 
 * @param {Array<Object>} history 
 */
function saveHistory(history) {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(history));
  } catch {
    showToast("Storage quota exceeded or storage disabled; history not saved.");
  }
}

/**
 * Adds an analysis result to the local history, avoiding duplicates.
 * 
 * @param {Object} result 
 */
function recordScan(result) {
  const existing = readHistory().filter((item) => item.url !== result.url);
  existing.unshift(result);
  saveHistory(existing.slice(0, MAX_HISTORY));
  renderHistory();
}

/**
 * Deletes a single history entry by its index.
 * 
 * @param {number} index 
 */
function deleteHistoryItem(index) {
  const history = readHistory();
  if (index >= 0 && index < history.length) {
    const removed = history.splice(index, 1)[0];
    saveHistory(history);
    renderHistory();
    showToast(`Removed "${removed.hostname || 'scan'}" from history`);
  }
}

/* ==========================================================================
   7. UI RENDERING ENGINE
   ========================================================================== */

/**
 * Renders the full analysis results in the DOM.
 * 
 * @param {Object} result - Result from analyzeUrl
 */
function renderResult(result) {
  currentAnalysisResult = result;

  // Defensive defaults: a legacy or partially restored entry must never crash rendering.
  const risk = ["low", "medium", "high"].includes(result.risk) ? result.risk : "low";
  const evaluatedSignals = Array.isArray(result.signals) ? result.signals : [];
  const score = Number.isFinite(result.score) ? Math.min(100, Math.max(0, Math.round(result.score))) : 0;
  const flagged = evaluatedSignals.filter((sig) => sig.triggered).length;
  const verdict = getVerdictDetails(risk);

  verdictCard.dataset.risk = risk;
  verdictIcon.innerHTML = getVerdictIcon(risk);
  riskScore.textContent = score;
  scoreRing.style.setProperty("--score-angle", `${score * 3.6}deg`);

  verdictTitle.textContent = verdict.title;
  verdictDescription.textContent = verdict.description;
  adviceText.textContent = verdict.advice;
  signalCount.textContent = `${flagged} of ${evaluatedSignals.length} indicators flagged`;

  assessedUrl.textContent = result.url;
  resultTime.textContent = formatTime(result.time);
  signalsTotal.textContent = `${flagged} FLAGGED`;

  // Render signal rows with interactive "Why this matters" accordion
  signalList.innerHTML = evaluatedSignals.map((sig, idx) => {
    const isWarn = sig.triggered;
    const isPass = !isWarn && sig.id === "https";
    const stateClass = isWarn ? "warn" : isPass ? "pass" : "neutral";
    const stateIcon = isWarn ? "!" : isPass ? "✓" : "·";

    return `
      <div class="signal-item" id="sig-item-${idx}">
        <div class="signal-row-summary" role="button" tabindex="0" aria-expanded="false" aria-controls="sig-why-${idx}" data-signal-toggle="${idx}">
          <span class="signal-state ${stateClass}" aria-hidden="true">${stateIcon}</span>
          <span class="signal-label">${escapeHtml(sig.label)}</span>
          <span class="signal-detail">${escapeHtml(sig.detail)}</span>
          <span class="signal-chevron" aria-hidden="true">▼</span>
        </div>
        <div class="signal-why" id="sig-why-${idx}">
          <strong>Security Context:</strong> ${escapeHtml(sig.why)}
        </div>
      </div>
    `;
  }).join("");

  resultsSection.hidden = false;
}

/**
 * Renders the recent scan history table or displays the empty state.
 */
function renderHistory() {
  const history = readHistory();
  const count = history.length;

  historyCountBadge.textContent = count;
  mobileHistoryBadge.textContent = count;
  totalScansCounter.textContent = count;
  emptyHistory.hidden = count > 0;

  historyList.innerHTML = history.map((item, index) => {
    const verdict = getVerdictDetails(item.risk).title;
    return `
      <div class="history-row">
        <button type="button" class="history-url" data-history-view="${index}" title="View scan for ${escapeHtml(item.url)}">
          ${escapeHtml(item.hostname || item.url)}
        </button>
        <span class="history-verdict ${item.risk}">
          <i aria-hidden="true"></i>${verdict}
        </span>
        <span class="history-score ${item.risk}">
          ${item.score} / 100
        </span>
        <span class="history-time">
          ${formatTime(item.time)}
        </span>
        <div class="history-actions-cell">
          <button type="button" class="history-btn" data-history-view="${index}" title="Re-inspect this URL" aria-label="Re-inspect URL">
            <svg viewBox="0 0 24 24"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
          </button>
          <button type="button" class="history-btn delete-btn" data-history-delete="${index}" title="Delete from history" aria-label="Delete entry">
            <svg viewBox="0 0 24 24"><polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/></svg>
          </button>
        </div>
      </div>
    `;
  }).join("");
}

/* ==========================================================================
   8. UTILITIES (CLIPBOARD, EXPORT, TIME, ESCAPING)
   ========================================================================== */

/**
 * Displays a non-blocking toast notification banner.
 * 
 * @param {string} message 
 */
function showToast(message) {
  if (!toastElement) return;
  toastElement.textContent = message;
  toastElement.classList.add("show");

  if (toastTimeoutId) clearTimeout(toastTimeoutId);
  toastTimeoutId = setTimeout(() => {
    toastElement.classList.remove("show");
  }, 2800);
}

/**
 * Converts ISO timestamps to readable relative time labels.
 * 
 * @param {string} isoString 
 * @returns {string} e.g. "Just now", "5m ago", "2h ago"
 */
function formatTime(isoString) {
  const elapsed = Math.max(0, Date.now() - new Date(isoString).getTime());
  if (!Number.isFinite(elapsed)) return "—";
  if (elapsed < 60_000) return "Just now";
  if (elapsed < 3_600_000) return `${Math.floor(elapsed / 60_000)}m ago`;
  if (elapsed < 86_400_000) return `${Math.floor(elapsed / 3_600_000)}h ago`;
  return `${Math.floor(elapsed / 86_400_000)}d ago`;
}

/**
 * Escapes unsafe HTML characters to prevent XSS.
 * 
 * @param {string} str 
 * @returns {string}
 */
function escapeHtml(str) {
  return String(str).replace(/[&<>"']/g, (c) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  })[c]);
}

/**
 * Generates a clean, human-readable text report and copies it to clipboard.
 */
async function copyAnalysisReport() {
  if (!currentAnalysisResult) {
    showToast("No active scan report to copy.");
    return;
  }

  const { url, score, risk, flagged, signals: sigs, time } = currentAnalysisResult;
  const verdict = getVerdictDetails(risk);
  const triggeredSignals = sigs.filter((s) => s.triggered);

  const report = [
    `PHISHGUARD THREAT INTELLIGENCE REPORT`,
    `=====================================`,
    `Target URL : ${url}`,
    `Risk Score : ${score} / 100 (${verdict.title.toUpperCase()})`,
    `Assessed At: ${new Date(time).toUTCString()}`,
    `Indicators : ${flagged} flagged of ${sigs.length} checked`,
    ``,
    `FLAGGED INDICATORS:`,
    triggeredSignals.length > 0
      ? triggeredSignals.map((s) => ` • ${s.label}: ${s.detail}`).join("\n")
      : ` • None (Passed standard structural checks)`,
    ``,
    `RECOMMENDED ACTION:`,
    `${verdict.advice}`,
    ``,
    `* Notice: Evaluated on client-side URL structure heuristics without opening the destination.`,
  ].join("\n");

  try {
    await navigator.clipboard.writeText(report);
    showToast("Assessment report copied to clipboard!");
  } catch {
    // Fallback prompt if clipboard permission fails
    copyFallback(report, "Assessment report copied!");
  }
}

/**
 * Copies plain text to clipboard with legacy fallback.
 * 
 * @param {string} text 
 * @param {string} successMessage 
 */
function copyFallback(text, successMessage) {
  const textarea = document.createElement("textarea");
  textarea.value = text;
  textarea.style.position = "fixed";
  textarea.style.opacity = "0";
  document.body.appendChild(textarea);
  textarea.select();
  try {
    document.execCommand("copy");
    showToast(successMessage);
  } catch {
    showToast("Copy failed. Please manually select the text.");
  } finally {
    document.body.removeChild(textarea);
  }
}

/**
 * Exports scan history to a downloadable JSON file.
 */
function exportHistory() {
  const history = readHistory();
  if (history.length === 0) {
    showToast("No history to export.");
    return;
  }

  const dataStr = "data:text/json;charset=utf-8," + encodeURIComponent(JSON.stringify(history, null, 2));
  const downloadAnchor = document.createElement("a");
  downloadAnchor.setAttribute("href", dataStr);
  downloadAnchor.setAttribute("download", `phishguard-history-${new Date().toISOString().slice(0, 10)}.json`);
  document.body.appendChild(downloadAnchor);
  downloadAnchor.click();
  downloadAnchor.remove();
  showToast("Scan history exported as JSON!");
}

/* ==========================================================================
   9. EVENT LISTENERS & USER INTERACTIONS
   ========================================================================== */

/**
 * Handles form submission: validates, displays analyzing state, renders results.
 */
function handleScanSubmit(event) {
  if (event) event.preventDefault();
  errorMessage.textContent = "";

  const parsed = parseInput(input.value);
  if (parsed.error) {
    errorMessage.textContent = parsed.error;
    input.setAttribute("aria-invalid", "true");
    input.focus();
    return;
  }

  input.removeAttribute("aria-invalid");
  // Update input to show the normalized URL if the user omitted protocol
  if (parsed.normalizedText && parsed.normalizedText !== input.value) {
    input.value = parsed.normalizedText;
  }

  // Provide immediate button feedback
  submitBtn.disabled = true;
  buttonLabel.textContent = "Analyzing...";

  setTimeout(() => {
    submitBtn.disabled = false;
    buttonLabel.textContent = "Analyze URL";

    const result = analyzeUrl(parsed.url);
    renderResult(result);
    recordScan(result);

    resultsSection.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }, ANALYSIS_DELAY_MS);
}

// Form submit listener
form.addEventListener("submit", handleScanSubmit);

// Realtime input updates: toggle Clear button and clear errors on typing
input.addEventListener("input", () => {
  if (errorMessage.textContent) {
    errorMessage.textContent = "";
    input.removeAttribute("aria-invalid");
  }
  clearInputBtn.hidden = input.value.length === 0;
});

// Clear input button
clearInputBtn.addEventListener("click", () => {
  input.value = "";
  clearInputBtn.hidden = true;
  errorMessage.textContent = "";
  input.removeAttribute("aria-invalid");
  input.focus();
});

// Quick Paste from Clipboard
pasteBtn.addEventListener("click", async () => {
  try {
    const text = await navigator.clipboard.readText();
    if (text) {
      input.value = text.trim();
      clearInputBtn.hidden = false;
      errorMessage.textContent = "";
      input.focus();
      showToast("Pasted from clipboard!");
    } else {
      showToast("Clipboard is empty.");
    }
  } catch {
    showToast("Clipboard access denied. Please press Ctrl+V / Cmd+V to paste.");
    input.focus();
  }
});

// Example scenario buttons
document.querySelectorAll("[data-example]").forEach((btn) => {
  btn.addEventListener("click", () => {
    input.value = btn.dataset.example;
    clearInputBtn.hidden = false;
    errorMessage.textContent = "";
    input.removeAttribute("aria-invalid");
    input.focus();
    showToast(`Loaded example: ${btn.textContent.trim()}`);
  });
});

// Copy report button
copyReportBtn.addEventListener("click", copyAnalysisReport);

// Copy assessed URL button
copyUrlBtn.addEventListener("click", async () => {
  if (currentAnalysisResult) {
    try {
      await navigator.clipboard.writeText(currentAnalysisResult.url);
      showToast("URL copied to clipboard!");
    } catch {
      copyFallback(currentAnalysisResult.url, "URL copied to clipboard!");
    }
  }
});

// Clear results button
clearResultBtn.addEventListener("click", () => {
  resultsSection.hidden = true;
  currentAnalysisResult = null;
  input.focus();
});

// Clear entire history with friendly confirmation
clearHistoryBtn.addEventListener("click", () => {
  const currentCount = readHistory().length;
  if (currentCount === 0) {
    showToast("History is already empty.");
    return;
  }

  const confirmed = window.confirm("Are you sure you want to clear your local scan history?");
  if (confirmed) {
    try {
      localStorage.removeItem(STORAGE_KEY);
      renderHistory();
      showToast("Scan history cleared.");
    } catch {
      errorMessage.textContent = "Unable to clear browser storage.";
    }
  }
});

// Export history button
exportHistoryBtn.addEventListener("click", exportHistory);

// Accordion toggle on signal breakdown items
function toggleSignalItem(trigger) {
  const item = trigger.closest(".signal-item");
  if (!item) return;
  const isOpen = item.classList.toggle("open");
  trigger.setAttribute("aria-expanded", String(isOpen));
}

signalList.addEventListener("click", (event) => {
  const trigger = event.target.closest("[data-signal-toggle]");
  if (!trigger) return;
  toggleSignalItem(trigger);
});

// Keyboard activation (Enter / Space) for the role="button" accordion rows
signalList.addEventListener("keydown", (event) => {
  if (event.key !== "Enter" && event.key !== " " && event.key !== "Spacebar") return;
  const trigger = event.target.closest("[data-signal-toggle]");
  if (!trigger) return;
  event.preventDefault();
  toggleSignalItem(trigger);
});

// History table interactions (view / delete)
historyList.addEventListener("click", (event) => {
  const viewTrigger = event.target.closest("[data-history-view]");
  if (viewTrigger) {
    const index = Number(viewTrigger.dataset.historyView);
    const item = readHistory()[index];
    if (item) {
      input.value = item.url;
      clearInputBtn.hidden = false;
      errorMessage.textContent = "";
      
      // Directly render and scroll into view for immediate gratification
      renderResult(item);
      resultsSection.scrollIntoView({ behavior: "smooth", block: "nearest" });
      showToast(`Loaded saved assessment for ${item.hostname || 'URL'}`);
    }
    return;
  }

  const deleteTrigger = event.target.closest("[data-history-delete]");
  if (deleteTrigger) {
    const index = Number(deleteTrigger.dataset.historyDelete);
    deleteHistoryItem(index);
  }
});

// Synchronize active sidebar & mobile navigation links on scroll
function setupScrollObserver() {
  const sections = [
    { id: "analyzer", navId: "nav-analyzer", title: "URL analyzer" },
    { id: "history", navId: "nav-history", title: "Scan history" },
    { id: "how-it-works", navId: "nav-how", title: "How it works" },
    { id: "ai-assistant", navId: "nav-ai", title: "AI Security Assistant" },
  ];

  const observer = new IntersectionObserver(
    (entries) => {
      entries.forEach((entry) => {
        if (entry.isIntersecting) {
          const matched = sections.find((s) => s.id === entry.target.id);
          if (matched) {
            // Update sidebar
            document.querySelectorAll(".side-nav .nav-link").forEach((link) => {
              link.classList.toggle("active", link.id === matched.navId);
            });
            // Update mobile nav
            document.querySelectorAll(".mobile-nav-link").forEach((link) => {
              link.classList.toggle("active", link.getAttribute("href") === `#${matched.id}`);
            });
            // Update topbar breadcrumb view title
            if (topbarCurrentView) {
              topbarCurrentView.textContent = matched.title;
            }
          }
        }
      });
    },
    { threshold: 0.25 }
  );

  sections.forEach((sec) => {
    const el = document.getElementById(sec.id);
    if (el) observer.observe(el);
  });
}

/* ==========================================================================
   10. AI SECURITY ADVISOR & CHAT ASSISTANT
   ========================================================================== */

const aiChatMessages = document.querySelector("#ai-chat-messages");
const aiChatForm = document.querySelector("#ai-chat-form");
const aiChatInput = document.querySelector("#ai-chat-input");
const aiExplainResultBtn = document.querySelector("#ai-explain-result-btn");

/**
 * Appends a message bubble to the AI chat container.
 * 
 * @param {string} sender - "user" | "assistant"
 * @param {string} htmlContent - HTML formatted message content
 */
function appendAiMessage(sender, htmlContent) {
  if (!aiChatMessages) return;
  const msgDiv = document.createElement("div");
  msgDiv.className = `ai-msg ${sender}`;
  msgDiv.innerHTML = `<div class="msg-bubble">${htmlContent}</div>`;
  aiChatMessages.appendChild(msgDiv);
  aiChatMessages.scrollTop = aiChatMessages.scrollHeight;
}

/**
 * Generates an intelligent AI response based on user queries or current scan context.
 * 
 * @param {string} query 
 * @returns {string} HTML response
 */
function getAiResponse(query) {
  const q = query.toLowerCase();

  if (q.includes("latest scan") || q.includes("explain my scan") || q.includes("scan score")) {
    if (!currentAnalysisResult) {
      return "You haven't scanned any URLs in this session yet! Enter a URL in the analyzer above and run a scan first, then ask me to explain it.";
    }
    const { url, score, risk, flagged, signals: sigs } = currentAnalysisResult;
    const triggered = sigs.filter((s) => s.triggered);
    
    let explanation = `<strong>Scan Analysis for <code>${escapeHtml(url)}</code>:</strong><br>`;
    explanation += `• Risk Score: <strong>${score}/100</strong> (${risk.toUpperCase()} risk)<br>`;
    explanation += `• Triggered Indicators: ${flagged} of ${sigs.length}<br><br>`;
    
    if (triggered.length > 0) {
    explanation += `<strong>Key Findings:</strong><ul>`;
      triggered.forEach((t) => {
        explanation += `<li><strong>${escapeHtml(t.label)}:</strong> ${escapeHtml(t.why)}</li>`;
      });
      explanation += `</ul>`;
    } else {
      explanation += `<i>No major structural phishing indicators were detected in this URL.</i>`;
    }
    return explanation;
  }

  if (q.includes("homograph") || q.includes("punycode") || q.includes("xn--")) {
    return `<strong>Homograph Attack & Punycode:</strong><br>A homograph attack occurs when attackers register domain names using lookalike characters (such as substituting Cyrillic 'а' for Latin 'a'). Browsers display these as <code>xn--...</code> (Punycode). PhishGuard flags any domain containing <code>xn--</code> to protect you from disguised lookalike domains.`;
  }

  if (q.includes("credential") || q.includes("password") || q.includes("entered") || q.includes("clicked a phishing")) {
    return `<strong>🚨 Credential Compromise Emergency Checklist:</strong><br>` +
           `1. <strong>Disconnect:</strong> Disconnect your device from the internet if malware was downloaded.<br>` +
           `2. <strong>Change Passwords:</strong> Immediately change your password on the affected service and anywhere else you reused that password.<br>` +
           `3. <strong>Enable MFA:</strong> Turn on Multi-Factor Authentication (MFA) immediately.<br>` +
           `4. <strong>Check Accounts:</strong> Review active login sessions, bank statements, or recovery emails for unauthorized changes.`;
  }

  if (q.includes("https") || q.includes("ssl") || q.includes("certificate")) {
    return `<strong>The Role of HTTPS in Phishing:</strong><br>Having HTTPS (the padlock) only means the connection is encrypted—it does <strong>not</strong> mean a website is trustworthy. Modern phishing sites easily obtain free SSL certificates (Let's Encrypt). PhishGuard checks the domain reputation and anatomy, not just whether HTTPS is present.`;
  }

  if (q.includes("how does") || q.includes("work")) {
    return `<strong>How PhishGuard Works:</strong><br>PhishGuard runs 100% locally in your browser. It parses URL components (protocol, hostname, path, parameters) and checks them against 12+ heuristic rules for brand spoofing, urgency keywords, raw IP addresses, and suspicious subdomains without ever visiting the site or leaking your history.`;
  }

  // Default intelligent fallback
  return `That's a great security question! When evaluating unfamiliar links, always inspect the exact domain name right before the first single slash (<code>/</code>), verify HTTPS, and watch out for brand names paired with urgency words. If you have a specific URL you'd like me to review, paste it into the analyzer above!`;
}

// AI chat form submit listener
if (aiChatForm) {
  aiChatForm.addEventListener("submit", (e) => {
    e.preventDefault();
    const text = aiChatInput.value.trim();
    if (!text) return;

    appendAiMessage("user", escapeHtml(text));
    aiChatInput.value = "";

    // Simulate typing delay for realistic AI feel
    setTimeout(() => {
      const responseHtml = getAiResponse(text);
      appendAiMessage("assistant", responseHtml);
    }, 350);
  });
}

// Quick prompt button clicks
document.querySelectorAll(".ai-prompt-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    const promptText = btn.dataset.prompt;
    if (!promptText) return;

    appendAiMessage("user", escapeHtml(promptText));
    
    // Scroll to AI section
    document.querySelector("#ai-assistant").scrollIntoView({ behavior: "smooth", block: "nearest" });

    setTimeout(() => {
      const responseHtml = getAiResponse(promptText);
      appendAiMessage("assistant", responseHtml);
    }, 350);
  });
});

// "Ask AI Security Advisor to analyze this result" button from verdict card
if (aiExplainResultBtn) {
  aiExplainResultBtn.addEventListener("click", () => {
    if (!currentAnalysisResult) {
      showToast("Please run a URL analysis first.");
      return;
    }

    document.querySelector("#ai-assistant").scrollIntoView({ behavior: "smooth", block: "nearest" });
    appendAiMessage("user", "Explain my latest scan score");

    setTimeout(() => {
      const responseHtml = getAiResponse("Explain my latest scan score");
      appendAiMessage("assistant", responseHtml);
    }, 350);
  });
}


/* ==========================================================================
   10. INITIALIZATION
   ========================================================================== */

renderHistory();
setupScrollObserver();
