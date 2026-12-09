"use strict";

const STORAGE_KEY = "phishguard.scan-history.v1";
const MODEL_STORAGE_KEY = "phishguard.scoring-model.v1";
const MAX_HISTORY = 50;

const form = document.querySelector("#scan-form");
const input = document.querySelector("#url-input");
const submitBtn = document.querySelector("#submit-btn");
const buttonLabel = document.querySelector("#button-label");
const clearInputBtn = document.querySelector("#clear-input-btn");
const pasteBtn = document.querySelector("#paste-btn");
const errorMessage = document.querySelector("#form-error");
const scoringModelSelect = document.querySelector("#scoring-model");

const resultsSection = document.querySelector("#results");
const verdictCard = document.querySelector("#verdict-card");
const verdictIcon = document.querySelector("#verdict-icon");
const verdictTitle = document.querySelector("#verdict-title");
const verdictDescription = document.querySelector("#verdict-description");
const adviceText = document.querySelector("#advice-text");
const riskScore = document.querySelector("#risk-score");
const scoreRing = document.querySelector("#score-ring");
const signalCount = document.querySelector("#signal-count");
const scoreMode = document.querySelector("#score-mode");
const scoreMethodNote = document.querySelector("#score-method-note");
const liveCheckStatus = document.querySelector("#live-check-status");
const assessedUrl = document.querySelector("#assessed-url");
const urlAnatomy = document.querySelector("#url-anatomy");
const urlAnatomyExplanation = document.querySelector("#url-anatomy-explanation");
const resultTime = document.querySelector("#result-time");
const signalsTotal = document.querySelector("#signals-total");
const signalList = document.querySelector("#signal-list");
const essentialChecklistStatus = document.querySelector("#checklist-status");
const essentialChecklistList = document.querySelector("#essential-checklist-list");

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

const referenceSummaryText = document.querySelector("#reference-summary-text");
const referencePanel = document.querySelector("#reference-panel");
const refTabs = document.querySelectorAll(".ref-tab");

let currentResult = null;
let toastTimer = null;
let trainedModel = null;
let memoryHistory = [];
let modelLoadMessage = "No trained model is loaded; hand-tuned rule weights are active.";

function readSelectedModel() {
  try {
    return localStorage.getItem(MODEL_STORAGE_KEY);
  } catch {
    return null;
  }
}

function saveSelectedModel(mode) {
  try {
    localStorage.setItem(MODEL_STORAGE_KEY, mode);
  } catch {
    // The in-memory selector value remains usable when storage is unavailable.
  }
}

const FEATURE_IDS = [
  "https", "punycode", "brand", "shortener",
  "urgency", "length", "encoding", "hyphens",
];

const BRANDS = [
  ["paypal", ["paypal.com", "paypal.me"]],
  ["google", ["google.com"]],
  ["apple", ["apple.com", "icloud.com"]],
  ["microsoft", ["microsoft.com", "microsoftonline.com", "live.com", "office.com"]],
  ["amazon", ["amazon.com", "amazon.co.uk"]],
  ["netflix", ["netflix.com"]],
  ["facebook", ["facebook.com", "fb.com"]],
  ["instagram", ["instagram.com"]],
];

const MULTI_PART_PUBLIC_SUFFIXES = new Set([
  "ac.uk", "co.uk", "gov.uk", "ltd.uk", "me.uk", "net.uk", "org.uk", "plc.uk", "sch.uk",
  "asn.au", "com.au", "edu.au", "gov.au", "id.au", "net.au", "org.au",
  "ac.jp", "co.jp", "go.jp", "ne.jp", "or.jp",
  "ac.nz", "co.nz", "geek.nz", "govt.nz", "net.nz", "org.nz",
  "com.br", "net.br", "org.br",
  "com.cn", "net.cn", "org.cn", "gov.cn",
  "com.hk", "net.hk", "org.hk",
  "com.sg", "net.sg", "org.sg",
  "co.in", "firm.in", "gen.in", "ind.in", "net.in", "org.in",
  "com.mx", "com.tr", "com.tw", "co.za",
]);

const ICONS = {
  check: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="m5 12 4.5 4.5L19 7"/></svg>',
  alert: '<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M12 8v5m0 3h.01"/></svg>',
  minus: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M7 12h10"/></svg>',
  chevron: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="m6 9 6 6 6-6"/></svg>',
  inspect: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M7 17 17 7M9 7h8v8"/></svg>',
  trash: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M18 6 6 18M6 6l12 12"/></svg>',
};

const REFERENCE_TOPICS = {
  domain: {
    title: "Read the registered domain right-to-left before the first slash",
    body: "In a host like <code>paypal.com.account-verify.example</code>, the registered domain is <code>account-verify.example</code>. Everything before it is a subdomain controlled by that site's owner.",
  },
  punycode: {
    title: "Punycode (xn--) encodes non-ASCII characters in domain names",
    body: "Internationalized domains are valid for non-Latin scripts, but attackers also register lookalike characters (homograph attacks) that encode to an <code>xn--</code> prefix to mimic trusted brands.",
  },
  https: {
    title: "HTTPS encrypts transit but does not verify legitimacy",
    body: "Free TLS certificates are issued automatically for any domain an attacker registers. A padlock only confirms transport encryption, not that the site belongs to the organization it claims.",
  },
  compromise: {
    title: "Steps if you entered credentials on a suspected site",
    body: "<ul><li>Change the password directly on the official site using a known bookmark or typed domain.</li><li>Enable multi-factor authentication on that account.</li><li>Replace the same password anywhere else it was reused.</li><li>Review recent sign-ins, forwarding rules, and payment activity.</li></ul>",
  },
};

function escapeHtml(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function isOfficialBrandDomain(host, domains) {
  return domains.some((domain) => host === domain || host.endsWith("." + domain));
}

function parseInput(value) {
  const candidate = value.trim();
  if (!candidate) return { error: "Please enter a URL to analyze." };
  if (/\s/.test(candidate)) return { error: "URLs cannot contain whitespace." };

  const normalized = /^[a-z][a-z\d+.-]*:\/\//i.test(candidate) ? candidate : "https://" + candidate;
  let url;
  try {
    url = new URL(normalized);
  } catch {
    return { error: "That is not a valid web address. Example: https://example.com" };
  }

  if (!["http:", "https:"].includes(url.protocol)) {
    return { error: "Only HTTP or HTTPS web addresses can be analyzed." };
  }
  if (!url.hostname || !url.hostname.includes(".")) {
    return { error: "Please provide a complete domain, for example example.com." };
  }
  return { url, normalized };
}

function analyzeUrl(url, modelOverride = trainedModel) {
  const host = url.hostname.toLowerCase();
  const href = url.href;
  const rules = [
    {
      id: "https",
      label: "Secure connection (HTTPS)",
      flagged: url.protocol !== "https:",
      weight: 15,
      positive: "HTTPS enabled",
      negative: "Insecure (no HTTPS)",
      why: "HTTPS encrypts traffic, but an HTTPS padlock does not by itself prove that a site is trustworthy.",
    },
    {
      id: "punycode",
      label: "Internationalized domain",
      flagged: host.includes("xn--"),
      weight: 25,
      positive: "Standard character set",
      negative: "Punycode (xn--) detected",
      why: "Punycode can disguise lookalike characters in homograph attacks.",
    },
    {
      id: "brand",
      label: "Brand impersonation",
      flagged: /login|signin|verify|secure|account|update/i.test(href) &&
        BRANDS.some(([name, domains]) => host.includes(name) && !isOfficialBrandDomain(host, domains)),
      weight: 26,
      positive: "No brand spoofing pattern",
      negative: "Brand name with login bait",
      why: "Lookalike domains often combine trusted brand names with account or verification terms.",
    },
    {
      id: "shortener",
      label: "URL shortener",
      flagged: ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "buff.ly", "ow.ly", "cutt.ly", "rb.gy"].includes(host),
      weight: 12,
      positive: "Direct destination host",
      negative: "Shortened-link redirector",
      why: "Shorteners conceal the final destination.",
    },
    {
      id: "urgency",
      label: "Urgency keywords",
      flagged: /verify|suspend|urgent|credential|wallet|payment|security-alert|pass-expired/i.test(href),
      weight: 14,
      positive: "No obvious urgency terms",
      negative: "Urgency keywords detected",
      why: "Urgency language is commonly used to pressure people into unsafe decisions.",
    },
    {
      id: "length",
      label: "URL length",
      flagged: href.length > 100,
      weight: 12,
      positive: "Normal character length",
      negative: "Exceeds 100 characters",
      why: "Very long URLs can hide suspicious parameters or redirects.",
    },
    {
      id: "encoding",
      label: "Percent-encoding",
      flagged: (href.match(/%[0-9a-f]{2}/gi) || []).length >= 2,
      weight: 10,
      positive: "Standard plaintext representation",
      negative: "Multiple encoded characters",
      why: "Heavy encoding can be used to evade keyword inspection.",
    },
    {
      id: "hyphens",
      label: "Domain hyphens",
      flagged: (host.match(/-/g) || []).length >= 2,
      weight: 10,
      positive: "Clean domain structure",
      negative: "Multiple hyphens in domain",
      why: "Phishing domains often combine brand and account terms with multiple hyphens.",
    },
  ];

  const mode = modelOverride ? "learned" : "hand-tuned";
  let score;
  let probability = null;
  let linearScore = null;

  if (modelOverride) {
    linearScore = modelOverride.intercept;
    rules.forEach((rule) => {
      rule.contribution = rule.flagged ? modelOverride.weights[rule.id] : 0;
      rule.learnedWeight = modelOverride.weights[rule.id];
      rule.learnedPriority = modelOverride.risk_priorities
        ? modelOverride.risk_priorities[rule.id]
        : null;
      linearScore += rule.contribution;
    });
    probability = linearScore >= 0
      ? 1 / (1 + Math.exp(-linearScore))
      : Math.exp(linearScore) / (1 + Math.exp(linearScore));
    score = Math.min(95, Math.max(5, Math.round(probability * 100)));
  } else {
    score = Math.min(100, rules.reduce((total, rule) => total + (rule.flagged ? rule.weight : 0), 0));
  }

  const risk = modelOverride
    ? probability >= modelOverride.decision_threshold ? "high" : score >= 25 ? "medium" : "low"
    : score >= 50 ? "high" : score >= 25 ? "medium" : "low";

  return {
    url: href,
    hostname: host,
    score,
    risk,
    scoreMode: mode,
    probability,
    linearScore,
    intercept: modelOverride ? modelOverride.intercept : null,
    flagged: rules.filter((rule) => rule.flagged).length,
    checks: rules,
    time: new Date().toISOString(),
  };
}

function isValidTrainedModel(model) {
  return model &&
    model.schema_version === 1 &&
    model.status === "trained" &&
    model.algorithm === "logistic_regression" &&
    Array.isArray(model.feature_ids) &&
    model.feature_ids.length === FEATURE_IDS.length &&
    model.feature_ids.every((id, index) => id === FEATURE_IDS[index]) &&
    Number.isFinite(model.intercept) &&
    Number.isFinite(model.decision_threshold) &&
    model.decision_threshold > 0 &&
    model.decision_threshold < 1 &&
    model.weights &&
    typeof model.weights === "object" &&
    FEATURE_IDS.every((id) => Number.isFinite(model.weights[id])) &&
    model.risk_priorities &&
    typeof model.risk_priorities === "object" &&
    FEATURE_IDS.every((id) =>
      ["critical", "high", "moderate", "low"].includes(model.risk_priorities[id])
    );
}

async function loadScoringModel() {
  if (location.protocol === "file:") {
    modelLoadMessage = "Hand-tuned weights are active. Serve this folder locally to load model.json.";
    scoringModelSelect.querySelector('option[value="learned"]').disabled = true;
    scoringModelSelect.value = "hand-tuned";
    saveSelectedModel("hand-tuned");
    return;
  }

  try {
    const response = await fetch("./model.json", { cache: "no-store" });
    if (!response.ok) throw new Error("HTTP " + response.status);
    const model = await response.json();

    if (model && model.status === "untrained") {
      modelLoadMessage = "No trained model is available; hand-tuned weights are active. Train one from labeled URLs.";
      scoringModelSelect.querySelector('option[value="learned"]').disabled = true;
      scoringModelSelect.value = "hand-tuned";
      saveSelectedModel("hand-tuned");
      return;
    }
    if (!isValidTrainedModel(model)) {
      throw new Error("model.json has an unsupported or invalid model schema");
    }

    trainedModel = model;
    modelLoadMessage = "A locally trained logistic-regression model is active.";
    const savedModel = readSelectedModel();
    scoringModelSelect.value = savedModel === "hand-tuned" ? "hand-tuned" : "learned";
  } catch (error) {
    console.error("Could not load the local scoring model.", error);
    modelLoadMessage = "Could not load model.json (" + error.message + "); hand-tuned weights remain active.";
    scoringModelSelect.querySelector('option[value="learned"]').disabled = true;
    scoringModelSelect.value = "hand-tuned";
    saveSelectedModel("hand-tuned");
  }
}

const modelReady = loadScoringModel();

scoringModelSelect.addEventListener("change", () => {
  const mode = scoringModelSelect.value;
  saveSelectedModel(mode);
  showToast(mode === "learned"
    ? "Trained logistic-regression model selected"
    : "Hand-tuned baseline selected");
});

function verdictDetails(risk) {
  if (risk === "high") {
    return {
      title: "High risk detected",
      description: "Multiple strong structural phishing indicators were found.",
      advice: "Do not open the link or enter credentials. Report it to your security team.",
    };
  }
  if (risk === "medium") {
    return {
      title: "Moderate risk — verify first",
      description: "Some URL patterns deviate from standard conventions.",
      advice: "Verify the sender and navigate to the service manually.",
    };
  }
  return {
    title: "Low risk indicators",
    description: "Few or no common structural phishing patterns were identified.",
    advice: "Verify the source through a known channel before entering sensitive information.",
  };
}

function formatTime(iso) {
  const elapsed = Math.max(0, Date.now() - new Date(iso).getTime());
  if (elapsed < 60000) return "Just now";
  if (elapsed < 3600000) return Math.floor(elapsed / 60000) + "m ago";
  if (elapsed < 86400000) return Math.floor(elapsed / 3600000) + "h ago";
  return Math.floor(elapsed / 86400000) + "d ago";
}

function displayScore(result) {
  if (result && result.scoreMode === "learned") {
    return Math.min(95, Math.max(5, Number(result.score) || 5));
  }
  return Number(result.score) || 0;
}

async function checkLiveThreat(url) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 12000);
  try {
    const response = await fetch("/api/check-url", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
      signal: controller.signal,
      cache: "no-store",
    });
    const payload = await response.json();
    if (!response.ok) {
      throw new Error(payload.message || payload.error || "Live check returned HTTP " + response.status + ".");
    }
    if (!["clean", "dangerous"].includes(payload.status)) {
      throw new Error("The live-check service returned an unexpected result.");
    }
    return payload;
  } catch (error) {
    return {
      status: "error",
      message: error.name === "AbortError"
        ? "The live threat check timed out."
        : error.message || "The live threat check could not be completed.",
    };
  } finally {
    clearTimeout(timeout);
  }
}

function showToast(message) {
  if (!toastElement) return;
  toastElement.textContent = message;
  toastElement.classList.add("show");
  if (toastTimer) clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toastElement.classList.remove("show"), 2500);
}

function updateReferenceSummary(result) {
  if (!referenceSummaryText) return;
  if (!result) {
    referenceSummaryText.textContent = "Run a URL check above to summarize its score and flagged indicators here.";
    return;
  }
  const flaggedLabels = result.checks.filter((check) => check.flagged).map((check) => check.label);
  const summary = flaggedLabels.length
    ? "Flagged checks: " + flaggedLabels.join(", ") + "."
    : "No structural checks were flagged.";
  const liveSummary = result.liveCheck && result.liveCheck.status === "dangerous"
    ? " Google Safe Browsing also found a known threat."
    : result.liveCheck && result.liveCheck.status === "clean"
      ? " Google Safe Browsing found no known threat; this is not a safety guarantee."
      : result.liveCheck && result.liveCheck.status === "error"
        ? " Live reputation lookup was unavailable."
        : "";
  referenceSummaryText.innerHTML =
    "<code>" + escapeHtml(result.hostname) + "</code> scored <strong>" + result.score + "/100</strong> (" +
    result.flagged + " of " + result.checks.length + " indicators). " + escapeHtml(summary + liveSummary);
}

function indicatorPriority(check, scoreMode) {
  let value = check.weight;
  if (scoreMode === "learned" && typeof check.learnedWeight === "number") {
    value = check.learnedWeight;
  }

  if (scoreMode === "learned") {
    const savedPriority = typeof check.learnedPriority === "string"
      ? check.learnedPriority
      : null;
    if (savedPriority) {
      return {
        label: savedPriority.charAt(0).toUpperCase() + savedPriority.slice(1),
        className: savedPriority,
      };
    }
    if (value >= 7) return { label: "Critical", className: "critical" };
    if (value >= 3) return { label: "High", className: "high" };
    if (value >= 1) return { label: "Moderate", className: "moderate" };
    return { label: "Low", className: "low" };
  }

  if (value >= 25) return { label: "Critical", className: "critical" };
  if (value >= 14) return { label: "High", className: "high" };
  if (value >= 12) return { label: "Moderate", className: "moderate" };
  return { label: "Low", className: "low" };
}

function renderResult(result) {
  currentResult = result;
  const hasLiveThreat = result.liveCheck && result.liveCheck.status === "dangerous";
  const details = hasLiveThreat
    ? {
      title: "Known threat — do not open",
      description: "Google Safe Browsing identifies this URL as a known threat.",
      advice: "Do not open the link or enter information. Report it to your security team.",
    }
    : verdictDetails(result.risk);
  const boundedScore = displayScore(result);
  result.score = boundedScore;
  verdictCard.dataset.risk = result.risk;
  verdictIcon.innerHTML = result.risk === "low"
    ? ICONS.check
    : '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 8v5m0 3h.01M10.3 3.9 2.8 17a2 2 0 0 0 1.7 3h15a2 2 0 0 0 1.7-3l-7.5-13.1a2 2 0 0 0-3.4 0Z"/></svg>';
  riskScore.textContent = boundedScore;
  scoreRing.style.setProperty("--score-angle", (boundedScore * 3.6) + "deg");
  verdictTitle.textContent = details.title;
  verdictDescription.textContent = details.description;

  const isLearnedResult = result.scoreMode === "learned";
  scoreMode.textContent = isLearnedResult ? "Learned logistic regression" : "Hand-tuned baseline";
  scoreMethodNote.textContent = isLearnedResult
    ? "Estimated phishing probability = sigmoid(" + result.intercept.toFixed(2) +
      " base log-odds + active rule contributions). The displayed score is bounded from 5–95 to avoid overstating certainty."
    : result.scoreMode === "hand-tuned"
      ? trainedModel
        ? "This saved scan used hand-tuned weights; new scans use the loaded logistic-regression model."
        : modelLoadMessage
      : "This saved scan predates scoring-mode metadata and used the hand-tuned baseline.";
  scoreMethodNote.textContent += " Numeric score reflects local scoring; live reputation is shown separately.";
  if (result.liveCheck && result.liveCheck.status === "dangerous") {
    scoreMethodNote.textContent += " The live threat match independently raises the verdict.";
  } else if (result.liveCheck && result.liveCheck.status === "error") {
    scoreMethodNote.textContent += " Live lookup was unavailable; verdict uses local scoring only.";
  }
  liveCheckStatus.dataset.status = result.liveCheck ? result.liveCheck.status : "unavailable";
  if (!result.liveCheck) {
    liveCheckStatus.textContent = "No live check is stored for this earlier scan.";
  } else if (result.liveCheck.status === "dangerous") {
    const types = result.liveCheck.threat_types && result.liveCheck.threat_types.length
      ? " Threat type: " + result.liveCheck.threat_types.join(", ") + "."
      : "";
    liveCheckStatus.textContent = "Google Safe Browsing: known threat found." + types;
  } else if (result.liveCheck.status === "clean") {
    liveCheckStatus.textContent = "Google Safe Browsing: no known threat found. This does not guarantee the URL is safe.";
  } else {
    liveCheckStatus.textContent = "Live threat check unavailable: " +
      (result.liveCheck.message || "local scoring only.");
  }

  adviceText.textContent = details.advice;
  signalCount.textContent = result.flagged + " of " + result.checks.length + " indicators flagged";
  assessedUrl.textContent = result.url;
  renderUrlAnatomy(new URL(result.url));
  resultTime.textContent = formatTime(result.time);
  signalsTotal.textContent = result.flagged + " / " + result.checks.length + " flagged";

  signalList.innerHTML = result.checks.map((check, index) => {
    const stateClass = check.flagged ? "warn" : check.id === "https" ? "pass" : "neutral";
    const stateIcon = check.flagged ? ICONS.alert : check.id === "https" ? ICONS.check : ICONS.minus;
    const statusText = check.flagged ? "Flagged" : "Passed";
    const priority = indicatorPriority(check, result.scoreMode);
    const contribution = result.scoreMode === "learned"
      ? '<small class="signal-contribution ' + (check.contribution < 0 ? "negative" : "positive") + '">' +
        (check.contribution >= 0 ? "+" : "") + check.contribution.toFixed(2) + ' log-odds</small>'
      : "";
    return '<div class="signal-item">' +
      '<div class="signal-row-summary" role="button" tabindex="0" data-signal-toggle="' + index + '" aria-expanded="false">' +
      '<span class="signal-number">' + String(index + 1).padStart(2, "0") + '</span>' +
      '<span class="signal-state ' + stateClass + '">' + stateIcon + '</span>' +
      '<span class="signal-label">' + escapeHtml(check.label) +
      '<small>' + escapeHtml(check.flagged ? check.negative : check.positive) + '</small></span>' +
      '<span class="signal-priority ' + priority.className + '">Priority: ' + priority.label + '</span>' +
      '<span class="signal-status ' + (check.flagged ? "flagged" : "passed") + '">' + statusText + '</span>' +
      '<span class="signal-detail">' + contribution + '</span>' +
      '<span class="signal-chevron">' + ICONS.chevron + '</span></div>' +
      '<div class="signal-why"><strong>Why this check matters:</strong> ' + escapeHtml(check.why) + '</div></div>';
  }).join("");

  essentialChecklistStatus.textContent = result.flagged + " / " + result.checks.length + " flagged";
  essentialChecklistList.innerHTML = result.checks.map((check, index) => {
    const statusClass = check.flagged ? "flagged" : "passed";
    const statusText = check.flagged ? "Flagged" : "Passed";
    const priority = indicatorPriority(check, result.scoreMode);
    return '<div class="essential-checklist-item ' + statusClass + '">' +
      '<span>' + String(index + 1).padStart(2, "0") + '</span>' +
      '<strong>' + escapeHtml(check.label) + '</strong>' +
      '<small>' + priority.label + ' priority</small>' +
      '<b>' + statusText + '</b></div>';
  }).join("");

  updateReferenceSummary(result);
  resultsSection.hidden = false;
}

function renderUrlAnatomy(url) {
  const hostname = url.hostname.toLowerCase();
  const isIpAddress = hostname.startsWith("[") || /^\d{1,3}(?:\.\d{1,3}){3}$/.test(hostname);
  const normalizedHostname = hostname.replace(/\.$/, "");
  const labels = normalizedHostname.split(".");
  const publicSuffix = labels.slice(-2).join(".");
  const suffixLabelCount = MULTI_PART_PUBLIC_SUFFIXES.has(publicSuffix) ? 2 : 1;
  const registeredLabelCount = isIpAddress
    ? labels.length
    : Math.min(labels.length, suffixLabelCount + 1);
  const subdomains = isIpAddress ? "" : labels.slice(0, -registeredLabelCount).join(".");
  const registeredDomain = isIpAddress
    ? normalizedHostname
    : labels.slice(-registeredLabelCount).join(".") + (hostname.endsWith(".") ? "." : "");

  urlAnatomy.replaceChildren();

  const appendPart = (name, value, className) => {
    if (!value) return;
    const part = document.createElement("span");
    part.className = "anatomy-part " + className;
    part.dataset.part = name;
    part.setAttribute("aria-label", name + ": " + value);
    part.textContent = value;
    urlAnatomy.appendChild(part);
  };

  appendPart("Scheme", url.protocol + "//", "scheme");
  if (url.username || url.password) {
    appendPart("Embedded credentials", url.username + (url.password ? ":" + url.password : "") + "@", "credentials");
  }
  if (subdomains) appendPart("Subdomains", subdomains + ".", "subdomains");
  appendPart(isIpAddress ? "IP address" : "Registered domain", registeredDomain, "registered-domain");
  if (url.port) appendPart("Port", ":" + url.port, "port");
  appendPart("Path", url.pathname, "path");
  appendPart("Query", url.search, "query");
  appendPart("Fragment", url.hash, "fragment");

  if (isIpAddress) {
    urlAnatomyExplanation.textContent = "This URL uses an IP address rather than a registered domain.";
  } else if (subdomains) {
    urlAnatomyExplanation.textContent = "The registered domain is " + registeredDomain + ". " +
      subdomains + " is only a subdomain; it does not change which domain the site belongs to.";
  } else {
    urlAnatomyExplanation.textContent = "The registered domain is " + registeredDomain + ".";
  }
}

function readHistory() {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (raw === null) return memoryHistory;
    const data = JSON.parse(raw);
    if (Array.isArray(data)) {
      memoryHistory = data.map((item) => {
        if (item && item.scoreMode === "learned") {
          item.score = displayScore(item);
        }
        return item;
      });
      try {
        localStorage.setItem(STORAGE_KEY, JSON.stringify(memoryHistory));
      } catch {
        // The normalized in-memory history remains usable.
      }
      return memoryHistory;
    }
    return memoryHistory;
  } catch {
    return memoryHistory;
  }
}

function saveHistory(history) {
  memoryHistory = Array.isArray(history) ? history.slice(0, MAX_HISTORY) : [];
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(memoryHistory));
  } catch {
    showToast("Browser storage is unavailable; keeping history in memory.");
  }
  return memoryHistory;
}

function renderHistory(items) {
  const history = Array.isArray(items) ? items : readHistory();
  if (historyCountBadge) historyCountBadge.textContent = String(history.length);
  if (mobileHistoryBadge) mobileHistoryBadge.textContent = String(history.length);
  if (totalScansCounter) totalScansCounter.textContent = String(history.length);
  if (emptyHistory) emptyHistory.hidden = history.length > 0;

  historyList.innerHTML = history.map((item, index) => {
    const risk = ["low", "medium", "high"].includes(item.risk) ? item.risk : "low";
    const title = verdictDetails(risk).title;
    const boundedScore = displayScore(item);
    return '<div class="history-row">' +
      '<button type="button" class="history-url" data-history-view="' + index + '">' + escapeHtml(item.hostname || item.url) + '</button>' +
      '<span class="history-verdict ' + risk + '"><i></i>' + escapeHtml(title) + '</span>' +
      '<span class="history-score ' + risk + '">' + boundedScore + ' / 100</span>' +
      '<span class="history-time">' + formatTime(item.time) + '</span>' +
      '<div class="history-actions-cell">' +
      '<button type="button" class="history-btn" data-history-view="' + index + '" title="Inspect again" aria-label="Inspect again">' + ICONS.inspect + '</button>' +
      '<button type="button" class="history-btn delete-btn" data-history-delete="' + index + '" title="Delete" aria-label="Delete">' + ICONS.trash + '</button>' +
      '</div></div>';
  }).join("");
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  errorMessage.textContent = "";
  const parsed = parseInput(input.value);
  if (parsed.error) {
    errorMessage.textContent = parsed.error;
    input.setAttribute("aria-invalid", "true");
    input.focus();
    return;
  }
  input.removeAttribute("aria-invalid");
  input.value = parsed.normalized;
  submitBtn.disabled = true;
  buttonLabel.textContent = "Checking";
  try {
    await modelReady;
    const selectedModel = scoringModelSelect.value === "learned" && trainedModel
      ? trainedModel
      : null;
    const result = analyzeUrl(parsed.url, selectedModel);
    result.liveCheck = await checkLiveThreat(result.url);
    if (result.liveCheck.status === "dangerous") result.risk = "high";
    renderResult(result);
    const history = readHistory().filter((item) => item.url !== result.url);
    history.unshift(result);
    const saved = saveHistory(history);
    renderHistory(saved);
    resultsSection.scrollIntoView({ behavior: "smooth", block: "nearest" });
  } finally {
    submitBtn.disabled = false;
    buttonLabel.textContent = "Analyze URL";
  }
});

input.addEventListener("input", () => {
  clearInputBtn.hidden = input.value.length === 0;
  if (errorMessage.textContent) {
    errorMessage.textContent = "";
    input.removeAttribute("aria-invalid");
  }
});

clearInputBtn.addEventListener("click", () => {
  input.value = "";
  clearInputBtn.hidden = true;
  errorMessage.textContent = "";
  input.focus();
});

pasteBtn.addEventListener("click", async () => {
  try {
    const text = await navigator.clipboard.readText();
    if (text) {
      input.value = text.trim();
      clearInputBtn.hidden = false;
      input.focus();
      showToast("Pasted from clipboard");
    } else {
      showToast("Clipboard is empty");
    }
  } catch {
    showToast("Clipboard access denied; press Ctrl+V to paste");
  }
});

document.querySelectorAll("[data-example]").forEach((button) => {
  button.addEventListener("click", () => {
    input.value = button.dataset.example;
    clearInputBtn.hidden = false;
    input.focus();
  });
});

copyReportBtn.addEventListener("click", async () => {
  if (!currentResult) return;
  const details = currentResult.liveCheck && currentResult.liveCheck.status === "dangerous"
    ? { title: "Known threat — do not open" }
    : verdictDetails(currentResult.risk);
  const scoreSummary = currentResult.scoreMode === "learned"
    ? "Bounded phishing-risk score: " + currentResult.score + "/100\nUnderlying phishing probability: " +
      (currentResult.probability * 100).toFixed(1) + "%\nScoring method: Logistic regression"
    : "Heuristic score: " + currentResult.score + "/100\nScoring method: Hand-tuned baseline";
  const contributions = currentResult.scoreMode === "learned"
    ? "\nTriggered rule contributions:\n" + currentResult.checks
      .filter((check) => check.flagged)
      .map((check) => "  " + check.label + ": " +
        (check.contribution >= 0 ? "+" : "") + check.contribution.toFixed(2) + " log-odds")
      .join("\n")
    : "";
  const liveSummary = currentResult.liveCheck
    ? "\nGoogle Safe Browsing: " + (
      currentResult.liveCheck.status === "dangerous"
        ? "Known threat found (" + ((currentResult.liveCheck.threat_types || []).join(", ") || "threat type not specified") + ")"
        : currentResult.liveCheck.status === "clean"
          ? "No known threat found; this is not a safety guarantee"
          : "Unavailable — " + (currentResult.liveCheck.message || "local score only")
    )
    : "\nGoogle Safe Browsing: Not checked";
  const text = "PhishGuard Report\nURL: " + currentResult.url + "\n" + scoreSummary +
    "\nAssessment: " + details.title + liveSummary + contributions;
  try {
    await navigator.clipboard.writeText(text);
    showToast("Report copied");
  } catch {
    showToast("Could not copy report");
  }
});

copyUrlBtn.addEventListener("click", async () => {
  if (!currentResult) return;
  try {
    await navigator.clipboard.writeText(currentResult.url);
    showToast("URL copied");
  } catch {
    showToast("Could not copy URL");
  }
});

clearResultBtn.addEventListener("click", () => {
  resultsSection.hidden = true;
  currentResult = null;
  updateReferenceSummary(null);
  input.focus();
});

clearHistoryBtn.addEventListener("click", () => {
  if (readHistory().length === 0) {
    showToast("History is already empty");
  } else if (window.confirm("Clear all scan history?")) {
    memoryHistory = [];
    try {
      localStorage.removeItem(STORAGE_KEY);
    } catch {
      // Ignore storage errors; memoryHistory is already cleared.
    }
    renderHistory([]);
    showToast("History cleared");
  }
});

exportHistoryBtn.addEventListener("click", () => {
  const history = readHistory();
  if (!history.length) {
    showToast("No history to export");
    return;
  }
  const link = document.createElement("a");
  link.href = "data:text/json;charset=utf-8," + encodeURIComponent(JSON.stringify(history, null, 2));
  link.download = "phishguard-history.json";
  document.body.appendChild(link);
  link.click();
  link.remove();
});

function toggleSignalRow(trigger) {
  const item = trigger.closest(".signal-item");
  const open = item.classList.toggle("open");
  trigger.setAttribute("aria-expanded", String(open));
}

signalList.addEventListener("click", (event) => {
  const trigger = event.target.closest("[data-signal-toggle]");
  if (trigger) toggleSignalRow(trigger);
});

signalList.addEventListener("keydown", (event) => {
  if (event.key !== "Enter" && event.key !== " ") return;
  const trigger = event.target.closest("[data-signal-toggle]");
  if (!trigger) return;
  event.preventDefault();
  toggleSignalRow(trigger);
});

historyList.addEventListener("click", (event) => {
  const deleteTrigger = event.target.closest("[data-history-delete]");
  if (deleteTrigger) {
    const history = readHistory().slice();
    history.splice(Number(deleteTrigger.dataset.historyDelete), 1);
    const saved = saveHistory(history);
    renderHistory(saved);
    return;
  }
  const viewTrigger = event.target.closest("[data-history-view]");
  if (viewTrigger) {
    const item = readHistory()[Number(viewTrigger.dataset.historyView)];
    if (!item) return;
    input.value = item.url;
    clearInputBtn.hidden = false;
    renderResult(item);
    resultsSection.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }
});

refTabs.forEach((tab) => {
  tab.addEventListener("click", () => {
    const topic = REFERENCE_TOPICS[tab.dataset.refTopic];
    if (!topic || !referencePanel) return;
    refTabs.forEach((btn) => {
      const selected = btn === tab;
      btn.classList.toggle("active", selected);
      btn.setAttribute("aria-selected", String(selected));
    });
    referencePanel.innerHTML = "<strong>" + topic.title + "</strong><p>" + topic.body + "</p>";
  });
});

const sections = [
  { id: "analyzer", navId: "nav-analyzer", title: "URL analyzer" },
  { id: "history", navId: "nav-history", title: "Scan history" },
  { id: "how-it-works", navId: "nav-how", title: "How it works" },
  { id: "reference", navId: "nav-reference", title: "Security reference" },
];

const observer = new IntersectionObserver((entries) => {
  entries.forEach((entry) => {
    if (!entry.isIntersecting) return;
    const matched = sections.find((section) => section.id === entry.target.id);
    if (!matched) return;
    document.querySelectorAll(".nav-link").forEach((link) => link.classList.toggle("active", link.id === matched.navId));
    document.querySelectorAll(".mobile-nav-link").forEach((link) => link.classList.toggle("active", link.getAttribute("href") === "#" + matched.id));
    topbarCurrentView.textContent = matched.title;
  });
}, { threshold: 0.25 });

sections.forEach((section) => {
  const element = document.getElementById(section.id);
  if (element) observer.observe(element);
});

window.addEventListener("storage", (event) => {
  if (event.key === STORAGE_KEY || event.key === null) {
    renderHistory();
  }
});

renderHistory();
