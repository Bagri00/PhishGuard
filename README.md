# PhishGuard

A responsive, client-side URL phishing-signal checker. It analyzes URL structure only: it does not visit the website, follow redirects, or send URLs to a server. Scan history is kept in your browser's local storage.

## Run locally

Open `index.html` in a modern browser. No build step or dependencies are required; this uses the hand-tuned scoring baseline.

## Scoring note

The hand-tuned baseline is an explainable heuristic based on common URL patterns, not a reputation lookup or guarantee of safety. A low score does not establish that a site is legitimate. Verify links through a trusted channel before entering credentials or payment details.

## Optional learned scoring

The browser can use a locally trained logistic-regression model while continuing to show each rule and its learned log-odds contribution. The repository currently contains a trained model generated from the public UCI PhiUSIIL dataset; its held-out evaluation is recorded in `training/evaluation.json`. The active model uses eight essential structural checks: HTTPS, punycode, brand impersonation, URL shortening, urgency keywords, URL length, percent encoding, and domain hyphens. Do not treat the baseline or example URLs as training evidence.

For understandable UI output, learned probabilities are displayed within a 5–95 score range. This avoids overstating certainty as 0% or 100%; the underlying probability and 0.5 decision threshold remain unchanged.

Use the **Scoring model** selector beside the URL field to choose the trained logistic-regression model or the hand-tuned baseline for each scan. The choice is stored in browser local storage. The trained option is unavailable when `model.json` cannot be loaded, such as when the page is opened directly through `file://`.

For a reproducible public training set, use the [UCI PhiUSIIL Phishing URL dataset](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset) (235,795 URLs; CC BY 4.0). Cite Prasad and Chandra, *PhiUSIIL Phishing URL (Website)*, UCI Machine Learning Repository, 2024, DOI: [10.1016/j.cose.2023.103545](https://doi.org/10.1016/j.cose.2023.103545). The conversion script uses only the raw URL and label columns; UCI's `0` phishing / `1` legitimate labels are mapped to PhishGuard's `1` phishing / `0` legitimate format. Keep the downloaded archive and generated CSV local; training parses URLs as text and never requests them.

```powershell
curl.exe -L --fail "https://archive.ics.uci.edu/static/public/967/phiusiil+phishing+url+dataset.zip" `
  -o "$env:TEMP\phiusiil.zip"
py -3 -m pip install -r requirements-training.txt
py -3 training\prepare_phiusiil.py --archive "$env:TEMP\phiusiil.zip"
py -3 training\train_model.py `
  --dataset-name "PhiUSIIL Phishing URL (Website)" `
  --dataset-source "https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset" `
  --dataset-license "CC BY 4.0" `
  --dataset-citation "Prasad & Chandra (2024), DOI: 10.1016/j.cose.2023.103545" `
  --dataset-notes "235795 source rows; conflicting canonical URLs excluded; duplicate canonical URLs collapsed"
```

The UCI dataset labels legitimate URLs as class `1` and phishing URLs as class `0`. The conversion script deduplicates canonical URLs and excludes all copies of URLs with conflicting class labels, reporting both counts. If using another CSV, provide `url,label` columns with `phishing`/`1` or `legitimate`/`0` labels, and include its name, source, license, citation, and any preprocessing notes in the training command. Keep enough distinct registered domains in both classes; the trainer holds out entire domains to reduce train/test leakage.

Training replaces `model.json` with learned weights and writes `training/evaluation.json`, comparing the learned model with the hand-tuned baseline and retrained models with one rule removed at a time. Both artifacts record dataset provenance. The report uses the same held-out domains for all comparisons and includes confusion counts, precision, recall, F1, false-positive rate, ROC-AUC, and average precision. These are dataset-specific; do not report them as general performance guarantees. The dataset may contain stale or imperfect labels, and the domain-boundary estimator uses a limited common-suffix list.

To let the browser load the local JSON model, serve the project folder and open it through localhost:

```powershell
py -3 server.py
```

Then visit `http://localhost:8000`. Structural URL analysis and model scoring run in the browser. Each scan also sends the URL text to the local server, which checks its reputation with Google Safe Browsing when the API key is configured; the destination website is not opened. If live lookup is unavailable, PhishGuard reports that and retains the local assessment. Opening `index.html` directly skips the live check and uses the hand-tuned baseline because browsers restrict local requests from `file://`.

## Optional live threat checking backend

The project includes `server.py`, a dependency-free local server that serves the site and exposes `POST /api/check-url`. It proxies URL checks to Google Safe Browsing so the API key is never delivered to browser JavaScript.

Create a Google Cloud API key with the Safe Browsing API enabled, then set it only in the server environment:

```powershell
$env:GOOGLE_SAFE_BROWSING_API_KEY = "your-key"
py -3 server.py
```

Live checks are limited by an in-memory cache and per-IP rate limit. Restarting the server clears both. Do not use this configuration as-is for a public multi-user deployment; production deployments need persistent configuration, stricter limits, and an approved API proxy/secret manager.
