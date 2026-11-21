# PhishGuard

A responsive, client-side URL phishing-signal checker. It analyzes URL structure only: it does not visit the website, follow redirects, or send URLs to a server. Scan history is kept in your browser's local storage.

## Run locally

Open `index.html` in a modern browser. No build step or dependencies are required.

## Scoring note

The risk score is an explainable heuristic based on common URL patterns, not a trained machine-learning model, reputation lookup, or guarantee of safety. A low score does not establish that a site is legitimate. Verify links through a trusted channel before entering credentials or payment details.
