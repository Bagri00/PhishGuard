# PhishGuard — Task & Review Checklist

Task checklist and project structure reference for **PhishGuard**.

## Board Columns

1. Product Requirements
2. Planned
3. In Progress
4. Testing & Review
5. Done

---

## Planned & Active Cards

### Product Requirements

#### Project Overview & Scope
- **Description:** Define PhishGuard's core objective—inspecting URL structure locally in the browser for phishing indicators without visiting target hosts—documented in [README.md](README.md) and [PhishGuard_Capstone_Project_Report Shakti .pdf](PhishGuard_Capstone_Project_Report%20Shakti%20.pdf).
- **Checklist:**
  - [x] Define client-side scope and privacy boundary (no external requests)
  - [x] Document 8 essential structural URL checks and scoring baseline
  - [x] Document optional local logistic-regression training pipeline

#### Architecture & Files
- **Description:** Repository layout across browser UI and offline model training.
- **Checklist:**
  - [x] Markup and layout: [index.html](index.html), [styles1.css](styles1.css), [favicon.svg](favicon.svg)
  - [x] Client-side parsing, scoring, and history: [app.js](app.js)
  - [x] Model artifact and training pipeline: [model.json](model.json), [training/prepare_phiusiil.py](training/prepare_phiusiil.py), [training/train_model.py](training/train_model.py)

---

### Core Features

#### URL Input & Anatomy View
- **Checklist:**
  - [x] URL input, validation, paste, clear, and example triggers in [index.html](index.html)
  - [x] URL component breakdown (scheme, subdomains, registered domain, path, query) in [app.js](app.js)
  - [x] Responsive desktop and mobile layout in [styles1.css](styles1.css)

#### Phishing Signal Scoring
- **Checklist:**
  - [x] 8 essential structural checks (HTTPS, punycode, brand bait, shortener, urgency, length, encoding, hyphens)
  - [x] Hand-tuned baseline and optional learned `model.json` logistic-regression scoring
  - [x] Local scan history with JSON export and report copy

---

### Testing & Review

#### Verification
- **Checklist:**
  - [ ] Verify valid, impersonated, IP-based, and shortened example URLs in the browser
  - [ ] Confirm zero runtime errors in browser console
  - [x] Unit tests for training pipeline in [training/test_train_model.py](training/test_train_model.py)
