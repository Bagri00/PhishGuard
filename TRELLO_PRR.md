# PhishGuard - Trello PRR (Product Requirement Review) & Task Management Board

Welcome to the official Product Requirement Review (PRR) board structure for **PhishGuard**. You can use this document as a blueprint to set up your Trello board or track your project milestones directly.

---

## 📋 Trello Board Setup Guide

Create a new Trello board named **"PhishGuard - PRR & Task Management"** and set up the following 5 lists (columns):

1. **📋 Product Requirements (PRR)**
2. **📌 To Do / Planned**
3. **⚡ In Progress**
4. **🔍 Testing & Review**
5. **✅ Completed / Done**

---

## 📌 Board Cards & Detailed Checklists

### List 1: 📋 Product Requirements (PRR)

#### **Card 1: Project Overview & Core Scope**
* **Description:** Define PhishGuard's primary objective—detecting phishing URLs, analyzing threats, and protecting users from cyber attacks based on the project synopsis ([PhishGuard_Capstone_Project_Synopsis.pdf](PhishGuard_Capstone_Project_Synopsis.pdf)).
* **Labels:** 🔴 High Priority, 📌 Requirement
* **Checklist:**
  - [ ] Define target user base and use cases
  - [ ] Document core threat detection features
  - [ ] Outline security & privacy compliance standards

#### **Card 2: Tech Stack & Architecture Documentation**
* **Description:** Document the technologies used across the frontend, backend/scripts, and styling.
* **Labels:** 🔵 Architecture, 📌 Requirement
* **Checklist:**
  - [ ] Frontend: HTML5 ([index.html](index.html)), CSS3 ([styles1.css](styles1.css)), Vector assets ([favicon.svg](favicon.svg))
  - [ ] Logic/Backend: JavaScript ([app.js](app.js))
  - [ ] Automation/Utilities: Python scripts ([apply_css.py](apply_css.py))

---

### List 2: 📌 To Do / Planned

#### **Card 1: URL Input & Validation Interface**
* **Description:** Build and refine the user interface for entering suspicious URLs.
* **Labels:** 🟡 Frontend, ⚡ Medium Priority
* **Checklist:**
  - [ ] Input text box in [index.html](index.html) for user URLs
  - [ ] Clean submit button and input validation styling in [styles1.css](styles1.css)
  - [ ] Responsive design for mobile and desktop screens

#### **Card 2: Phishing URL Detection Logic**
* **Description:** Implement heuristic checks and pattern matching in JavaScript.
* **Labels:** 🔴 Core Logic, 🔴 High Priority
* **Checklist:**
  - [ ] Write URL parsing and validation functions in [app.js](app.js)
  - [ ] Check against known malicious domain patterns or heuristics
  - [ ] Display safe/unsafe warning banners on the UI

---

### List 3: ⚡ In Progress

#### **Card 1: UI Polish & Asset Integration**
* **Description:** Ensuring the web interface looks polished and professional.
* **Labels:** 🟡 Frontend, 🎨 Design
* **Checklist:**
  - [ ] Verify favicon ([favicon.svg](favicon.svg)) loading correctly in browser tabs
  - [ ] Fine-tune CSS styling rules in [styles1.css](styles1.css)

---

### List 4: 🔍 Testing & Review

#### **Card 1: End-to-End Functional Testing**
* **Description:** Test the interaction between [index.html](index.html) and [app.js](app.js) to ensure zero errors.
* **Labels:** 🔍 Testing, 🐛 Quality Assurance
* **Checklist:**
  - [ ] Test valid URLs vs malicious URL inputs
  - [ ] Inspect console for any runtime errors in JavaScript
  - [ ] Review against requirements in [PhishGuard_Capstone_Project_Synopsis.docx](PhishGuard_Capstone_Project_Synopsis.docx)

---

### List 5: ✅ Completed / Done

#### **Card 1: Project Initialization & Structure**
* **Description:** Initial setup of repository files and base project structure.
* **Labels:** ✅ Completed, 🚀 Setup
* **Checklist:**
  - [x] Create repository structure and [README.md](README.md)
  - [x] Initial boilerplate for [index.html](index.html) and [app.js](app.js)
  - [x] Draft capstone synopsis documents ([PhishGuard_Capstone_Project_Synopsis.pdf](PhishGuard_Capstone_Project_Synopsis.pdf))
