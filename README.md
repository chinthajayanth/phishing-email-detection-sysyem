# 🛡️ Phishing Email Detection

A machine learning-powered phishing email detection system using **TF-IDF** + **Logistic Regression**, integrated with Gmail API, VirusTotal API for attachment scanning, and malicious link detection.

---

## 📌 Features
- 📬 **Gmail Inbox Scan** — Fetches emails directly from Gmail.
- 🔗 **Malicious Link Detection** — Scans links using reputation checks.
- 📎 **Attachment Scanning** — VirusTotal API integration for suspicious file detection.
- 📊 **Dashboard** — View phishing statistics & export spam reports as PDF.
- 🧠 **ML Model** — TF-IDF vectorizer + Logistic Regression classifier.

---

## 🛠 Installation
```bash
# Clone the repository
git clone https://github.com/chinthajayanth/phishing-email-detection.git
cd phishing-email-detection

# Install dependencies
pip install -r requirements.txt
