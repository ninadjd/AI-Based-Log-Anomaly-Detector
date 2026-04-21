# 🔍 AI-Powered Log Anomaly Detector

A real-time cybersecurity tool that analyzes system and authentication logs 
using Claude AI to detect threats, anomalies, and suspicious patterns.

## 🚀 Live Demo
👉 https://ai-based-log-anomaly-detector.vercel.app/

## 🎯 What It Does
- Parses Linux/SSH auth logs and detects security threats in real time
- Maps findings to MITRE ATT&CK techniques (T1110, T1078, etc.)
- Scores each anomaly by severity: Critical / High / Medium / Low
- Generates actionable incident response recommendations
- Exports full threat reports as PDF

## 🛠️ Tech Stack
- **Frontend:** React, Vite
- **Backend:** Node.js, Express
- **AI:** Anthropic Claude API (claude-sonnet-4-6)
- **Deployment:** Vercel
- **Framework:** MITRE ATT&CK

## 🖥️ Run Locally
- git clone https://github.com/YOUR_USERNAME/log-anomaly-detector
- cd log-anomaly-detector
- cp .env.example .env
# Add your ANTHROPIC_API_KEY to .env
- npm install
- npm run dev

## 📸 Screenshots
<img width="1483" height="902" alt="image" src="https://github.com/user-attachments/assets/434ea4d9-6caf-44db-9332-5c3684f5e537" />
<img width="1430" height="1014" alt="image" src="https://github.com/user-attachments/assets/9ed076e0-f5ab-4c77-9ae7-83ce916f624a" />
<img width="1242" height="957" alt="image" src="https://github.com/user-attachments/assets/0b48d583-5012-4a34-8150-2b1a01d8b9fd" />


