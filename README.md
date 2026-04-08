# 🛡️ SOC Web Detection Prototype

A Python-based **SOC-oriented web threat detection prototype** built for **Blue Team / Detection Engineering** use cases.  
It combines **rule-based detections**, **IP-level alert correlation**, **explainable threat scoring**, **behavioral anomaly detection with Isolation Forest**, and a **Gemini-powered analyst assistant** inside a Streamlit dashboard.

---

## 📌 Overview

This project started as a simple security log analyzer and evolved into a more complete investigation-oriented prototype for suspicious web activity.

It is designed to demonstrate:
- detection engineering logic
- alert correlation by IP
- explainable risk scoring
- practical AI/ML for anomaly detection
- analyst-oriented reporting and investigation workflows
- LLM-assisted SOC triage with Gemini

---

## ⚙️ Core Features

### 🔎 Detection & Correlation
- **Brute-force login detection**
- **Sensitive path access detection**
- **Endpoint scan detection**
- **Web attack pattern detection**
- **Repeated suspicious HTTP error detection**
- **IP-level alert correlation**
- **Explainable threat scoring**

### 🤖 AI / ML Layer
- **Behavioral anomaly detection using Isolation Forest**
- Detection of suspicious IPs based on aggregated behavioral features such as:
  - request volume
  - failed logins
  - suspicious HTTP activity
  - endpoint diversity
  - error ratio
  - rule trigger density

### 🧠 Analyst Assistance
- **AI-assisted analyst summaries**
- **Gemini-powered SOC chatbot**
  - explain suspicious IPs
  - summarize incidents
  - recommend triage actions
  - explain triggered rules
  - support investigation directly from the dashboard

### 📊 Reporting & Visualization
- **Structured SOC JSON report**
- **Text-based analyst report**
- **Summary / verbose console modes**
- **Professional Streamlit dashboard**
  - SOC Overview
  - Investigation
  - Rule Monitoring
  - AI Insights
  - Executive Summary
  - Analyst Assistant

---

## 🤖 AI Used in This Project

This project uses two complementary AI layers:

### 1. 📈 Machine Learning
**Isolation Forest** is used for **behavioral anomaly detection** at IP level.  
It identifies abnormal traffic behavior based on aggregated security and activity features.

### 2. 💬 LLM Assistance
A **Gemini-based SOC assistant** is integrated to support analysts by:
- explaining why an IP is suspicious
- summarizing current findings
- recommending triage steps
- helping navigate the SOC report interactively

---

## 🛠️ Tech Stack

- **Python**
- **Streamlit**
- **Pandas**
- **Plotly**
- **Scikit-learn**
- **Google Gemini API**

---

## 🗂️ Project Structure

```bash
images/
├── P1.png
└── P2.png
├── P3.png
└── P4.png
├── P5.png
└── P6.png
├── P7.png
└── P8.png
├── P9.png
└── P10.png

soc_llm_bot/
├── soc_chat_tools.py
└── soc_gemini_bot.py

dashboard.py
loganalyzer
main.py 
README.md
sample.log
threat_detection.py
utils.py
visualization.py

```

## ⚡ Installation

### 1. Clone the repository

```bash
git clone https://github.com/hichem06510/soc-web-detection-prototype.git
cd soc-web-detection-prototype
```

## 🚀 Run the Project

### Run the log analysis in summary mode

```bash
python main.py --mode summary --log sample.log
```

### Run the log analysis in verbose mode

```bash
python main.py --mode verbose --log sample.log
```

### Launch the dashboard

```bash
streamlit run dashboard.py
```

## 📂 Generated Outputs

Depending on the executed workflow, the project can generate:

- `comprehensive_soc_report.json`
- `soc_analyst_report.txt`
- `log_analysis_results.csv`
- `endpoint_access_heatmap.html`
- `ip_requests_visualization.html`

## 📷 Project Screenshots

### P1
![P1](Images/P1.png)

### P2
![P2](Images/p2.png)

### P3
![P3](Images/P3.png)

### P4
![P4](Images/P4.png)

### P5
![P5](Images/P5.png)

### P6
![P6](Images/P6.png)

### P7
![P7](Images/P7.png)

### P8
![P8](Images/P8.png)

### P9
![P9](Images/P9.png)

### P10
![P10](Images/P10.png)

