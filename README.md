# 🛡️ KubeRisk

### Kubernetes & Cloud Configuration Security Platform

**Scan. Prioritize. Remediate.**

KubeRisk is a security assessment platform designed to identify misconfigurations in Kubernetes infrastructure. It scans Kubernetes YAML files and GitHub repositories, analyzes security findings, prioritizes risks, and provides actionable remediation recommendations.

---

## 🚀 Features

- **Kubernetes Security Scanning:** Analyze Kubernetes YAML configurations using Trivy.
- **GitHub Integration:** Scan Kubernetes configuration files directly from accessible GitHub repositories.
- **Risk Prioritization:** Classify and prioritize findings based on severity and risk scores.
- **Security Dashboard:** Visualize findings and severity distributions through an interactive dashboard.
- **Remediation Recommendations:** Generate actionable suggestions for addressing configuration issues.
- **Configuration Diff:** Review proposed YAML changes before applying remediation.

## 🏗️ Architecture

```mermaid
flowchart TD
    A[GitHub Repository / YAML Upload] --> B[Streamlit Frontend]
    B --> C[FastAPI Backend]
    C --> D[GitHub Integration]
    C --> E[Trivy Scanner]
    E --> F[Finding Parser]
    F --> G[Risk Prioritization Engine]
    G --> H[Remediation Recommendations]
    H --> I[Results and Scan History]
    I --> J[(PostgreSQL / SQLite)]
```

## 🧰 Technology Stack

| Component | Technology |
|---|---|
| Frontend | Streamlit |
| Backend | FastAPI |
| Security Scanner | Trivy |
| Language | Python |
| Configuration Parsing | PyYAML |
| Data Processing | Pandas |
| Database | SQLAlchemy, SQLite / PostgreSQL |
| Version Control Integration | GitHub App |
| Deployment | Docker, Render |

## ⚙️ Getting Started

### Prerequisites

- Python 3.11+
- Git
- Trivy
- GitHub App credentials for GitHub repository scanning

### 1. Clone the repository

```bash
git clone https://github.com/samirad123/kuberisk.git
cd kuberisk
```

### 2. Create a virtual environment

```bash
python3 -m venv venv
source venv/bin/activate
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. Configure environment variables

Create a `.env` file in the project root for the GitHub App configuration.

```env
GITHUB_APP_ID=your_github_app_id
GITHUB_INSTALLATION_ID=your_installation_id
GITHUB_PRIVATE_KEY_PATH=/path/to/private-key.pem
```

Keep credentials private. Never commit `.env` files or private keys.

### 5. Start the backend

```bash
uvicorn backend.main:app --reload
```

Backend API: `http://127.0.0.1:8000`

Interactive API documentation: `http://127.0.0.1:8000/docs`

### 6. Start the frontend

Open another terminal:

```bash
source venv/bin/activate
streamlit run app.py
```

Frontend: `http://localhost:8501`

## 🔍 GitHub Repository Scanning

KubeRisk supports scanning Kubernetes configuration files from accessible GitHub repositories.

Example API request:

**Endpoint:** `POST /scan/github`

```json
{
  "repository_full_name": "owner/repository",
  "branch": "main"
}
```

The GitHub App must have permission to access the target repository.

## 📊 Example Scan Results

A test scan of `samirad123/NewsWise-Phase-4` produced:

| Metric | Result |
|---|---:|
| Kubernetes YAML files scanned | 8 |
| Total findings | 103 |
| Critical findings | 0 |
| High findings | 21 |
| Medium findings | 33 |
| Low findings | 49 |

*These are results from one test repository, not general performance benchmarks.*

## 🗺️ Roadmap

### Implemented
- Kubernetes YAML configuration scanning
- Trivy integration
- GitHub repository integration
- Security finding parsing
- Risk prioritization
- Remediation recommendations
- Proposed YAML changes and diffs

### In Progress
- Reliable cloud database initialization and scan persistence
- Multi-user GitHub App installation testing
- End-to-end cloud deployment validation

### Planned
- Live Kubernetes cluster assessment
- Runtime security monitoring
- Automated remediation pull requests
- CIS Kubernetes Benchmark mapping
- MITRE ATT&CK framework mapping
- Advanced policy analysis

## 🔐 Security

KubeRisk uses GitHub App authentication to access authorized repositories.

- Grant only the permissions required.
- Keep private keys and credentials out of source control.
- Review proposed remediation changes before applying them.

For security-related issues, please use GitHub's private vulnerability reporting if enabled for this repository.

## 👩‍💻 Author

**Samira Deepak**

GitHub: [@samirad123](https://github.com/samirad123)

---

*Built to make Kubernetes configuration security more accessible, actionable, and understandable.*
