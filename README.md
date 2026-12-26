# ForensiAI – Intelligent Cyber Incident Investigation Engine

ForensiAI is an cyber incident investigation platform designed to analyze network security events, identify suspicious activity, and support security analysts during incident investigation.

The platform combines machine learning, anomaly detection, explainable AI, and a locally hosted LLM to provide incident insights through an interactive dashboard.

## Features

- **Security Dashboard:** View security events, incident statistics, threat levels, and activity trends.
- **Dataset Ingestion:** Upload and validate CSV datasets for security analysis.
- **Threat Detection:** Use XGBoost classification and Isolation Forest anomaly detection to identify potentially malicious network activity.
- **Incident Investigation:** Examine incident details, network indicators, threat scores, and event timelines.
- **AI Chatbot:** Ask questions about security events and receive context-aware responses using Ollama and Llama 3.2.
- **MITRE ATT&CK Mapping:** Associate identified threat patterns with relevant MITRE ATT&CK techniques.
- **Explainable AI:** Provide model insights and feature-level explanations where available.
- **Report Generation:** Generate investigation reports with incident summaries and threat statistics.
- **Authentication:** Register and log in through the analyst interface.

## Tech Stack

| Component | Technologies |
|---|---|
| Frontend | React, Vite, Tailwind CSS, Recharts |
| Backend | Node.js, Express.js |
| Database | SQLite |
| Machine Learning | XGBoost, Isolation Forest |
| Explainable AI | SHAP |
| LLM | Ollama, Llama 3.2 (1B) |
| API Communication | Axios, REST API |
| Authentication | JWT, bcrypt |

## Project Structure

```text
ForensiAI-Major_project/
│
├── public/
├── src/
│   ├── components/
│   ├── pages/
│   ├── services/
│   └── ...
│
├── server/
│   ├── index.js
│   ├── ml.js
│   ├── mlBridge.js
│   ├── knowledge_base.js
│   └── ...
│
├── ml/
├── test-data/
├── package.json
├── vite.config.js
└── README.md
```

## Prerequisites

Install the following before running the project:

- Node.js 20.19+ (recommended for the current Vite version)
- npm
- Git
- Ollama (required for local LLM chatbot responses)

## Installation and Setup

### 1. Clone the Repository

```bash
git clone https://github.com/Keerthi1613/ForensiAI-Major_project.git

cd ForensiAI-Major_project
```

### 2. Install Frontend Dependencies

From the project root directory:

```bash
npm install
```

### 3. Install Backend Dependencies

Open a second terminal and navigate to the server directory:

```bash
cd server
```

Install the backend dependencies:

```bash
npm install
```

### 4. Set Up Ollama (LLM Integration)

Install Ollama from:

https://ollama.com/download

Download the Llama 3.2 1B model:

```bash
ollama pull llama3.2:1b
```

Make sure Ollama is running locally before using the AI chatbot.

The backend uses the following default configuration:

```text
OLLAMA_HOST=http://127.0.0.1:11434
OLLAMA_MODEL=llama3.2:1b
```

If Ollama is unavailable, the chatbot falls back to the built-in rule-based response engine.

## Running the Application

Start the frontend and backend in two separate terminals.

**Terminal 1 – Frontend**

Navigate to the project root:

```bash
npm run dev
```

The frontend will be available at:

http://localhost:5173

**Terminal 2 – Backend**

Navigate to the server directory:

```bash
cd server
npm start
```

The backend API will run at:

http://localhost:8080

Keep both terminals running while using the application.

## Environment Configuration

The application works with the default local configuration.

For custom configurations, the following environment variables are supported:

**Frontend (`.env` in project root)**

```env
VITE_API_BASE_URL=http://localhost:8080/api
```

**Backend (`server/.env`)**

```env
OLLAMA_HOST=http://127.0.0.1:11434
OLLAMA_MODEL=llama3.2:1b
```

The SQLite database is initialized automatically by the backend.

## Running Tests

To execute the backend test suite:

```bash
cd server
npm test
```

## Application Workflow

1. Register or log in as an analyst.
2. Upload a network security dataset in CSV format.
3. Validate and process the uploaded dataset.
4. Analyze detected threats and anomalies through the dashboard.
5. Investigate individual incidents and review their details.
6. Use the AI chatbot to ask questions about security events.
7. Generate reports to review investigation findings.

## Important Notes

- The backend must be running for API-based application features.
- Ollama must be running locally for LLM-generated chatbot responses.
- The application uses SQLite for local data storage.
- Uploaded datasets and generated database files are stored by the backend.

## Author

**Keerthi S Ragate**

GitHub: https://github.com/Keerthi1613

---

*ForensiAI – AI-powered assistance for cybersecurity incident investigation.*
