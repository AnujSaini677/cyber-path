# CyberPath | Cyber Attack Graph & Risk Path Analyzer

CyberPath is a Data Structures & Algorithms (DSA) based cybersecurity dashboard that models a network as a weighted attack graph, records security events in SQLite, analyzes attack paths using **BFS**, **DFS**, and **Dijkstra's algorithm**, and evaluates threat risk via a weighted risk engine.

## Project Structure

```text
.
├── api/
│   └── index.py            # Vercel serverless WSGI entry point
├── BackEnd/
│   ├── algorithms.py       # Adjacency list builder, BFS, DFS, and Dijkstra
│   ├── app.py              # Flask REST API & demo data seeder
│   ├── database.py         # SQLite connection and schema initialization
│   ├── risk_engine.py      # Weighted node + event severity risk calculator
│   └── requirements.txt    # Backend Python dependencies
├── FrontEnd/
│   ├── index.html          # SOC dashboard layout
│   ├── script.js           # Dynamic SVG attack graph, API integration & forms
│   └── style.css           # Dark SOC theme & responsive styles
├── .gitignore
├── requirements.txt        # Root Python dependencies for Vercel
├── vercel.json             # Vercel static output & API rewrite configuration
└── README.md
```

## Features

- **Security Dashboard**: Live counts for nodes, edges, security events, and dynamic overall risk score (`0–100`).
- **Security Event History**: View and record security events (`Low`, `Medium`, `High`, `Critical`) stored in SQLite.
- **Interactive Attack Graph**: Dynamic SVG topology rendered from `/api/nodes` and `/api/edges`, with edge weights, node selection, path highlighting, and forms to add new nodes and connections.
- **Graph Path Algorithms**:
  - **BFS** (Breadth-First Search) — shortest-hop path
  - **DFS** (Depth-First Search) — deep path exploration
  - **Dijkstra** — lowest-cost weighted attack path
- **Risk Engine**: Calculates risk scores combining node exposure (`1–10`) and event severity.

## Setup & Running Locally

### 1. Backend (Flask API)

```bash
cd BackEnd
python -m venv venv
# Windows:
venv\Scripts\activate
# macOS/Linux:
# source venv/bin/activate

pip install -r requirements.txt
python app.py
```

The backend runs on `http://127.0.0.1:5000` and automatically initializes and seeds `BackEnd/cyberpath.db`.

### 2. Frontend

Open `FrontEnd/index.html` in a browser (or serve `FrontEnd/` with any static file server, e.g. `python -m http.server 5500 --directory FrontEnd`).

## API Endpoints

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/` | Health check |
| `GET` / `POST` | `/api/nodes` | List or add network nodes |
| `GET` / `POST` | `/api/edges` | List or add weighted connections |
| `GET` / `POST` | `/api/events` | List or record security events |
| `POST` | `/api/analyze/bfs` | Run BFS between `start` and `goal` node IDs |
| `POST` | `/api/analyze/dfs` | Run DFS between `start` and `goal` node IDs |
| `POST` | `/api/analyze/dijkstra` | Run Dijkstra between `start` and `goal` node IDs |
| `POST` | `/api/risk` | Compute risk score from `node_risk` and `severity` |
| `GET` | `/api/dashboard` | Summary counts, overall risk, and highest-severity event |
