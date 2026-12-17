import math
import os
from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS

import database
from database import get_connection, initialize_database
from algorithms import build_graph, bfs, dfs, dijkstra
from risk_engine import SEVERITY_SCORES, calculate_risk, get_risk_level

FRONTEND_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "FrontEnd"
)

app = Flask(__name__)
CORS(app)

VALID_SEVERITIES = tuple(SEVERITY_SCORES.keys())


def _parse_int(value):
    """Parse an integer while rejecting booleans."""
    if isinstance(value, bool):
        raise ValueError("Boolean is not a valid integer")
    return int(value)


def seed_demo_data():
    """Populate initial demo nodes, edges, and security events on an empty database."""
    conn = get_connection()
    try:
        node_count = conn.execute(
            "SELECT COUNT(*) FROM nodes"
        ).fetchone()[0]

        if node_count == 0:
            demo_nodes = [
                ("Internet", 7),
                ("Web Server", 8),
                ("Employee PC", 9),
                ("Application Server", 8),
                ("Database", 10),
                ("Firewall", 5),
            ]

            conn.executemany(
                "INSERT INTO nodes (name, risk) VALUES (?, ?)",
                demo_nodes
            )

            ids = {
                row["name"]: row["id"]
                for row in conn.execute(
                    "SELECT id, name FROM nodes"
                ).fetchall()
            }

            demo_edges = [
                (ids["Internet"], ids["Web Server"], 40),
                (ids["Internet"], ids["Firewall"], 20),
                (ids["Web Server"], ids["Employee PC"], 65),
                (ids["Web Server"], ids["Application Server"], 55),
                (ids["Employee PC"], ids["Application Server"], 70),
                (ids["Application Server"], ids["Database"], 85),
                (ids["Employee PC"], ids["Database"], 90),
            ]

            conn.executemany(
                "INSERT INTO edges (source, target, weight) VALUES (?, ?, ?)",
                demo_edges
            )

        event_count = conn.execute(
            "SELECT COUNT(*) FROM events"
        ).fetchone()[0]

        if event_count == 0:
            demo_events = [
                ("Repeated failed login attempts", "High"),
                ("Unusual port scan activity", "Medium"),
                ("Simulated malware alert on endpoint", "Critical"),
            ]

            conn.executemany(
                "INSERT INTO events (description, severity) VALUES (?, ?)",
                demo_events
            )

        conn.commit()
    finally:
        conn.close()


def ensure_database_ready():
    """Ensure the SQLite schema and initial demo data exist (handles ephemeral /tmp on serverless)."""
    if not os.path.exists(database.DATABASE) or os.path.getsize(database.DATABASE) == 0:
        initialize_database()
        seed_demo_data()


initialize_database()
seed_demo_data()


@app.before_request
def _check_database():
    ensure_database_ready()


@app.route("/")
def home():
    index_path = os.path.join(FRONTEND_DIR, "index.html")
    if os.path.exists(index_path):
        return send_from_directory(FRONTEND_DIR, "index.html")
    return jsonify({
        "message": "CyberPath Backend is Running!"
    })


@app.route("/api/health")
def health():
    return jsonify({
        "message": "CyberPath Backend is Running!"
    })


@app.route("/<path:filename>")
def frontend_assets(filename):
    if filename in ("style.css", "script.js", "index.html") and os.path.exists(os.path.join(FRONTEND_DIR, filename)):
        return send_from_directory(FRONTEND_DIR, filename)
    return jsonify({"error": "Not found"}), 404


@app.route("/api/nodes", methods=["GET"])
def get_nodes():
    conn = get_connection()
    try:
        rows = conn.execute(
            "SELECT * FROM nodes ORDER BY id"
        ).fetchall()
        return jsonify([dict(row) for row in rows])
    finally:
        conn.close()


@app.route("/api/nodes", methods=["POST"])
def add_node():
    data = request.get_json(silent=True)

    if not data or not isinstance(data.get("name"), str) or not data["name"].strip():
        return jsonify({"error": "Node name is required"}), 400

    name = data["name"].strip()
    risk = data.get("risk", 1)

    if not isinstance(risk, int) or isinstance(risk, bool) or not 1 <= risk <= 10:
        return jsonify({"error": "Risk must be an integer from 1 to 10"}), 400

    conn = get_connection()
    try:
        duplicate = conn.execute(
            "SELECT id FROM nodes WHERE LOWER(name) = LOWER(?)",
            (name,)
        ).fetchone()

        if duplicate:
            return jsonify({"error": "A node with this name already exists"}), 409

        cursor = conn.execute(
            "INSERT INTO nodes (name, risk) VALUES (?, ?)",
            (name, risk)
        )
        conn.commit()
        node_id = cursor.lastrowid
    finally:
        conn.close()

    return jsonify({
        "message": "Node added successfully",
        "id": node_id
    }), 201


@app.route("/api/edges", methods=["GET"])
def get_edges():
    conn = get_connection()
    try:
        rows = conn.execute(
            "SELECT * FROM edges ORDER BY id"
        ).fetchall()
        return jsonify([dict(row) for row in rows])
    finally:
        conn.close()


@app.route("/api/edges", methods=["POST"])
def add_edge():
    data = request.get_json(silent=True)

    if not data:
        return jsonify({"error": "Request data is required"}), 400

    try:
        source = _parse_int(data["source"])
        target = _parse_int(data["target"])
        if isinstance(data["weight"], bool):
            raise ValueError("Boolean is not a valid weight")
        weight = float(data["weight"])
    except (KeyError, TypeError, ValueError):
        return jsonify({
            "error": "Source, target and numeric weight are required"
        }), 400

    if source == target or not math.isfinite(weight) or weight < 0:
        return jsonify({"error": "Invalid connection or weight"}), 400

    conn = get_connection()
    try:
        existing = conn.execute(
            "SELECT COUNT(*) FROM nodes WHERE id IN (?, ?)",
            (source, target)
        ).fetchone()[0]

        if existing != 2:
            return jsonify({"error": "Both nodes must exist"}), 400

        duplicate = conn.execute(
            """
            SELECT id FROM edges
            WHERE (source = ? AND target = ?) OR (source = ? AND target = ?)
            """,
            (source, target, target, source)
        ).fetchone()

        if duplicate:
            return jsonify({"error": "Connection between these nodes already exists"}), 409

        cursor = conn.execute(
            "INSERT INTO edges (source, target, weight) VALUES (?, ?, ?)",
            (source, target, weight)
        )
        conn.commit()
        edge_id = cursor.lastrowid
    finally:
        conn.close()

    return jsonify({
        "message": "Connection added successfully",
        "id": edge_id
    }), 201


def run_graph_algorithm(algorithm):
    data = request.get_json(silent=True)

    if not data:
        return jsonify({"error": "Request data is required"}), 400

    try:
        start = _parse_int(data["start"])
        goal = _parse_int(data["goal"])
    except (KeyError, TypeError, ValueError):
        return jsonify({
            "error": "Valid start and goal node IDs are required"
        }), 400

    conn = get_connection()
    try:
        edge_rows = conn.execute(
            "SELECT * FROM edges ORDER BY id"
        ).fetchall()

        node_rows = conn.execute(
            "SELECT id, name FROM nodes"
        ).fetchall()
    finally:
        conn.close()

    node_ids = {row["id"] for row in node_rows}

    if start not in node_ids or goal not in node_ids:
        return jsonify({"error": "Start and goal nodes must exist"}), 400

    graph = build_graph([dict(row) for row in edge_rows])

    if algorithm == "bfs":
        result = {"path": bfs(graph, start, goal)}
    elif algorithm == "dfs":
        result = {"path": dfs(graph, start, goal)}
    else:
        result = dijkstra(graph, start, goal)

    return jsonify({
        "algorithm": algorithm.upper(),
        **result
    })


@app.route("/api/analyze/bfs", methods=["POST"])
def analyze_bfs():
    return run_graph_algorithm("bfs")


@app.route("/api/analyze/dfs", methods=["POST"])
def analyze_dfs():
    return run_graph_algorithm("dfs")


@app.route("/api/analyze/dijkstra", methods=["POST"])
def analyze_dijkstra():
    return run_graph_algorithm("dijkstra")


@app.route("/api/events", methods=["POST"])
def add_event():
    data = request.get_json(silent=True)

    if not data or not isinstance(data.get("description"), str) or not data["description"].strip():
        return jsonify({"error": "Description is required"}), 400

    description = data["description"].strip()
    severity = data.get("severity")

    if severity not in VALID_SEVERITIES:
        return jsonify({"error": "Invalid event severity"}), 400

    conn = get_connection()
    try:
        cursor = conn.execute(
            "INSERT INTO events (description, severity) VALUES (?, ?)",
            (description, severity)
        )
        conn.commit()
        event_id = cursor.lastrowid
    finally:
        conn.close()

    return jsonify({
        "message": "Security event recorded",
        "id": event_id
    }), 201


@app.route("/api/events", methods=["GET"])
def get_events():
    conn = get_connection()
    try:
        rows = conn.execute(
            "SELECT * FROM events ORDER BY id DESC"
        ).fetchall()
        return jsonify([dict(row) for row in rows])
    finally:
        conn.close()


@app.route("/api/risk", methods=["POST"])
def analyze_risk():
    data = request.get_json(silent=True)

    if not data:
        return jsonify({"error": "Request data is required"}), 400

    try:
        node_risk = _parse_int(data["node_risk"])
    except (KeyError, TypeError, ValueError):
        return jsonify({"error": "Node risk must be an integer"}), 400

    severity = data.get("severity")

    if not 1 <= node_risk <= 10:
        return jsonify({"error": "Node risk must be from 1 to 10"}), 400

    if severity not in VALID_SEVERITIES:
        return jsonify({"error": "Invalid event severity"}), 400

    score = calculate_risk(node_risk, severity)

    return jsonify({
        "risk_score": score,
        "risk_level": get_risk_level(score)
    })


@app.route("/api/dashboard", methods=["GET"])
def dashboard():
    conn = get_connection()
    try:
        node_rows = conn.execute(
            "SELECT id, name, risk FROM nodes"
        ).fetchall()

        edge_count = conn.execute(
            "SELECT COUNT(*) FROM edges"
        ).fetchone()[0]

        event_rows = conn.execute(
            "SELECT * FROM events ORDER BY id DESC"
        ).fetchall()
    finally:
        conn.close()

    node_count = len(node_rows)
    event_count = len(event_rows)

    avg_node_risk = (
        sum(row["risk"] for row in node_rows) / node_count
        if node_count > 0 else 0
    )

    highest_event = None
    if event_rows:
        top_event_row = max(
            event_rows,
            key=lambda row: (SEVERITY_SCORES.get(row["severity"], 0), row["id"])
        )
        top_severity = top_event_row["severity"]
        max_node_risk = max((row["risk"] for row in node_rows), default=5)
        event_score_10 = calculate_risk(max_node_risk, top_severity)
        highest_event = {
            **dict(top_event_row),
            "raw_risk": round(event_score_10 * 10)
        }
        overall_score_10 = calculate_risk(avg_node_risk, top_severity)
    else:
        overall_score_10 = round(avg_node_risk * 0.4, 2) if node_count > 0 else 0

    overall_risk = min(100, max(0, round(overall_score_10 * 10)))

    return jsonify({
        "total_nodes": node_count,
        "total_connections": edge_count,
        "total_events": event_count,
        "overall_risk": overall_risk,
        "overall_risk_level": get_risk_level(overall_score_10),
        "highest_event": highest_event,
    })


if __name__ == "__main__":
    debug_mode = os.environ.get("FLASK_DEBUG", "false").lower() == "true"
    app.run(debug=debug_mode)
