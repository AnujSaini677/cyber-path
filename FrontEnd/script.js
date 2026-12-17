document.addEventListener("DOMContentLoaded", function () {

    const API_URL =
        window.location.protocol === "file:" ||
        ((window.location.hostname === "127.0.0.1" || window.location.hostname === "localhost") &&
            window.location.port !== "5000")
            ? "http://127.0.0.1:5000"
            : "";
    const SVG_NS = "http://www.w3.org/2000/svg";

    const DEFAULT_LAYOUT = {
        "Internet":           { x: 100, y: 200, abbr: "IN", cls: "internet",    labelY: 255 },
        "Web Server":         { x: 270, y: 100, abbr: "WS", cls: "server",      labelY: 55  },
        "Employee PC":        { x: 450, y: 80,  abbr: "PC", cls: "workstation", labelY: 35  },
        "Application Server": { x: 450, y: 220, abbr: "AS", cls: "application", labelY: 275 },
        "Database":           { x: 650, y: 160, abbr: "DB", cls: "database",    labelY: 115 },
        "Firewall":           { x: 270, y: 300, abbr: "FW", cls: "firewall",    labelY: 355 }
    };

    const RISK_COLORS = {
        Critical: "#ef4444",
        High: "#f59e0b",
        Medium: "#3b82f6",
        Low: "#22c55e"
    };

    let nodes = [];
    let edges = [];
    let activePath = [];
    let selectedNodeId = null;

    const eventList = document.getElementById("event-list");
    const svg = document.getElementById("attack-graph-svg");
    const algoStartSelect = document.getElementById("algo-start");
    const algoGoalSelect = document.getElementById("algo-goal");
    const edgeSourceSelect = document.getElementById("edge-source");
    const edgeTargetSelect = document.getElementById("edge-target");
    const algorithmMessageBox = document.getElementById("algorithm-message");

    async function api(path, options = {}) {
        const response = await fetch(API_URL + path, {
            ...options,
            headers: {
                "Content-Type": "application/json",
                ...options.headers
            }
        });

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.error || "Request failed");
        }

        return data;
    }

    function setConnectionStatus(online) {
        const topDot = document.getElementById("topbar-status-dot");
        const topText = document.getElementById("topbar-status-text");
        const sideDot = document.getElementById("sidebar-status-dot");
        const sideText = document.getElementById("sidebar-status-text");

        [topDot, sideDot].forEach(dot => {
            if (dot) dot.classList.toggle("offline", !online);
        });

        if (topText) topText.textContent = online ? "Live Analysis" : "Backend Offline";
        if (sideText) sideText.textContent = online ? "System Active" : "Disconnected";
    }

    // Sidebar navigation with smooth scroll and active highlighting
    function initNavigation() {
        const navLinks = document.querySelectorAll(".sidebar nav a");
        navLinks.forEach(function (link) {
            link.addEventListener("click", function (event) {
                event.preventDefault();
                navLinks.forEach(item => item.classList.remove("active"));
                this.classList.add("active");

                const targetId = this.getAttribute("href");
                const targetSection = targetId && targetId !== "#"
                    ? document.querySelector(targetId)
                    : null;

                if (targetSection) {
                    targetSection.scrollIntoView({ behavior: "smooth", block: "start" });
                }
            });
        });
    }

    // Load dashboard metrics and risk gauge
    async function loadDashboard() {
        const data = await api("/api/dashboard");

        document.getElementById("security-event-count").textContent = data.total_events;
        document.getElementById("network-node-count").textContent = data.total_nodes;
        document.getElementById("network-edge-count").textContent = data.total_connections;
        document.getElementById("graph-node-count").textContent = data.total_nodes;
        document.getElementById("graph-edge-count").textContent = data.total_connections;

        const score = data.overall_risk ?? 0;
        const level = data.overall_risk_level || "Low";
        const color = RISK_COLORS[level] || "#ef4444";

        const scoreEl = document.getElementById("overall-risk-score");
        const labelEl = document.getElementById("overall-risk-label");
        scoreEl.textContent = score;
        scoreEl.style.color = color;
        labelEl.textContent = level.toUpperCase() + " RISK";
        labelEl.style.color = color;

        const gauge = document.getElementById("risk-gauge");
        const gaugeValue = document.getElementById("risk-gauge-value");
        const gaugeLevel = document.getElementById("risk-gauge-level");
        const angle = Math.round((score / 100) * 360);

        gauge.style.background = `conic-gradient(${color} 0deg ${angle}deg, #26313c ${angle}deg 360deg)`;
        gaugeValue.textContent = score;
        gaugeValue.style.color = color;
        gaugeLevel.textContent = level.toUpperCase() + " RISK";
        gaugeLevel.style.color = color;

        const topEvent = data.highest_event;
        const titleEl = document.getElementById("danger-event-title");
        const idEl = document.getElementById("danger-event-id");
        const timeEl = document.getElementById("danger-event-time");
        const riskEl = document.getElementById("danger-event-risk");
        const levelEl = document.getElementById("danger-event-level");

        if (topEvent) {
            titleEl.textContent = topEvent.description;
            idEl.textContent = topEvent.id;
            timeEl.textContent = topEvent.created_at;
            riskEl.textContent = topEvent.raw_risk + " / 100";
            levelEl.textContent = topEvent.severity.toUpperCase();
            levelEl.style.color = RISK_COLORS[topEvent.severity] || "#ef4444";
        } else {
            titleEl.textContent = "No active security events";
            idEl.textContent = "--";
            timeEl.textContent = "--";
            riskEl.textContent = "0 / 100";
            levelEl.textContent = "NONE";
            levelEl.style.color = "#22c55e";
        }
    }

    // Load security events into table
    async function loadEvents() {
        const events = await api("/api/events");
        eventList.innerHTML = "";

        if (events.length === 0) {
            const empty = document.createElement("div");
            empty.className = "event-empty";
            empty.textContent = "No security events recorded.";
            eventList.appendChild(empty);
            return;
        }

        events.forEach(function (event) {
            const row = document.createElement("div");
            row.className = "event-row";

            const id = document.createElement("span");
            id.className = "event-id";
            id.textContent = event.id;

            const description = document.createElement("span");
            description.textContent = event.description;

            const severity = document.createElement("span");
            severity.className = "severity " + event.severity.toLowerCase();
            severity.textContent = event.severity.toUpperCase();

            const date = document.createElement("span");
            date.textContent = event.created_at;

            row.append(id, description, severity, date);
            eventList.appendChild(row);
        });
    }

    // Compute SVG coordinates for default and user-added nodes
    function getNodePositions() {
        const positions = {};
        let extraIndex = 0;

        nodes.forEach(function (node) {
            if (DEFAULT_LAYOUT[node.name]) {
                positions[node.id] = { ...DEFAULT_LAYOUT[node.name], node };
            } else {
                const col = extraIndex % 3;
                const row = Math.floor(extraIndex / 3);
                const x = 780 - col * 90;
                const y = 70 + (row * 130) % 280;
                const abbr = node.name
                    .split(/\s+/)
                    .map(word => word[0] || "")
                    .join("")
                    .slice(0, 2)
                    .toUpperCase() || "ND";

                positions[node.id] = {
                    x,
                    y,
                    abbr,
                    cls: "",
                    labelY: y > 200 ? y + 52 : y - 46,
                    node
                };
                extraIndex++;
            }
        });

        return positions;
    }

    function isEdgeInPath(edge) {
        for (let i = 0; i < activePath.length - 1; i++) {
            const a = activePath[i];
            const b = activePath[i + 1];
            if ((edge.source === a && edge.target === b) || (edge.source === b && edge.target === a)) {
                return true;
            }
        }
        return false;
    }

    // Render SVG Attack Graph dynamically from backend nodes & edges
    function renderGraph() {
        svg.innerHTML = "";
        const positions = getNodePositions();
        const activeNodeSet = new Set(activePath);

        edges.forEach(function (edge) {
            const from = positions[edge.source];
            const to = positions[edge.target];
            if (!from || !to) return;

            const active = isEdgeInPath(edge);

            const line = document.createElementNS(SVG_NS, "line");
            line.setAttribute("x1", from.x);
            line.setAttribute("y1", from.y);
            line.setAttribute("x2", to.x);
            line.setAttribute("y2", to.y);
            if (active) line.classList.add("edge-active");
            svg.appendChild(line);

            const weightLabel = document.createElementNS(SVG_NS, "text");
            weightLabel.setAttribute("x", (from.x + to.x) / 2);
            weightLabel.setAttribute("y", (from.y + to.y) / 2 - 6);
            weightLabel.setAttribute("class", "edge-weight" + (active ? " edge-active-label" : ""));
            weightLabel.textContent = edge.weight;
            svg.appendChild(weightLabel);
        });

        nodes.forEach(function (node) {
            const pos = positions[node.id];
            if (!pos) return;

            const group = document.createElementNS(SVG_NS, "g");
            let classes = "graph-node" + (pos.cls ? " " + pos.cls : "");
            if (activeNodeSet.has(node.id)) classes += " path-active";
            if (selectedNodeId === node.id) classes += " node-selected";
            group.setAttribute("class", classes);

            const circle = document.createElementNS(SVG_NS, "circle");
            circle.setAttribute("cx", pos.x);
            circle.setAttribute("cy", pos.y);
            circle.setAttribute("r", "36");

            const abbrText = document.createElementNS(SVG_NS, "text");
            abbrText.setAttribute("x", pos.x);
            abbrText.setAttribute("y", pos.y + 5);
            abbrText.textContent = pos.abbr;

            const nameText = document.createElementNS(SVG_NS, "text");
            nameText.setAttribute("x", pos.x);
            nameText.setAttribute("y", pos.labelY);
            nameText.textContent = `${node.name} (R:${node.risk})`;

            group.append(circle, abbrText, nameText);

            group.addEventListener("click", function () {
                selectedNodeId = node.id;
                renderGraph();
                showResult(
                    `Selected Node: ${node.name} (ID ${node.id}, Risk ${node.risk}/10)`
                );
            });

            svg.appendChild(group);
        });
    }

    function updateNodeSelects() {
        const prevStart = algoStartSelect.value;
        const prevGoal = algoGoalSelect.value;

        [algoStartSelect, algoGoalSelect, edgeSourceSelect, edgeTargetSelect].forEach(select => {
            select.innerHTML = "";
            nodes.forEach(node => {
                const opt = document.createElement("option");
                opt.value = node.id;
                opt.textContent = `${node.name} (Risk ${node.risk})`;
                select.appendChild(opt);
            });
        });

        const internet = nodes.find(n => n.name === "Internet") || nodes[0];
        const database = nodes.find(n => n.name === "Database") || nodes[nodes.length - 1];

        algoStartSelect.value = nodes.some(n => String(n.id) === prevStart)
            ? prevStart
            : (internet ? String(internet.id) : "");

        algoGoalSelect.value = nodes.some(n => String(n.id) === prevGoal)
            ? prevGoal
            : (database ? String(database.id) : "");

        if (nodes.length > 1) {
            edgeSourceSelect.value = String(nodes[0].id);
            edgeTargetSelect.value = String(nodes[nodes.length - 1].id);
        }

        syncAlgorithmCardLabels();
    }

    function syncAlgorithmCardLabels() {
        const startNode = nodes.find(n => String(n.id) === algoStartSelect.value);
        const goalNode = nodes.find(n => String(n.id) === algoGoalSelect.value);

        document.querySelectorAll(".algo-start-label").forEach(el => {
            el.textContent = startNode ? startNode.name : "--";
        });

        document.querySelectorAll(".algo-goal-label").forEach(el => {
            el.textContent = goalNode ? goalNode.name : "--";
        });
    }

    async function loadGraphData() {
        const [loadedNodes, loadedEdges] = await Promise.all([
            api("/api/nodes"),
            api("/api/edges")
        ]);
        nodes = loadedNodes;
        edges = loadedEdges;
        updateNodeSelects();
        renderGraph();
    }

    // Run BFS, DFS and Dijkstra through Python backend
    async function runAlgorithm(algorithm) {
        try {
            const startId = Number(algoStartSelect.value);
            const goalId = Number(algoGoalSelect.value);

            if (!startId || !goalId) {
                throw new Error("Select both start and destination nodes.");
            }

            const result = await api("/api/analyze/" + algorithm, {
                method: "POST",
                body: JSON.stringify({ start: startId, goal: goalId })
            });

            activePath = result.path || [];
            renderGraph();

            const pathNames = activePath.map(id => {
                const node = nodes.find(item => item.id === id);
                return node ? node.name : "Unknown Node";
            });

            let message;
            if (pathNames.length === 0) {
                message = `${algorithm.toUpperCase()}: No path found between selected nodes.`;
            } else {
                message = `${algorithm.toUpperCase()} Path: ${pathNames.join(" → ")}`;
                if (algorithm === "dijkstra") {
                    message += ` | Total Cost: ${result.cost}`;
                } else {
                    message += ` | Hops: ${Math.max(0, pathNames.length - 1)}`;
                }
            }

            showResult(message, false);
        } catch (error) {
            showResult("Error: " + error.message, true);
        }
    }

    function showResult(message, isError = false) {
        algorithmMessageBox.hidden = false;
        algorithmMessageBox.classList.toggle("error", isError);
        algorithmMessageBox.textContent = message;
    }

    function createAlgorithmButtons() {
        const cards = document.querySelectorAll(".algorithm-card");
        const algorithms = ["bfs", "dfs", "dijkstra"];

        algorithms.forEach(function (algorithm, index) {
            const card = cards[index];
            if (!card || card.querySelector(".algorithm-button")) return;

            const button = document.createElement("button");
            button.type = "button";
            button.className = "algorithm-button";
            button.textContent =
                algorithm === "dijkstra"
                    ? "Find Shortest Path"
                    : "Run " + algorithm.toUpperCase();

            button.addEventListener("click", function () {
                runAlgorithm(algorithm);
            });

            card.appendChild(button);
        });
    }

    function setFeedback(id, text, isError = false) {
        const el = document.getElementById(id);
        if (!el) return;
        el.textContent = text;
        el.classList.toggle("error", isError);
    }

    function bindForms() {
        algoStartSelect.addEventListener("change", syncAlgorithmCardLabels);
        algoGoalSelect.addEventListener("change", syncAlgorithmCardLabels);

        document.getElementById("clear-path-btn").addEventListener("click", function () {
            activePath = [];
            selectedNodeId = null;
            renderGraph();
            algorithmMessageBox.hidden = true;
        });

        document.getElementById("event-form").addEventListener("submit", async function (e) {
            e.preventDefault();
            const descInput = document.getElementById("event-description");
            const severitySelect = document.getElementById("event-severity");

            try {
                await api("/api/events", {
                    method: "POST",
                    body: JSON.stringify({
                        description: descInput.value.trim(),
                        severity: severitySelect.value
                    })
                });
                descInput.value = "";
                setFeedback("event-form-status", "Security event recorded.");
                await Promise.all([loadEvents(), loadDashboard()]);
            } catch (err) {
                setFeedback("event-form-status", err.message, true);
            }
        });

        document.getElementById("node-form").addEventListener("submit", async function (e) {
            e.preventDefault();
            const nameInput = document.getElementById("node-name");
            const riskInput = document.getElementById("node-risk");

            try {
                await api("/api/nodes", {
                    method: "POST",
                    body: JSON.stringify({
                        name: nameInput.value.trim(),
                        risk: Number(riskInput.value)
                    })
                });
                nameInput.value = "";
                setFeedback("graph-form-status", "Network node added.");
                await Promise.all([loadGraphData(), loadDashboard()]);
            } catch (err) {
                setFeedback("graph-form-status", err.message, true);
            }
        });

        document.getElementById("edge-form").addEventListener("submit", async function (e) {
            e.preventDefault();
            const source = Number(edgeSourceSelect.value);
            const target = Number(edgeTargetSelect.value);
            const weight = Number(document.getElementById("edge-weight").value);

            try {
                await api("/api/edges", {
                    method: "POST",
                    body: JSON.stringify({ source, target, weight })
                });
                setFeedback("graph-form-status", "Attack connection added.");
                await Promise.all([loadGraphData(), loadDashboard()]);
            } catch (err) {
                setFeedback("graph-form-status", err.message, true);
            }
        });

        document.getElementById("risk-form").addEventListener("submit", async function (e) {
            e.preventDefault();
            const nodeRisk = Number(document.getElementById("calc-node-risk").value);
            const severity = document.getElementById("calc-severity").value;
            const output = document.getElementById("risk-calc-result");

            try {
                const res = await api("/api/risk", {
                    method: "POST",
                    body: JSON.stringify({ node_risk: nodeRisk, severity })
                });
                output.hidden = false;
                const color = RISK_COLORS[res.risk_level] || "#e2e8f0";
                output.textContent = "";
                const scoreStrong = document.createElement("strong");
                scoreStrong.textContent = `${res.risk_score} / 10`;
                const levelStrong = document.createElement("strong");
                levelStrong.style.color = color;
                levelStrong.textContent = res.risk_level.toUpperCase();
                output.append(
                    "Computed Score: ",
                    scoreStrong,
                    "  |  Threat Level: ",
                    levelStrong
                );
            } catch (err) {
                output.hidden = false;
                output.textContent = "Error: " + err.message;
            }
        });
    }

    async function initialize() {
        initNavigation();
        createAlgorithmButtons();
        bindForms();

        try {
            await loadGraphData();
            await Promise.all([loadDashboard(), loadEvents()]);
            setConnectionStatus(true);
            console.log("CyberPath backend connected successfully.");
        } catch (error) {
            console.error("Backend connection failed:", error);
            setConnectionStatus(false);
            showResult(
                "Backend connection failed. Start Flask using: python BackEnd/app.py",
                true
            );
        }
    }

    initialize();

});
