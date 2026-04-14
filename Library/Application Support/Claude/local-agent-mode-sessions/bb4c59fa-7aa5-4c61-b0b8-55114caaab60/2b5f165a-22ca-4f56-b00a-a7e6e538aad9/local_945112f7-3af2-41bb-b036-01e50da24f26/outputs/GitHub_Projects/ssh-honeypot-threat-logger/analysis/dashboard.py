"""
Flask Web Dashboard
Real-time monitoring and visualization of honeypot attacks.
"""

import argparse
import json
import logging
import os
from datetime import datetime, timedelta
from typing import Any, Dict

from flask import Flask, jsonify, render_template_string

from honeypot.threat_logger import ThreatLogger


def create_app(log_file: str = "logs/honeypot.json") -> Flask:
    """
    Create and configure Flask application.

    Args:
        log_file: Path to honeypot log file

    Returns:
        Flask application instance
    """
    app = Flask(__name__)
    app.config["JSON_SORT_KEYS"] = False

    # Initialize threat logger for reading
    threat_logger = ThreatLogger(log_file=log_file)

    @app.route("/")
    def dashboard() -> str:
        """Render main dashboard."""
        return render_template_string(get_dashboard_html())

    @app.route("/api/summary")
    def api_summary() -> Dict[str, Any]:
        """Get summary statistics."""
        entries = threat_logger.read_logs()

        auth_attempts = [e for e in entries if e.get("event_type") == "auth_attempt"]
        connections = [e for e in entries if e.get("event_type") == "ssh_connection"]

        unique_ips = len(set(e.get("source_ip") for e in entries if e.get("source_ip")))

        return jsonify({
            "total_connections": len(connections),
            "total_auth_attempts": len(auth_attempts),
            "failed_auths": len([e for e in auth_attempts if not e.get("auth_success", True)]),
            "successful_auths": len([e for e in auth_attempts if e.get("auth_success", False)]),
            "unique_ips": unique_ips,
            "last_update": datetime.utcnow().isoformat() + "Z",
        })

    @app.route("/api/top-ips")
    def api_top_ips() -> Dict[str, Any]:
        """Get top attacking IPs."""
        top_ips = threat_logger.get_top_attacking_ips(limit=10)

        return jsonify({
            "top_ips": [
                {"ip": ip, "attempts": count}
                for ip, count in top_ips
            ]
        })

    @app.route("/api/top-credentials")
    def api_top_credentials() -> Dict[str, Any]:
        """Get top credentials."""
        top_creds = threat_logger.get_top_credentials(limit=15)

        return jsonify({
            "top_credentials": [
                {
                    "username": cred.split(":")[0],
                    "password": cred.split(":")[1],
                    "attempts": count,
                }
                for cred, count in top_creds
            ]
        })

    @app.route("/api/timeline")
    def api_timeline() -> Dict[str, Any]:
        """Get attack timeline."""
        timeline = threat_logger.get_attack_timeline()

        return jsonify({
            "timeline": [
                {"hour": hour, "count": count}
                for hour, count in sorted(timeline.items())
            ]
        })

    @app.route("/api/recent-events")
    def api_recent_events() -> Dict[str, Any]:
        """Get recent events."""
        entries = threat_logger.read_logs(limit=50)

        # Reverse for most recent first
        entries.reverse()

        return jsonify({
            "events": entries[:20]
        })

    return app


def get_dashboard_html() -> str:
    """
    Get HTML for dashboard.

    Returns:
        HTML string
    """
    return '''<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>SSH Honeypot Dashboard</title>
    <script src="https://cdn.jsdelivr.net/npm/chart.js@3.9.1/dist/chart.min.js"></script>
    <script src="https://cdn.jsdelivr.net/npm/axios/dist/axios.min.js"></script>
    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }

        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background: #1a1a1a;
            color: #e0e0e0;
            padding: 20px;
        }

        .container {
            max-width: 1400px;
            margin: 0 auto;
        }

        header {
            text-align: center;
            margin-bottom: 30px;
            padding-bottom: 20px;
            border-bottom: 2px solid #d32f2f;
        }

        h1 {
            color: #d32f2f;
            margin-bottom: 10px;
            font-size: 32px;
        }

        .timestamp {
            color: #999;
            font-size: 12px;
        }

        .grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
            gap: 20px;
            margin-bottom: 30px;
        }

        .card {
            background: #2d2d2d;
            border-left: 4px solid #d32f2f;
            padding: 20px;
            border-radius: 5px;
            box-shadow: 0 2px 10px rgba(0, 0, 0, 0.3);
        }

        .card-title {
            color: #999;
            font-size: 12px;
            text-transform: uppercase;
            margin-bottom: 10px;
            letter-spacing: 1px;
        }

        .card-value {
            font-size: 36px;
            font-weight: bold;
            color: #d32f2f;
        }

        .card-unit {
            font-size: 12px;
            color: #999;
            margin-top: 5px;
        }

        .section {
            margin-bottom: 30px;
        }

        .section-title {
            font-size: 18px;
            color: #d32f2f;
            margin-bottom: 15px;
            padding-bottom: 10px;
            border-bottom: 2px solid #d32f2f;
        }

        .chart-container {
            background: #2d2d2d;
            padding: 20px;
            border-radius: 5px;
            box-shadow: 0 2px 10px rgba(0, 0, 0, 0.3);
            margin-bottom: 20px;
            position: relative;
            height: 400px;
        }

        table {
            width: 100%;
            border-collapse: collapse;
            background: #2d2d2d;
            border-radius: 5px;
            overflow: hidden;
            box-shadow: 0 2px 10px rgba(0, 0, 0, 0.3);
        }

        th {
            background: #d32f2f;
            padding: 12px;
            text-align: left;
            font-weight: bold;
            color: #fff;
        }

        td {
            padding: 12px;
            border-bottom: 1px solid #444;
        }

        tr:hover {
            background: #333;
        }

        .ip {
            color: #ff6b6b;
            font-family: monospace;
        }

        .danger {
            color: #d32f2f;
            font-weight: bold;
        }

        .warning {
            color: #f57c00;
        }

        .success {
            color: #4caf50;
        }

        .loading {
            text-align: center;
            color: #999;
            padding: 20px;
        }

        .error {
            background: #c62828;
            color: #fff;
            padding: 10px;
            border-radius: 3px;
            margin-bottom: 10px;
        }

        .refresh-btn {
            background: #d32f2f;
            color: #fff;
            border: none;
            padding: 10px 20px;
            border-radius: 3px;
            cursor: pointer;
            font-size: 14px;
            margin-bottom: 20px;
        }

        .refresh-btn:hover {
            background: #b71c1c;
        }

        footer {
            text-align: center;
            margin-top: 40px;
            padding-top: 20px;
            border-top: 1px solid #444;
            color: #999;
            font-size: 12px;
        }
    </style>
</head>
<body>
    <div class="container">
        <header>
            <h1>SSH Honeypot Dashboard</h1>
            <p class="timestamp">Last update: <span id="last-update">Loading...</span></p>
        </header>

        <button class="refresh-btn" onclick="refreshData()">Refresh Data</button>

        <!-- Summary Cards -->
        <div class="grid">
            <div class="card">
                <div class="card-title">Total Connections</div>
                <div class="card-value" id="total-connections">-</div>
            </div>
            <div class="card">
                <div class="card-title">Unique IPs</div>
                <div class="card-value" id="unique-ips">-</div>
            </div>
            <div class="card">
                <div class="card-title">Auth Attempts</div>
                <div class="card-value" id="auth-attempts">-</div>
            </div>
            <div class="card">
                <div class="card-title">Failed Auths</div>
                <div class="card-value danger" id="failed-auths">-</div>
            </div>
        </div>

        <!-- Timeline Chart -->
        <div class="section">
            <h2 class="section-title">Attack Timeline (Last 24 Hours)</h2>
            <div class="chart-container">
                <canvas id="timelineChart"></canvas>
            </div>
        </div>

        <!-- Top IPs -->
        <div class="section">
            <h2 class="section-title">Top 10 Attacking IPs</h2>
            <table>
                <thead>
                    <tr>
                        <th>Rank</th>
                        <th>IP Address</th>
                        <th>Attempts</th>
                    </tr>
                </thead>
                <tbody id="top-ips-tbody">
                    <tr class="loading"><td colspan="3">Loading...</td></tr>
                </tbody>
            </table>
        </div>

        <!-- Top Credentials -->
        <div class="section">
            <h2 class="section-title">Top 15 Attempted Credentials</h2>
            <table>
                <thead>
                    <tr>
                        <th>Rank</th>
                        <th>Username</th>
                        <th>Password</th>
                        <th>Attempts</th>
                    </tr>
                </thead>
                <tbody id="top-creds-tbody">
                    <tr class="loading"><td colspan="4">Loading...</td></tr>
                </tbody>
            </table>
        </div>

        <!-- Recent Events -->
        <div class="section">
            <h2 class="section-title">Recent Events (Last 20)</h2>
            <table>
                <thead>
                    <tr>
                        <th>Timestamp</th>
                        <th>Event Type</th>
                        <th>Source IP</th>
                        <th>Details</th>
                    </tr>
                </thead>
                <tbody id="recent-events-tbody">
                    <tr class="loading"><td colspan="4">Loading...</td></tr>
                </tbody>
            </table>
        </div>

        <footer>
            <p>SSH Honeypot & Threat Logger | Security Research Tool | Educational Purposes Only</p>
        </footer>
    </div>

    <script>
        let timelineChart = null;

        async function refreshData() {
            try {
                const summaryResp = await axios.get('/api/summary');
                updateSummary(summaryResp.data);

                const topIpsResp = await axios.get('/api/top-ips');
                updateTopIps(topIpsResp.data.top_ips);

                const topCredsResp = await axios.get('/api/top-credentials');
                updateTopCredentials(topCredsResp.data.top_credentials);

                const timelineResp = await axios.get('/api/timeline');
                updateTimeline(timelineResp.data.timeline);

                const eventsResp = await axios.get('/api/recent-events');
                updateRecentEvents(eventsResp.data.events);

                document.getElementById('last-update').textContent = new Date().toLocaleTimeString();
            } catch (error) {
                console.error('Error refreshing data:', error);
            }
        }

        function updateSummary(data) {
            document.getElementById('total-connections').textContent = data.total_connections.toLocaleString();
            document.getElementById('unique-ips').textContent = data.unique_ips.toLocaleString();
            document.getElementById('auth-attempts').textContent = data.total_auth_attempts.toLocaleString();
            document.getElementById('failed-auths').textContent = data.failed_auths.toLocaleString();
        }

        function updateTopIps(ips) {
            const tbody = document.getElementById('top-ips-tbody');
            tbody.innerHTML = '';
            ips.forEach((ip, index) => {
                const row = `
                    <tr>
                        <td>${index + 1}</td>
                        <td class="ip">${ip.ip}</td>
                        <td class="danger">${ip.attempts}</td>
                    </tr>
                `;
                tbody.innerHTML += row;
            });
        }

        function updateTopCredentials(creds) {
            const tbody = document.getElementById('top-creds-tbody');
            tbody.innerHTML = '';
            creds.forEach((cred, index) => {
                const row = `
                    <tr>
                        <td>${index + 1}</td>
                        <td>${cred.username}</td>
                        <td class="warning">${cred.password}</td>
                        <td class="danger">${cred.attempts}</td>
                    </tr>
                `;
                tbody.innerHTML += row;
            });
        }

        function updateTimeline(timeline) {
            const labels = timeline.map(t => t.hour.substr(11, 5));
            const data = timeline.map(t => t.count);

            const ctx = document.getElementById('timelineChart').getContext('2d');

            if (timelineChart) {
                timelineChart.destroy();
            }

            timelineChart = new Chart(ctx, {
                type: 'line',
                data: {
                    labels: labels,
                    datasets: [{
                        label: 'Attacks',
                        data: data,
                        borderColor: '#d32f2f',
                        backgroundColor: 'rgba(211, 47, 47, 0.1)',
                        borderWidth: 2,
                        tension: 0.4,
                        fill: true,
                        pointRadius: 4,
                        pointBackgroundColor: '#d32f2f',
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: {
                        legend: { display: false },
                    },
                    scales: {
                        y: {
                            beginAtZero: true,
                            ticks: { color: '#999' },
                            grid: { color: '#444' },
                        },
                        x: {
                            ticks: { color: '#999' },
                            grid: { color: '#444' },
                        }
                    }
                }
            });
        }

        function updateRecentEvents(events) {
            const tbody = document.getElementById('recent-events-tbody');
            tbody.innerHTML = '';
            events.forEach((event) => {
                const timestamp = event.timestamp ? event.timestamp.substr(0, 19) : '-';
                let details = '';

                if (event.event_type === 'auth_attempt') {
                    details = `${event.username}:${event.password}`;
                } else if (event.event_type === 'command_execution') {
                    details = event.command || '-';
                } else {
                    details = event.event_type;
                }

                const row = `
                    <tr>
                        <td>${timestamp}</td>
                        <td>${event.event_type}</td>
                        <td class="ip">${event.source_ip}</td>
                        <td>${details}</td>
                    </tr>
                `;
                tbody.innerHTML += row;
            });
        }

        // Auto-refresh every 10 seconds
        window.addEventListener('load', () => {
            refreshData();
            setInterval(refreshData, 10000);
        });
    </script>
</body>
</html>
'''


def main() -> None:
    """Main entry point."""
    parser = argparse.ArgumentParser(
        description="SSH Honeypot Web Dashboard"
    )
    parser.add_argument(
        "--log-file", "-l",
        default="logs/honeypot.json",
        help="Path to honeypot log file (default: logs/honeypot.json)",
    )
    parser.add_argument(
        "--host",
        default="0.0.0.0",
        help="Host to bind to (default: 0.0.0.0)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=5000,
        help="Port to listen on (default: 5000)",
    )
    parser.add_argument(
        "--debug",
        action="store_true",
        help="Enable debug mode",
    )

    args = parser.parse_args()

    # Configure logging
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    )

    # Create app
    app = create_app(log_file=args.log_file)

    # Run server
    print(f"Starting dashboard on http://{args.host}:{args.port}")
    app.run(
        host=args.host,
        port=args.port,
        debug=args.debug,
        use_reloader=False,
    )


if __name__ == "__main__":
    main()
