"""
Threat Analyzer
Analyzes honeypot logs and generates comprehensive threat intelligence reports.
"""

import argparse
import csv
import json
import logging
import os
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional

try:
    import matplotlib.pyplot as plt
    import matplotlib.dates as mdates
    MATPLOTLIB_AVAILABLE = True
except ImportError:
    MATPLOTLIB_AVAILABLE = False


class ThreatAnalyzer:
    """
    Analyzes SSH honeypot logs and generates threat intelligence reports.
    """

    def __init__(self, log_file: str) -> None:
        """
        Initialize threat analyzer.

        Args:
            log_file: Path to honeypot JSON log file
        """
        self.log_file = log_file
        self.logger = logging.getLogger(__name__)
        self.entries: List[Dict[str, Any]] = []
        self.load_logs()

    def load_logs(self) -> None:
        """Load and parse log file."""
        self.entries = []

        if not os.path.exists(self.log_file):
            self.logger.warning(f"Log file not found: {self.log_file}")
            return

        try:
            with open(self.log_file, "r") as f:
                for line in f:
                    try:
                        entry = json.loads(line.strip())
                        self.entries.append(entry)
                    except json.JSONDecodeError:
                        continue

            self.logger.info(f"Loaded {len(self.entries)} log entries")

        except Exception as e:
            self.logger.error(f"Error loading logs: {e}")

    def get_summary(self) -> Dict[str, Any]:
        """
        Get summary statistics.

        Returns:
            Dictionary of summary statistics
        """
        auth_attempts = [e for e in self.entries if e.get("event_type") == "auth_attempt"]
        successful = [e for e in auth_attempts if e.get("auth_success", False)]
        failed = [e for e in auth_attempts if not e.get("auth_success", True)]

        unique_ips = set(e.get("source_ip") for e in auth_attempts if e.get("source_ip"))
        unique_users = set(e.get("username") for e in auth_attempts if e.get("username"))

        return {
            "total_connections": len([e for e in self.entries if e.get("event_type") == "ssh_connection"]),
            "total_auth_attempts": len(auth_attempts),
            "successful_auths": len(successful),
            "failed_auths": len(failed),
            "unique_source_ips": len(unique_ips),
            "unique_usernames": len(unique_users),
            "date_range": self._get_date_range(),
        }

    def _get_date_range(self) -> Dict[str, str]:
        """Get date range from logs."""
        if not self.entries:
            return {"start": "N/A", "end": "N/A"}

        timestamps = [
            e.get("timestamp") for e in self.entries
            if e.get("timestamp")
        ]

        if not timestamps:
            return {"start": "N/A", "end": "N/A"}

        timestamps.sort()

        return {
            "start": timestamps[0],
            "end": timestamps[-1],
        }

    def get_top_ips(self, limit: int = 10) -> List[Dict[str, Any]]:
        """
        Get most active attacking IPs.

        Args:
            limit: Number of top IPs to return

        Returns:
            List of IP statistics
        """
        ip_stats: Dict[str, Dict[str, Any]] = defaultdict(lambda: {
            "count": 0,
            "countries": Counter(),
            "first_seen": None,
            "last_seen": None,
        })

        for entry in self.entries:
            if entry.get("event_type") not in ["ssh_connection", "auth_attempt"]:
                continue

            ip = entry.get("source_ip")
            if not ip:
                continue

            stats = ip_stats[ip]
            stats["count"] += 1

            # Track countries
            country = entry.get("country")
            if country:
                stats["countries"][country] += 1

            # Track first/last seen
            timestamp = entry.get("timestamp")
            if timestamp:
                if not stats["first_seen"] or timestamp < stats["first_seen"]:
                    stats["first_seen"] = timestamp
                if not stats["last_seen"] or timestamp > stats["last_seen"]:
                    stats["last_seen"] = timestamp

        # Sort by count
        sorted_ips = sorted(
            ip_stats.items(),
            key=lambda x: x[1]["count"],
            reverse=True,
        )

        result = []
        for ip, stats in sorted_ips[:limit]:
            result.append({
                "ip": ip,
                "attempts": stats["count"],
                "primary_country": stats["countries"].most_common(1)[0][0] if stats["countries"] else "Unknown",
                "first_seen": stats["first_seen"],
                "last_seen": stats["last_seen"],
            })

        return result

    def get_top_credentials(self, limit: int = 20) -> List[Dict[str, Any]]:
        """
        Get most commonly attempted credentials.

        Args:
            limit: Number of top credentials to return

        Returns:
            List of credential statistics
        """
        cred_count: Dict[str, int] = Counter()

        for entry in self.entries:
            if entry.get("event_type") != "auth_attempt":
                continue

            username = entry.get("username")
            password = entry.get("password")

            if username and password:
                cred = f"{username}:{password}"
                cred_count[cred] += 1

        result = []
        for cred, count in cred_count.most_common(limit):
            username, password = cred.split(":", 1)
            result.append({
                "username": username,
                "password": password,
                "attempts": count,
            })

        return result

    def get_top_countries(self, limit: int = 10) -> List[Dict[str, Any]]:
        """
        Get attacks by country.

        Args:
            limit: Number of countries to return

        Returns:
            List of country statistics
        """
        country_count: Dict[str, int] = Counter()

        for entry in self.entries:
            if entry.get("event_type") in ["ssh_connection", "auth_attempt"]:
                country = entry.get("country")
                if country and country != "Unknown":
                    country_count[country] += 1

        result = []
        total = sum(country_count.values())

        for country, count in country_count.most_common(limit):
            result.append({
                "country": country,
                "attacks": count,
                "percentage": (count / total * 100) if total > 0 else 0,
            })

        return result

    def get_attack_timeline(self, days: int = 7) -> Dict[str, int]:
        """
        Get attack counts by day.

        Args:
            days: Number of days to analyze

        Returns:
            Dictionary of day -> count
        """
        timeline: Dict[str, int] = defaultdict(int)

        cutoff = datetime.utcnow() - timedelta(days=days)

        for entry in self.entries:
            if entry.get("event_type") not in ["ssh_connection", "auth_attempt"]:
                continue

            timestamp_str = entry.get("timestamp")
            if not timestamp_str:
                continue

            try:
                timestamp = datetime.fromisoformat(timestamp_str.replace("Z", "+00:00"))
                if timestamp >= cutoff:
                    day = timestamp.strftime("%Y-%m-%d")
                    timeline[day] += 1
            except ValueError:
                continue

        return dict(sorted(timeline.items()))

    def get_top_usernames(self, limit: int = 10) -> List[Dict[str, Any]]:
        """
        Get most targeted usernames.

        Args:
            limit: Number of usernames to return

        Returns:
            List of username statistics
        """
        username_count: Dict[str, int] = Counter()

        for entry in self.entries:
            if entry.get("event_type") == "auth_attempt":
                username = entry.get("username")
                if username:
                    username_count[username] += 1

        result = []
        for username, count in username_count.most_common(limit):
            result.append({
                "username": username,
                "attempts": count,
            })

        return result

    def get_top_passwords(self, limit: int = 10) -> List[Dict[str, Any]]:
        """
        Get most commonly attempted passwords.

        Args:
            limit: Number of passwords to return

        Returns:
            List of password statistics
        """
        password_count: Dict[str, int] = Counter()

        for entry in self.entries:
            if entry.get("event_type") == "auth_attempt":
                password = entry.get("password")
                if password and not password.startswith("["):
                    password_count[password] += 1

        result = []
        for password, count in password_count.most_common(limit):
            result.append({
                "password": password,
                "attempts": count,
            })

        return result

    def generate_text_report(self) -> str:
        """
        Generate a comprehensive text report.

        Returns:
            Formatted text report
        """
        summary = self.get_summary()
        top_ips = self.get_top_ips(10)
        top_creds = self.get_top_credentials(10)
        top_countries = self.get_top_countries(10)
        timeline = self.get_attack_timeline(7)

        report = []
        report.append("=" * 80)
        report.append("SSH HONEYPOT THREAT ANALYSIS REPORT")
        report.append(f"Generated: {datetime.utcnow().isoformat()}Z")
        report.append("=" * 80)
        report.append("")

        # Summary
        report.append("EXECUTIVE SUMMARY")
        report.append(f"  Total Connections:        {summary['total_connections']:>6}")
        report.append(f"  Unique Source IPs:        {summary['unique_source_ips']:>6}")
        report.append(f"  Successful Auth Attempts: {summary['successful_auths']:>6}")
        report.append(f"  Failed Auth Attempts:     {summary['failed_auths']:>6}")
        report.append(f"  Unique Usernames:         {summary['unique_usernames']:>6}")
        report.append(f"  Date Range: {summary['date_range']['start']} to {summary['date_range']['end']}")
        report.append("")

        # Top Countries
        report.append("TOP 10 ATTACKING COUNTRIES")
        for i, country in enumerate(top_countries, 1):
            report.append(
                f"  {i:>2}. {country['country']:<20} "
                f"({country['attacks']:>5} attacks, {country['percentage']:>5.1f}%)"
            )
        report.append("")

        # Top IPs
        report.append("TOP 10 ATTACKING IPs")
        for i, ip_data in enumerate(top_ips, 1):
            report.append(
                f"  {i:>2}. {ip_data['ip']:<20} "
                f"({ip_data['attempts']:>3} attacks, "
                f"{ip_data['primary_country']}, "
                f"last: {ip_data['last_seen'][:10]})"
            )
        report.append("")

        # Top Credentials
        report.append("TOP 20 CREDENTIAL COMBINATIONS")
        for i, cred in enumerate(top_creds, 1):
            report.append(
                f"  {i:>2}. {cred['username']:<20}:{cred['password']:<20} "
                f"({cred['attempts']:>5} attempts)"
            )
        report.append("")

        # Timeline
        report.append("ATTACK TIMELINE (Last 7 Days)")
        max_attacks = max(timeline.values()) if timeline else 1
        for day, count in timeline.items():
            bar_length = int(count / max_attacks * 40) if max_attacks > 0 else 0
            bar = "█" * bar_length + "░" * (40 - bar_length)
            report.append(f"  {day}  {bar} {count:>4} attacks")
        report.append("")

        # Wordlist
        top_usernames = self.get_top_usernames(10)
        top_passwords = self.get_top_passwords(10)

        report.append("WORDLIST GENERATION")
        report.append("  Most Common Usernames:")
        usernames = ", ".join([u["username"] for u in top_usernames[:7]])
        report.append(f"    {usernames}")
        report.append("  Most Common Passwords:")
        passwords = ", ".join([p["password"] for p in top_passwords[:7]])
        report.append(f"    {passwords}")
        report.append("")

        report.append("=" * 80)

        return "\n".join(report)

    def export_csv(self, output_file: str) -> None:
        """
        Export data to CSV.

        Args:
            output_file: Path to output CSV file
        """
        os.makedirs(os.path.dirname(output_file) or ".", exist_ok=True)

        summary = self.get_summary()
        top_ips = self.get_top_ips(50)
        top_creds = self.get_top_credentials(100)
        top_countries = self.get_top_countries(50)

        try:
            with open(output_file, "w", newline="") as f:
                writer = csv.writer(f)

                # Summary section
                writer.writerow(["SUMMARY STATISTICS"])
                writer.writerow(["Metric", "Value"])
                for key, value in summary.items():
                    if isinstance(value, dict):
                        continue
                    writer.writerow([key, value])
                writer.writerow([])

                # Top IPs
                writer.writerow(["TOP ATTACKING IPs"])
                writer.writerow(["Rank", "IP Address", "Attempts", "Country", "Last Seen"])
                for i, ip_data in enumerate(top_ips, 1):
                    writer.writerow([
                        i,
                        ip_data["ip"],
                        ip_data["attempts"],
                        ip_data["primary_country"],
                        ip_data["last_seen"],
                    ])
                writer.writerow([])

                # Top Credentials
                writer.writerow(["TOP CREDENTIALS"])
                writer.writerow(["Rank", "Username", "Password", "Attempts"])
                for i, cred in enumerate(top_creds, 1):
                    writer.writerow([
                        i,
                        cred["username"],
                        cred["password"],
                        cred["attempts"],
                    ])
                writer.writerow([])

                # Top Countries
                writer.writerow(["ATTACKS BY COUNTRY"])
                writer.writerow(["Rank", "Country", "Attacks", "Percentage"])
                for i, country in enumerate(top_countries, 1):
                    writer.writerow([
                        i,
                        country["country"],
                        country["attacks"],
                        f"{country['percentage']:.1f}%",
                    ])

            self.logger.info(f"CSV report exported to {output_file}")

        except Exception as e:
            self.logger.error(f"Error exporting CSV: {e}")

    def generate_html_report(self, output_file: str) -> None:
        """
        Generate HTML report.

        Args:
            output_file: Path to output HTML file
        """
        os.makedirs(os.path.dirname(output_file) or ".", exist_ok=True)

        summary = self.get_summary()
        top_ips = self.get_top_ips(10)
        top_creds = self.get_top_credentials(15)
        top_countries = self.get_top_countries(10)
        timeline = self.get_attack_timeline(7)

        html = []
        html.append("<!DOCTYPE html>")
        html.append("<html>")
        html.append("<head>")
        html.append("<meta charset='utf-8'>")
        html.append("<meta name='viewport' content='width=device-width, initial-scale=1'>")
        html.append("<title>SSH Honeypot Threat Report</title>")
        html.append("<style>")
        html.append("body { font-family: Arial, sans-serif; margin: 20px; background: #f5f5f5; }")
        html.append("h1 { color: #d32f2f; border-bottom: 3px solid #d32f2f; padding-bottom: 10px; }")
        html.append("h2 { color: #333; margin-top: 30px; border-left: 4px solid #d32f2f; padding-left: 10px; }")
        html.append(".card { background: white; padding: 20px; margin: 10px 0; border-radius: 5px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }")
        html.append(".summary { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 15px; }")
        html.append(".summary-item { background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; padding: 15px; border-radius: 5px; text-align: center; }")
        html.append(".summary-value { font-size: 28px; font-weight: bold; }")
        html.append(".summary-label { font-size: 12px; opacity: 0.9; margin-top: 5px; }")
        html.append("table { width: 100%; border-collapse: collapse; }")
        html.append("th { background: #d32f2f; color: white; padding: 10px; text-align: left; }")
        html.append("td { padding: 10px; border-bottom: 1px solid #eee; }")
        html.append("tr:hover { background: #f9f9f9; }")
        html.append(".danger { color: #d32f2f; font-weight: bold; }")
        html.append(".warning { color: #f57c00; font-weight: bold; }")
        html.append(".generated { text-align: right; color: #999; font-size: 12px; }")
        html.append("</style>")
        html.append("</head>")
        html.append("<body>")

        # Header
        html.append("<h1>SSH Honeypot Threat Analysis Report</h1>")
        html.append(f"<p class='generated'>Generated: {datetime.utcnow().isoformat()}Z</p>")

        # Summary Cards
        html.append("<div class='card'>")
        html.append("<h2>Executive Summary</h2>")
        html.append("<div class='summary'>")
        html.append(f"<div class='summary-item'><div class='summary-value'>{summary['total_connections']}</div><div class='summary-label'>Total Connections</div></div>")
        html.append(f"<div class='summary-item'><div class='summary-value'>{summary['unique_source_ips']}</div><div class='summary-label'>Unique Source IPs</div></div>")
        html.append(f"<div class='summary-item'><div class='summary-value'>{summary['total_auth_attempts']}</div><div class='summary-label'>Auth Attempts</div></div>")
        html.append(f"<div class='summary-item'><div class='summary-value class='danger'>{summary['failed_auths']}</div><div class='summary-label'>Failed Attempts</div></div>")
        html.append("</div>")
        html.append("</div>")

        # Top Countries
        html.append("<div class='card'>")
        html.append("<h2>Top Attacking Countries</h2>")
        html.append("<table>")
        html.append("<tr><th>Rank</th><th>Country</th><th>Attacks</th><th>Percentage</th></tr>")
        for i, country in enumerate(top_countries, 1):
            html.append(f"<tr><td>{i}</td><td>{country['country']}</td><td class='danger'>{country['attacks']}</td><td>{country['percentage']:.1f}%</td></tr>")
        html.append("</table>")
        html.append("</div>")

        # Top IPs
        html.append("<div class='card'>")
        html.append("<h2>Top 10 Attacking IPs</h2>")
        html.append("<table>")
        html.append("<tr><th>Rank</th><th>IP Address</th><th>Attempts</th><th>Country</th><th>Last Seen</th></tr>")
        for i, ip_data in enumerate(top_ips, 1):
            html.append(f"<tr><td>{i}</td><td class='danger'>{ip_data['ip']}</td><td>{ip_data['attempts']}</td><td>{ip_data['primary_country']}</td><td>{ip_data['last_seen'][:10]}</td></tr>")
        html.append("</table>")
        html.append("</div>")

        # Top Credentials
        html.append("<div class='card'>")
        html.append("<h2>Top Credential Combinations</h2>")
        html.append("<table>")
        html.append("<tr><th>Rank</th><th>Username</th><th>Password</th><th>Attempts</th></tr>")
        for i, cred in enumerate(top_creds, 1):
            html.append(f"<tr><td>{i}</td><td>{cred['username']}</td><td class='warning'>{cred['password']}</td><td>{cred['attempts']}</td></tr>")
        html.append("</table>")
        html.append("</div>")

        html.append("</body>")
        html.append("</html>")

        try:
            with open(output_file, "w") as f:
                f.write("\n".join(html))

            self.logger.info(f"HTML report generated: {output_file}")

        except Exception as e:
            self.logger.error(f"Error generating HTML report: {e}")

    def generate_charts(self, output_dir: str) -> None:
        """
        Generate matplotlib charts.

        Args:
            output_dir: Directory to save charts
        """
        if not MATPLOTLIB_AVAILABLE:
            self.logger.warning("matplotlib not available, skipping charts")
            return

        os.makedirs(output_dir, exist_ok=True)

        # Timeline chart
        try:
            timeline = self.get_attack_timeline(30)
            if timeline:
                days = list(timeline.keys())
                counts = list(timeline.values())

                plt.figure(figsize=(12, 6))
                plt.plot(days, counts, marker="o", linewidth=2, markersize=6, color="#d32f2f")
                plt.fill_between(range(len(days)), counts, alpha=0.3, color="#d32f2f")
                plt.title("Attack Timeline (Last 30 Days)", fontsize=14, fontweight="bold")
                plt.xlabel("Date")
                plt.ylabel("Number of Attacks")
                plt.xticks(rotation=45)
                plt.grid(True, alpha=0.3)
                plt.tight_layout()
                plt.savefig(f"{output_dir}/timeline.png", dpi=100)
                plt.close()
                self.logger.info(f"Timeline chart saved: {output_dir}/timeline.png")
        except Exception as e:
            self.logger.error(f"Error generating timeline chart: {e}")

        # Top IPs bar chart
        try:
            top_ips = self.get_top_ips(10)
            if top_ips:
                ips = [ip["ip"] for ip in top_ips]
                counts = [ip["attempts"] for ip in top_ips]

                plt.figure(figsize=(12, 6))
                plt.barh(ips, counts, color="#d32f2f")
                plt.xlabel("Number of Attempts")
                plt.title("Top 10 Attacking IP Addresses", fontsize=14, fontweight="bold")
                plt.gca().invert_yaxis()
                plt.tight_layout()
                plt.savefig(f"{output_dir}/top_ips.png", dpi=100)
                plt.close()
                self.logger.info(f"Top IPs chart saved: {output_dir}/top_ips.png")
        except Exception as e:
            self.logger.error(f"Error generating top IPs chart: {e}")

        # Countries pie chart
        try:
            top_countries = self.get_top_countries(8)
            if top_countries:
                countries = [c["country"] for c in top_countries]
                counts = [c["attacks"] for c in top_countries]

                plt.figure(figsize=(10, 8))
                plt.pie(counts, labels=countries, autopct="%1.1f%%", startangle=90)
                plt.title("Attacks by Country", fontsize=14, fontweight="bold")
                plt.tight_layout()
                plt.savefig(f"{output_dir}/countries.png", dpi=100)
                plt.close()
                self.logger.info(f"Countries chart saved: {output_dir}/countries.png")
        except Exception as e:
            self.logger.error(f"Error generating countries chart: {e}")


def main() -> None:
    """Main entry point."""
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s - %(levelname)s - %(message)s",
    )

    parser = argparse.ArgumentParser(
        description="Analyze SSH honeypot logs and generate threat reports"
    )
    parser.add_argument(
        "--input", "-i",
        required=True,
        help="Input log file (JSON)",
    )
    parser.add_argument(
        "--output", "-o",
        default="reports/",
        help="Output directory for reports (default: reports/)",
    )
    parser.add_argument(
        "--format", "-f",
        choices=["text", "csv", "html", "all"],
        default="text",
        help="Report format (default: text)",
    )
    parser.add_argument(
        "--charts",
        action="store_true",
        help="Generate matplotlib charts",
    )

    args = parser.parse_args()

    # Create analyzer
    analyzer = ThreatAnalyzer(args.input)

    if not analyzer.entries:
        print("No log entries found.")
        return

    # Generate reports
    os.makedirs(args.output, exist_ok=True)

    if args.format in ["text", "all"]:
        report = analyzer.generate_text_report()
        print(report)

        output_file = os.path.join(args.output, "threat_report.txt")
        with open(output_file, "w") as f:
            f.write(report)
        print(f"\nText report saved: {output_file}")

    if args.format in ["csv", "all"]:
        output_file = os.path.join(args.output, "threat_report.csv")
        analyzer.export_csv(output_file)

    if args.format in ["html", "all"]:
        output_file = os.path.join(args.output, "threat_report.html")
        analyzer.generate_html_report(output_file)

    if args.charts:
        analyzer.generate_charts(args.output)


if __name__ == "__main__":
    main()
