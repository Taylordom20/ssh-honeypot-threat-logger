"""
Threat Logger
Handles structured logging of all honeypot events in JSON format.
"""

import json
import logging
import logging.handlers
import os
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Optional


class ThreatLogger:
    """
    Thread-safe JSON logging of security events and attack attempts.
    Supports log rotation and structured event logging.
    """

    def __init__(
        self,
        log_file: str = "logs/honeypot.json",
        log_level: str = "INFO",
        max_size: str = "100MB",
        retention_days: int = 90,
    ) -> None:
        """
        Initialize threat logger.

        Args:
            log_file: Path to JSON log file
            log_level: Logging level (DEBUG, INFO, WARNING, ERROR)
            max_size: Maximum log file size before rotation
            retention_days: Days to retain rotated logs
        """
        self.log_file = log_file
        self.log_level = getattr(logging, log_level, logging.INFO)
        self.retention_days = retention_days
        self.lock = threading.Lock()

        # Create logs directory if needed
        log_dir = os.path.dirname(log_file)
        if log_dir:
            os.makedirs(log_dir, exist_ok=True)

        # Initialize logger
        self.logger = logging.getLogger("threat_logger")
        self.logger.setLevel(self.log_level)

        # Configure rotation handler
        max_bytes = self._parse_size(max_size)
        handler = logging.handlers.RotatingFileHandler(
            log_file,
            maxBytes=max_bytes,
            backupCount=30,
        )

        # Set formatter to output JSON
        formatter = logging.Formatter("%(message)s")
        handler.setFormatter(formatter)

        self.logger.addHandler(handler)

        # Metrics cache
        self.metrics = {
            "total_connections": 0,
            "unique_ips": set(),
            "auth_attempts": 0,
            "successful_auths": 0,
            "failed_auths": 0,
            "commands_logged": 0,
        }

    @staticmethod
    def _parse_size(size_str: str) -> int:
        """
        Parse size string to bytes.

        Args:
            size_str: Size string (e.g., "100MB", "1GB")

        Returns:
            Size in bytes
        """
        units = {"B": 1, "KB": 1024, "MB": 1024**2, "GB": 1024**3}
        size_str = size_str.upper().strip()

        for unit, multiplier in units.items():
            if size_str.endswith(unit):
                try:
                    value = float(size_str[:-len(unit)].strip())
                    return int(value * multiplier)
                except ValueError:
                    return 100 * 1024 * 1024  # Default 100MB

        return 100 * 1024 * 1024

    def log_event(self, event_type: str, data: Dict[str, Any]) -> None:
        """
        Log a structured event.

        Args:
            event_type: Type of event (ssh_connection, auth_attempt, command, etc.)
            data: Event data dictionary
        """
        event = {
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "event_type": event_type,
            **data,
        }

        with self.lock:
            try:
                self.logger.info(json.dumps(event, default=str))
            except Exception as e:
                self.logger.error(f"Error logging event: {e}")

    def log_connection(
        self,
        source_ip: str,
        source_port: int,
        location: Optional[Dict[str, Any]] = None,
        event_id: Optional[str] = None,
    ) -> None:
        """
        Log a new SSH connection.

        Args:
            source_ip: Client IP address
            source_port: Client port
            location: Optional geolocation data
            event_id: Optional unique event identifier
        """
        data = {
            "source_ip": source_ip,
            "source_port": source_port,
            "connection_type": "ssh",
        }

        if location:
            data.update(location)

        if event_id:
            data["event_id"] = event_id

        with self.lock:
            self.metrics["total_connections"] += 1
            self.metrics["unique_ips"].add(source_ip)

        self.log_event("ssh_connection", data)

    def log_auth_attempt(
        self,
        source_ip: str,
        source_port: int,
        username: str,
        password: str,
        auth_method: str = "password",
        auth_success: bool = False,
        location: Optional[Dict[str, Any]] = None,
        connection_duration: float = 0.0,
    ) -> None:
        """
        Log an authentication attempt.

        Args:
            source_ip: Client IP address
            source_port: Client port
            username: Username attempted
            password: Password attempted
            auth_method: Authentication method (password, publickey, etc.)
            auth_success: Whether authentication succeeded
            location: Optional geolocation data
            connection_duration: Connection duration in seconds
        """
        data = {
            "source_ip": source_ip,
            "source_port": source_port,
            "username": username,
            "password": password,
            "auth_method": auth_method,
            "auth_success": auth_success,
            "connection_duration": connection_duration,
        }

        if location:
            data.update(location)

        with self.lock:
            self.metrics["auth_attempts"] += 1
            if auth_success:
                self.metrics["successful_auths"] += 1
            else:
                self.metrics["failed_auths"] += 1

        self.log_event("auth_attempt", data)

    def log_command(
        self,
        source_ip: str,
        command: str,
        exit_code: int = 0,
        output_length: int = 0,
    ) -> None:
        """
        Log a command execution.

        Args:
            source_ip: Client IP address
            command: Command string
            exit_code: Command exit code
            output_length: Length of output
        """
        data = {
            "source_ip": source_ip,
            "command": command,
            "exit_code": exit_code,
            "output_length": output_length,
        }

        with self.lock:
            self.metrics["commands_logged"] += 1

        self.log_event("command_execution", data)

    def log_sftp_request(
        self,
        source_ip: str,
        request_type: str,
        filename: str,
        success: bool = False,
    ) -> None:
        """
        Log an SFTP request.

        Args:
            source_ip: Client IP address
            request_type: Type of request (list, stat, open, etc.)
            filename: File path requested
            success: Whether request succeeded
        """
        data = {
            "source_ip": source_ip,
            "request_type": request_type,
            "filename": filename,
            "success": success,
        }

        self.log_event("sftp_request", data)

    def log_exploit_attempt(
        self,
        source_ip: str,
        exploit_type: str,
        payload: str,
        detected_by: str,
    ) -> None:
        """
        Log a suspected exploit attempt.

        Args:
            source_ip: Client IP address
            exploit_type: Type of exploit (injection, overflow, etc.)
            payload: Payload sent
            detected_by: Detection method used
        """
        data = {
            "source_ip": source_ip,
            "exploit_type": exploit_type,
            "payload": payload,
            "detected_by": detected_by,
            "severity": "high",
        }

        self.log_event("exploit_attempt", data)

    def get_metrics(self) -> Dict[str, Any]:
        """
        Get current metrics.

        Returns:
            Dictionary of metrics
        """
        with self.lock:
            return {
                "total_connections": self.metrics["total_connections"],
                "unique_ips": len(self.metrics["unique_ips"]),
                "auth_attempts": self.metrics["auth_attempts"],
                "successful_auths": self.metrics["successful_auths"],
                "failed_auths": self.metrics["failed_auths"],
                "commands_logged": self.metrics["commands_logged"],
            }

    def read_logs(
        self,
        limit: Optional[int] = None,
        event_type: Optional[str] = None,
        source_ip: Optional[str] = None,
    ) -> list:
        """
        Read and parse log file.

        Args:
            limit: Maximum number of entries to return
            event_type: Filter by event type
            source_ip: Filter by source IP

        Returns:
            List of parsed log entries
        """
        entries = []

        try:
            if not os.path.exists(self.log_file):
                return entries

            with open(self.log_file, "r") as f:
                for line in f:
                    try:
                        entry = json.loads(line.strip())

                        # Apply filters
                        if event_type and entry.get("event_type") != event_type:
                            continue
                        if source_ip and entry.get("source_ip") != source_ip:
                            continue

                        entries.append(entry)

                        # Check limit
                        if limit and len(entries) >= limit:
                            break

                    except json.JSONDecodeError:
                        continue

        except Exception as e:
            logging.error(f"Error reading logs: {e}")

        return entries

    def get_top_attacking_ips(self, limit: int = 10) -> list:
        """
        Get most active attacking IPs.

        Args:
            limit: Number of top IPs to return

        Returns:
            List of (IP, count) tuples
        """
        ip_counts: Dict[str, int] = {}

        for entry in self.read_logs(event_type="auth_attempt"):
            ip = entry.get("source_ip")
            if ip:
                ip_counts[ip] = ip_counts.get(ip, 0) + 1

        # Sort by count descending
        sorted_ips = sorted(ip_counts.items(), key=lambda x: x[1], reverse=True)

        return sorted_ips[:limit]

    def get_top_credentials(self, limit: int = 20) -> list:
        """
        Get most commonly attempted credentials.

        Args:
            limit: Number of top credentials to return

        Returns:
            List of (username:password, count) tuples
        """
        cred_counts: Dict[str, int] = {}

        for entry in self.read_logs(event_type="auth_attempt"):
            username = entry.get("username")
            password = entry.get("password")
            if username and password:
                cred = f"{username}:{password}"
                cred_counts[cred] = cred_counts.get(cred, 0) + 1

        # Sort by count descending
        sorted_creds = sorted(cred_counts.items(), key=lambda x: x[1], reverse=True)

        return sorted_creds[:limit]

    def get_attack_timeline(self, hours: int = 24) -> Dict[str, int]:
        """
        Get attack counts by hour.

        Args:
            hours: Number of hours to analyze

        Returns:
            Dictionary of hour -> count
        """
        timeline: Dict[str, int] = {}

        for entry in self.read_logs(event_type="auth_attempt"):
            timestamp = entry.get("timestamp", "")
            if timestamp:
                # Extract hour from ISO timestamp
                hour = timestamp[:13]  # YYYY-MM-DDTHH
                timeline[hour] = timeline.get(hour, 0) + 1

        return timeline

    def cleanup_old_logs(self) -> int:
        """
        Remove log files older than retention period.

        Returns:
            Number of files deleted
        """
        if not os.path.exists(self.log_file):
            return 0

        log_dir = os.path.dirname(self.log_file)
        deleted = 0

        try:
            for filename in os.listdir(log_dir):
                filepath = os.path.join(log_dir, filename)

                # Skip current log file
                if filepath == self.log_file:
                    continue

                # Check file age
                if os.path.isfile(filepath):
                    age_seconds = time.time() - os.path.getmtime(filepath)
                    age_days = age_seconds / (24 * 3600)

                    if age_days > self.retention_days:
                        try:
                            os.remove(filepath)
                            deleted += 1
                        except Exception as e:
                            logging.error(f"Error deleting {filepath}: {e}")

        except Exception as e:
            logging.error(f"Error during log cleanup: {e}")

        return deleted
