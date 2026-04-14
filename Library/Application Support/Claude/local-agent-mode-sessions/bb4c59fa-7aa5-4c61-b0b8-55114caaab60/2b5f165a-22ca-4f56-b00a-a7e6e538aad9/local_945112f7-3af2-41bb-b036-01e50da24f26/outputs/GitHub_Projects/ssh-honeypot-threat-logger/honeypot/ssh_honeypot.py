"""
SSH Honeypot Server
Main module for the SSH honeypot that listens for and logs brute-force attempts.
"""

import argparse
import logging
import logging.handlers
import os
import socket
import sys
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Dict, Optional, Set, Tuple

import paramiko
import yaml

from honeypot.fake_shell import FakeShell
from honeypot.geo_lookup import GeoIPLookup
from honeypot.threat_logger import ThreatLogger


class SSHServerInterface(paramiko.ServerInterface):
    """
    SSH server implementation using paramiko.
    Handles authentication and session management.
    """

    def __init__(
        self,
        client_address: Tuple[str, int],
        threat_logger: ThreatLogger,
        config: Dict,
        geo_lookup: Optional[GeoIPLookup] = None,
    ) -> None:
        """
        Initialize SSH server interface.

        Args:
            client_address: Tuple of (host, port) from connecting client
            threat_logger: ThreatLogger instance for logging events
            config: Configuration dictionary
            geo_lookup: Optional GeoIPLookup instance for IP geolocation
        """
        self.client_ip = client_address[0]
        self.client_port = client_address[1]
        self.threat_logger = threat_logger
        self.config = config
        self.geo_lookup = geo_lookup
        self.auth_attempts = 0
        self.event_id = f"{self.client_ip}_{int(time.time() * 1000)}"

        self.logger = logging.getLogger(__name__)

    def check_auth_password(self, username: str, password: str) -> int:
        """
        Handle password authentication attempt.

        Args:
            username: Username provided by client
            password: Password provided by client

        Returns:
            paramiko.AUTH_SUCCESSFUL or paramiko.AUTH_FAILED
        """
        self.auth_attempts += 1
        max_attempts = self.config.get("honeypot", {}).get("max_auth_attempts", 5)

        # Log authentication attempt
        location = {}
        if self.geo_lookup:
            location = self.geo_lookup.lookup(self.client_ip)

        self.threat_logger.log_auth_attempt(
            source_ip=self.client_ip,
            source_port=self.client_port,
            username=username,
            password=password,
            auth_method="password",
            location=location,
        )

        # Reject all credentials (honeypot behavior)
        if self.auth_attempts > max_attempts:
            self.logger.warning(
                f"Client {self.client_ip} exceeded max auth attempts"
            )
            return paramiko.AUTH_FAILED

        # Optionally allow specific accounts for interactive shell logging
        default_creds = self.config.get("honeypot", {}).get(
            "default_credentials", []
        )
        for cred in default_creds:
            if username == cred.get("username") and password == cred.get("password"):
                self.logger.info(f"Allowed interactive session for {username}")
                return paramiko.AUTH_SUCCESSFUL

        return paramiko.AUTH_FAILED

    def check_auth_publickey(self, username: str, key: paramiko.PKey) -> int:
        """
        Handle public key authentication attempt.

        Args:
            username: Username provided by client
            key: Public key object

        Returns:
            paramiko.AUTH_FAILED (honeypot rejects all public key auth)
        """
        self.auth_attempts += 1
        self.threat_logger.log_auth_attempt(
            source_ip=self.client_ip,
            source_port=self.client_port,
            username=username,
            password=f"[PublicKey: {key.get_name()}]",
            auth_method="publickey",
        )
        return paramiko.AUTH_FAILED

    def get_allowed_auths(self, username: str) -> str:
        """Return allowed authentication methods."""
        return "password,publickey"

    def check_channel_request(
        self, kind: str, chanid: int
    ) -> paramiko.OPEN_SUCCEEDED:
        """Handle channel requests."""
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_shell_request(self, channel: paramiko.Channel) -> int:
        """Handle shell request."""
        channel.send(
            f"Welcome to {self.config.get('shell', {}).get('fake_hostname', 'honeypot')}!\n"
        )
        return paramiko.OPEN_SUCCEEDED

    def check_channel_exec_request(
        self, channel: paramiko.Channel, command: str
    ) -> int:
        """Handle command execution request."""
        return paramiko.OPEN_SUCCEEDED


class SSHHoneypotServer:
    """
    Main SSH Honeypot Server that listens for connections and logs threats.
    """

    def __init__(self, config_path: Optional[str] = None) -> None:
        """
        Initialize SSH honeypot server.

        Args:
            config_path: Path to YAML configuration file
        """
        self.config = self._load_config(config_path)
        self._setup_logging()
        self.logger = logging.getLogger(__name__)

        # Initialize threat logger
        self.threat_logger = ThreatLogger(
            log_file=self.config.get("logging", {}).get("log_file", "logs/honeypot.json")
        )

        # Initialize GeoIP lookup if enabled
        self.geo_lookup: Optional[GeoIPLookup] = None
        if self.config.get("geolocation", {}).get("enabled", True):
            geo_config = self.config.get("geolocation", {})
            self.geo_lookup = GeoIPLookup(
                cache_file=geo_config.get("cache_file", "cache/geoip.json"),
                cache_ttl_hours=geo_config.get("cache_ttl_hours", 24),
                timeout_seconds=geo_config.get("timeout_seconds", 5),
            )

        # Rate limiting: track connections per IP
        self.connection_counts: Dict[str, list] = {}
        self.rate_limit_lock = threading.Lock()

        # Load or generate host key
        self._setup_host_key()

        # Server socket
        self.server_socket: Optional[socket.socket] = None
        self.running = False
        self.client_threads: Set[threading.Thread] = set()
        self.shutdown_event = threading.Event()

    def _load_config(self, config_path: Optional[str]) -> Dict:
        """
        Load configuration from YAML file.

        Args:
            config_path: Path to configuration file

        Returns:
            Configuration dictionary
        """
        if config_path is None:
            config_path = "config/config.yaml"

        default_config = {
            "honeypot": {
                "host": "0.0.0.0",
                "port": 2222,
                "timeout": 30,
                "max_auth_attempts": 5,
                "rate_limit": 10,  # connections per minute per IP
                "default_credentials": [
                    {"username": "admin", "password": "admin"},
                    {"username": "root", "password": "root"},
                ],
            },
            "ssh": {
                "banner": "Ubuntu 20.04.1 LTS (GNU/Linux 5.4.0-42-generic x86_64)",
                "host_key_path": "keys/ssh_host_key",
                "enable_shell": True,
            },
            "logging": {
                "log_file": "logs/honeypot.json",
                "log_level": "INFO",
                "log_rotation": "daily",
                "max_log_size": "100MB",
                "retention_days": 90,
            },
            "geolocation": {
                "enabled": True,
                "provider": "ip-api",
                "cache_file": "cache/geoip.json",
                "cache_ttl_hours": 24,
                "timeout_seconds": 5,
            },
            "shell": {
                "enable_interactive": True,
                "fake_hostname": "honeypot-01",
                "fake_os": "Linux 5.4.0",
                "command_logging": True,
                "max_command_length": 1000,
            },
        }

        # Load and merge user config if exists
        if os.path.exists(config_path):
            try:
                with open(config_path, "r") as f:
                    user_config = yaml.safe_load(f) or {}
                self._merge_dicts(default_config, user_config)
                print(f"Loaded configuration from {config_path}")
            except Exception as e:
                print(f"Error loading config file: {e}. Using defaults.")

        return default_config

    @staticmethod
    def _merge_dicts(base: Dict, override: Dict) -> None:
        """
        Recursively merge override dict into base dict.

        Args:
            base: Base configuration dictionary
            override: Override configuration dictionary
        """
        for key, value in override.items():
            if isinstance(value, dict) and key in base and isinstance(base[key], dict):
                SSHHoneypotServer._merge_dicts(base[key], value)
            else:
                base[key] = value

    def _setup_logging(self) -> None:
        """Configure application logging."""
        log_level = self.config.get("logging", {}).get("log_level", "INFO")
        logging.basicConfig(
            level=getattr(logging, log_level),
            format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
            handlers=[
                logging.StreamHandler(sys.stdout),
            ],
        )

    def _setup_host_key(self) -> None:
        """Load or generate SSH host key."""
        key_path = self.config.get("ssh", {}).get("host_key_path", "keys/ssh_host_key")

        # Create keys directory if it doesn't exist
        os.makedirs(os.path.dirname(key_path) or "keys", exist_ok=True)

        if os.path.exists(key_path):
            try:
                self.host_key = paramiko.RSAKey(filename=key_path)
                self.logger.info(f"Loaded host key from {key_path}")
            except Exception as e:
                self.logger.error(f"Error loading host key: {e}")
                sys.exit(1)
        else:
            self.logger.warning(f"Host key not found at {key_path}")
            self.logger.warning("Run: python keys/generate_keys.py")
            sys.exit(1)

    def _check_rate_limit(self, client_ip: str) -> bool:
        """
        Check if client IP has exceeded rate limit.

        Args:
            client_ip: Client IP address

        Returns:
            True if within limit, False if exceeded
        """
        rate_limit = self.config.get("honeypot", {}).get("rate_limit", 10)
        current_time = time.time()
        window = 60  # 1-minute window

        with self.rate_limit_lock:
            if client_ip not in self.connection_counts:
                self.connection_counts[client_ip] = []

            # Remove old entries outside the window
            self.connection_counts[client_ip] = [
                t for t in self.connection_counts[client_ip]
                if current_time - t < window
            ]

            # Check limit
            if len(self.connection_counts[client_ip]) >= rate_limit:
                self.logger.warning(
                    f"Rate limit exceeded for {client_ip}: "
                    f"{len(self.connection_counts[client_ip])} connections in 60s"
                )
                return False

            # Add current connection
            self.connection_counts[client_ip].append(current_time)
            return True

    def _handle_client(
        self, client_socket: socket.socket, client_address: Tuple[str, int]
    ) -> None:
        """
        Handle individual client connection.

        Args:
            client_socket: Connected client socket
            client_address: Client address (IP, port)
        """
        client_ip = client_address[0]
        connection_id = f"{client_ip}_{int(time.time() * 1000)}"

        try:
            # Check rate limit
            if not self._check_rate_limit(client_ip):
                client_socket.close()
                return

            self.logger.info(f"New SSH connection from {client_ip}:{client_address[1]}")

            # Set up SSH transport
            transport = paramiko.Transport(client_socket)
            transport.set_subsystem_handler(
                "sftp", paramiko.SFTPServer, FakeSFTPServer
            )

            # Set custom banner
            banner = self.config.get("ssh", {}).get(
                "banner", "Ubuntu 20.04.1 LTS (GNU/Linux 5.4.0-42-generic x86_64)"
            )
            transport.local_version = f"SSH-2.0-OpenSSH_8.2p1 {banner}"

            # Add host key
            transport.add_server_key(self.host_key)

            # Start server
            server = SSHServerInterface(
                client_address, self.threat_logger, self.config, self.geo_lookup
            )
            transport.start_server(server=server)

            # Log connection
            location = {}
            if self.geo_lookup:
                location = self.geo_lookup.lookup(client_ip)

            self.threat_logger.log_connection(
                source_ip=client_ip,
                source_port=client_address[1],
                location=location,
                event_id=connection_id,
            )

            # Handle interactive shell if authenticated and enabled
            if transport.is_authenticated() and self.config.get("shell", {}).get(
                "enable_interactive", True
            ):
                channel = transport.accept(timeout=self.config.get(
                    "honeypot", {}
                ).get("timeout", 30))

                if channel is not None:
                    fake_shell = FakeShell(
                        channel=channel,
                        client_ip=client_ip,
                        threat_logger=self.threat_logger,
                        config=self.config,
                    )
                    fake_shell.run()

            # Keep connection alive
            while transport.is_active():
                time.sleep(1)
                if self.shutdown_event.is_set():
                    break

        except paramiko.AuthenticationException as e:
            self.logger.warning(f"Authentication failed for {client_ip}: {e}")
        except paramiko.SSHException as e:
            self.logger.warning(f"SSH error from {client_ip}: {e}")
        except Exception as e:
            self.logger.error(f"Unexpected error handling {client_ip}: {e}")
        finally:
            try:
                client_socket.close()
            except Exception:
                pass
            self.logger.info(f"Connection closed: {client_ip}")

    def start(self) -> None:
        """Start the SSH honeypot server."""
        host = self.config.get("honeypot", {}).get("host", "0.0.0.0")
        port = self.config.get("honeypot", {}).get("port", 2222)

        # Create server socket
        self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

        try:
            self.server_socket.bind((host, port))
            self.server_socket.listen(100)
            self.running = True

            self.logger.info(f"SSH Honeypot listening on {host}:{port}")
            self.logger.info("Press Ctrl+C to stop")

            # Accept connections loop
            while self.running:
                try:
                    client_socket, client_address = self.server_socket.accept()

                    # Handle in thread
                    thread = threading.Thread(
                        target=self._handle_client,
                        args=(client_socket, client_address),
                        daemon=True,
                    )
                    thread.start()
                    self.client_threads.add(thread)

                    # Clean up finished threads
                    self.client_threads = {
                        t for t in self.client_threads if t.is_alive()
                    }

                except KeyboardInterrupt:
                    break
                except Exception as e:
                    self.logger.error(f"Error accepting connection: {e}")

        except Exception as e:
            self.logger.error(f"Failed to start server: {e}")
            sys.exit(1)
        finally:
            self.stop()

    def stop(self) -> None:
        """Gracefully stop the server."""
        self.logger.info("Stopping SSH honeypot...")
        self.running = False
        self.shutdown_event.set()

        # Close server socket
        if self.server_socket:
            try:
                self.server_socket.close()
            except Exception:
                pass

        # Wait for active connections to close
        self.logger.info("Waiting for active connections to close...")
        for _ in range(30):  # 30 second timeout
            if not any(t.is_alive() for t in self.client_threads):
                break
            time.sleep(1)

        self.logger.info("SSH honeypot stopped")


class FakeSFTPServer(paramiko.SFTPServer):
    """Fake SFTP server that logs requests."""

    def session_started(self) -> None:
        """Handle SFTP session start."""
        pass

    def session_ended(self) -> None:
        """Handle SFTP session end."""
        pass


def main() -> None:
    """Main entry point."""
    parser = argparse.ArgumentParser(
        description="SSH Honeypot - Detect and log SSH brute-force attempts"
    )
    parser.add_argument(
        "--config", "-c",
        type=str,
        default="config/config.yaml",
        help="Path to configuration file (default: config/config.yaml)",
    )
    parser.add_argument(
        "--port", "-p",
        type=int,
        help="Override listen port from config",
    )
    parser.add_argument(
        "--debug", "-d",
        action="store_true",
        help="Enable debug logging",
    )

    args = parser.parse_args()

    # Create honeypot server
    honeypot = SSHHoneypotServer(config_path=args.config)

    # Override port if specified
    if args.port:
        honeypot.config["honeypot"]["port"] = args.port

    # Enable debug if requested
    if args.debug:
        honeypot.config["logging"]["log_level"] = "DEBUG"
        logging.getLogger().setLevel(logging.DEBUG)

    # Start server
    try:
        honeypot.start()
    except KeyboardInterrupt:
        print("\nShutting down...")
        honeypot.stop()


if __name__ == "__main__":
    main()
