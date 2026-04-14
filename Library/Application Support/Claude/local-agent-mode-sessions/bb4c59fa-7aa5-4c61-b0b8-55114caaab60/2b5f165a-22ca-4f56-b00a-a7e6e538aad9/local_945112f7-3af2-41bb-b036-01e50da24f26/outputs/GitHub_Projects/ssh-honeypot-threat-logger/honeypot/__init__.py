"""SSH Honeypot & Threat Logger Package."""

__version__ = "1.0.0"
__author__ = "Dominic Taylor"
__description__ = "Professional SSH honeypot with threat intelligence analysis"

from honeypot.ssh_honeypot import SSHHoneypot
from honeypot.threat_logger import ThreatLogger
from honeypot.fake_shell import FakeShell

__all__ = ["SSHHoneypot", "ThreatLogger", "FakeShell"]
