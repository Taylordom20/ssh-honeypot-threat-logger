"""
Fake Shell Environment
Simulates a Linux shell with realistic command responses and file system structure.
"""

import logging
import os
import re
import time
from datetime import datetime, timedelta
from typing import Dict, List, Optional

import paramiko

from honeypot.threat_logger import ThreatLogger


class FakeShell:
    """
    Fake Linux shell environment that mimics realistic shell behavior.
    Supports common commands with fabricated but realistic responses.
    """

    def __init__(
        self,
        channel: paramiko.Channel,
        client_ip: str,
        threat_logger: ThreatLogger,
        config: Dict,
    ) -> None:
        """
        Initialize fake shell.

        Args:
            channel: Paramiko SSH channel
            client_ip: Client IP address
            threat_logger: ThreatLogger instance
            config: Configuration dictionary
        """
        self.channel = channel
        self.client_ip = client_ip
        self.threat_logger = threat_logger
        self.config = config
        self.logger = logging.getLogger(__name__)

        # Shell state
        self.current_directory = "/home/user"
        self.hostname = config.get("shell", {}).get("fake_hostname", "honeypot-01")
        self.username = "user"
        self.commands_executed: List[str] = []

        # Fake filesystem
        self.fake_filesystem = self._init_filesystem()

        # Command handlers
        self.command_handlers = {
            "ls": self._cmd_ls,
            "pwd": self._cmd_pwd,
            "whoami": self._cmd_whoami,
            "uname": self._cmd_uname,
            "cat": self._cmd_cat,
            "cd": self._cmd_cd,
            "echo": self._cmd_echo,
            "id": self._cmd_id,
            "w": self._cmd_w,
            "who": self._cmd_who,
            "ps": self._cmd_ps,
            "ifconfig": self._cmd_ifconfig,
            "ip": self._cmd_ip,
            "netstat": self._cmd_netstat,
            "ss": self._cmd_ss,
            "hostname": self._cmd_hostname,
            "date": self._cmd_date,
            "history": self._cmd_history,
            "env": self._cmd_env,
            "printenv": self._cmd_printenv,
            "uptime": self._cmd_uptime,
            "free": self._cmd_free,
            "df": self._cmd_df,
            "mount": self._cmd_mount,
            "useradd": self._cmd_useradd,
            "sudo": self._cmd_sudo,
            "wget": self._cmd_wget,
            "curl": self._cmd_curl,
            "help": self._cmd_help,
            "clear": self._cmd_clear,
            "exit": self._cmd_exit,
            "logout": self._cmd_logout,
        }

    def _init_filesystem(self) -> Dict:
        """Initialize fake filesystem structure."""
        return {
            "/": {
                "type": "directory",
                "contents": ["bin", "boot", "dev", "etc", "home", "lib", "opt", "root", "sbin", "sys", "tmp", "usr", "var"],
            },
            "/etc": {
                "type": "directory",
                "contents": ["passwd", "shadow", "group", "hosts", "hostname", "fstab", "sudoers"],
            },
            "/etc/passwd": {
                "type": "file",
                "content": "root:x:0:0:root:/root:/bin/bash\n"
                "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
                "bin:x:2:2:bin:/bin:/usr/sbin/nologin\n"
                "sys:x:3:3:sys:/dev:/usr/sbin/nologin\n"
                "user:x:1000:1000:user:/home/user:/bin/bash\n"
                "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n",
            },
            "/etc/shadow": {
                "type": "file",
                "content": "[Permission denied]\n",
            },
            "/home": {
                "type": "directory",
                "contents": ["user"],
            },
            "/home/user": {
                "type": "directory",
                "contents": [".bashrc", ".bash_history", ".ssh", "Documents", "Downloads", "Desktop"],
            },
            "/home/user/.ssh": {
                "type": "directory",
                "contents": ["id_rsa", "id_rsa.pub", "authorized_keys", "known_hosts"],
            },
            "/var": {
                "type": "directory",
                "contents": ["log", "cache", "run", "tmp"],
            },
            "/var/log": {
                "type": "directory",
                "contents": ["auth.log", "syslog", "kern.log", "apache2", "nginx"],
            },
            "/var/log/auth.log": {
                "type": "file",
                "content": "Apr 13 14:23:15 honeypot-01 sshd[1234]: Failed password for invalid user admin from 192.168.1.1 port 54321 ssh2\n"
                "Apr 13 14:24:20 honeypot-01 sshd[1235]: Failed password for root from 192.168.1.2 port 54322 ssh2\n"
                "Apr 13 14:25:10 honeypot-01 sshd[1236]: Received disconnect from 192.168.1.1 port 54321 [preauth]\n",
            },
            "/usr": {
                "type": "directory",
                "contents": ["bin", "lib", "local", "share", "src"],
            },
            "/tmp": {
                "type": "directory",
                "contents": ["ssh-XXXXX", "tmp.txt"],
            },
        }

    def run(self) -> None:
        """Start interactive shell."""
        try:
            self.channel.send(
                f"{self.username}@{self.hostname}:~$ "
            )

            while True:
                command_bytes = self.channel.recv(1024)

                if not command_bytes:
                    break

                command = command_bytes.decode("utf-8", errors="ignore").strip()

                if not command:
                    self.channel.send(f"{self.username}@{self.hostname}:~$ ")
                    continue

                # Log command
                if self.config.get("shell", {}).get("command_logging", True):
                    max_len = self.config.get("shell", {}).get("max_command_length", 1000)
                    if len(command) <= max_len:
                        self.commands_executed.append(command)
                        self.threat_logger.log_command(
                            source_ip=self.client_ip,
                            command=command,
                        )

                # Execute command
                output = self._execute_command(command)

                # Send output
                if output:
                    self.channel.send(output)

                # Send prompt
                self.channel.send(f"{self.username}@{self.hostname}:~$ ")

        except Exception as e:
            self.logger.error(f"Error in shell: {e}")
        finally:
            self.channel.close()

    def _execute_command(self, command: str) -> str:
        """
        Execute command and return output.

        Args:
            command: Command string to execute

        Returns:
            Command output string
        """
        # Parse command and arguments
        parts = command.split()
        if not parts:
            return ""

        cmd = parts[0]
        args = parts[1:] if len(parts) > 1 else []

        # Route to handler
        if cmd in self.command_handlers:
            try:
                return self.command_handlers[cmd](args) + "\n"
            except Exception as e:
                self.logger.error(f"Error executing {cmd}: {e}")
                return f"bash: {cmd}: command execution error\n"

        # Unknown command
        return f"bash: {cmd}: command not found\n"

    def _cmd_ls(self, args: List[str]) -> str:
        """List directory contents."""
        path = args[0] if args and not args[0].startswith("-") else self.current_directory

        if path in self.fake_filesystem and self.fake_filesystem[path]["type"] == "directory":
            contents = self.fake_filesystem[path]["contents"]

            if "-la" in args or "-lah" in args:
                output = "total 32\n"
                output += "drwxr-xr-x  4 user user 4096 Apr 13 14:00 .\n"
                output += "drwxr-xr-x  3 root root 4096 Apr  1 10:00 ..\n"
                for item in contents:
                    output += f"-rw-r--r--  1 user user  1234 Apr 13 14:00 {item}\n"
            else:
                output = "  ".join(contents)

            return output
        else:
            return f"ls: cannot access '{path}': No such file or directory"

    def _cmd_pwd(self, args: List[str]) -> str:
        """Print working directory."""
        return self.current_directory

    def _cmd_whoami(self, args: List[str]) -> str:
        """Print current user."""
        return self.username

    def _cmd_uname(self, args: List[str]) -> str:
        """Print system information."""
        if "-a" in args:
            return "Linux honeypot-01 5.4.0-42-generic #46-Ubuntu SMP Fri Jul 10 00:24:02 UTC 2020 x86_64 x86_64 x86_64 GNU/Linux"
        elif "-s" in args:
            return "Linux"
        elif "-r" in args:
            return "5.4.0-42-generic"
        else:
            return "Linux"

    def _cmd_cat(self, args: List[str]) -> str:
        """Display file contents."""
        if not args:
            return "cat: missing file operand"

        filepath = args[0]

        if filepath in self.fake_filesystem and self.fake_filesystem[filepath]["type"] == "file":
            return self.fake_filesystem[filepath].get("content", "")
        else:
            return f"cat: {filepath}: No such file or directory"

    def _cmd_cd(self, args: List[str]) -> str:
        """Change directory."""
        if not args or args[0] == "~":
            self.current_directory = "/home/user"
        elif args[0] == "..":
            parts = self.current_directory.split("/")
            if len(parts) > 1:
                self.current_directory = "/".join(parts[:-1]) or "/"
        elif args[0].startswith("/"):
            if args[0] in self.fake_filesystem:
                self.current_directory = args[0]
            else:
                return f"bash: cd: {args[0]}: No such file or directory"
        else:
            new_path = f"{self.current_directory}/{args[0]}"
            if new_path in self.fake_filesystem:
                self.current_directory = new_path
            else:
                return f"bash: cd: {args[0]}: No such file or directory"

        return ""

    def _cmd_echo(self, args: List[str]) -> str:
        """Echo text."""
        return " ".join(args)

    def _cmd_id(self, args: List[str]) -> str:
        """Print user identity."""
        return "uid=1000(user) gid=1000(user) groups=1000(user),4(adm),24(cdrom),27(sudo),30(dip),46(plugdev),116(lpadmin),126(sambashare)"

    def _cmd_w(self, args: List[str]) -> str:
        """Show logged in users."""
        return (
            " 14:32:15 up 45 days, 12:23,  1 user,  load average: 0.12, 0.08, 0.06\n"
            "USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\n"
            f"user     pts/0    {self.client_ip}    14:30    0.00s  0.02s  0.00s ssh\n"
        )

    def _cmd_who(self, args: List[str]) -> str:
        """Show logged in users."""
        return f"{self.username}     pts/0        Apr 13 14:30 ({self.client_ip})\n"

    def _cmd_ps(self, args: List[str]) -> str:
        """List running processes."""
        if "aux" in " ".join(args):
            return (
                "USER       PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n"
                "root         1  0.0  0.1  19232  3036 ?        Ss   Apr13   0:01 /bin/systemd --system --deserialize\n"
                "root        45  0.0  0.0   5432  1028 ?        Ss   Apr13   0:00 /usr/sbin/sshd -D\n"
                "user      1234  0.2  0.5  19456  5120 pts/0    S    14:30   0:02 -bash\n"
                "user      1242  0.0  0.3   9456  3456 pts/0    R+   14:32   0:00 ps aux\n"
            )
        else:
            return (
                "PID TTY          TIME CMD\n"
                "  1 ?        00:00:01 systemd\n"
                " 45 ?        00:00:00 sshd\n"
                "1234 pts/0    00:00:02 bash\n"
                "1242 pts/0    00:00:00 ps\n"
            )

    def _cmd_ifconfig(self, args: List[str]) -> str:
        """Display network interfaces."""
        return (
            "eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n"
            "        inet 10.0.0.50  netmask 255.255.255.0  broadcast 10.0.0.255\n"
            "        inet6 fe80::42:1ff:fe00:0  prefixlen 64  scopeid 0x20<link>\n"
            "        ether 02:42:0a:00:00:32  txqueuelen 0  (Ethernet)\n"
            "        RX packets 1024  bytes 524288 (512 KiB)\n"
            "        RX errors 0  dropped 0  overruns 0  frame 0\n"
            "        TX packets 1024  bytes 524288 (512 KiB)\n"
            "        TX errors 0  dropped 0 overruns 0  carrier 0  collisions 0\n\n"
            "lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n"
            "        inet 127.0.0.1  netmask 255.0.0.0\n"
            "        inet6 ::1  prefixlen 128  scopeid 0x10<host>\n"
            "        loop  txqueuelen 1000  (Local Loopback)\n"
            "        RX packets 128  bytes 10240 (10 KiB)\n"
            "        RX errors 0  dropped 0  overruns 0  frame 0\n"
            "        TX packets 128  bytes 10240 (10 KiB)\n"
            "        TX errors 0  dropped 0 overruns 0  carrier 0  collisions 0\n"
        )

    def _cmd_ip(self, args: List[str]) -> str:
        """IP command (newer than ifconfig)."""
        if args and "addr" in args:
            return (
                "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN\n"
                "    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n"
                "    inet 127.0.0.1/8 scope host lo\n"
                "    inet6 ::1/128 scope host\n"
                "2: eth0: <BROADCAST,RUNNING,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc pfifo_fast state UP\n"
                "    link/ether 02:42:0a:00:00:32 brd ff:ff:ff:ff:ff:ff\n"
                "    inet 10.0.0.50/24 brd 10.0.0.255 scope global eth0\n"
                "    inet6 fe80::42:1ff:fe00:0/64 scope link\n"
            )
        else:
            return "10.0.0.50"

    def _cmd_netstat(self, args: List[str]) -> str:
        """Network statistics."""
        return (
            "Active Internet connections (servers and established)\n"
            "Proto Recv-Q Send-Q Local Address           Foreign Address         State\n"
            "tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN\n"
            "tcp        0      0 0.0.0.0:80              0.0.0.0:*               LISTEN\n"
            "tcp        0      0 0.0.0.0:443             0.0.0.0:*               LISTEN\n"
            f"tcp        0     36 10.0.0.50:22           {self.client_ip}:12345   ESTABLISHED\n"
        )

    def _cmd_ss(self, args: List[str]) -> str:
        """Socket statistics (modern alternative to netstat)."""
        return (
            "Netid State    Recv-Q Send-Q    Local Address:Port      Peer Address:Port\n"
            "tcp   LISTEN   0      128           0.0.0.0:22             0.0.0.0:*\n"
            "tcp   LISTEN   0      128           0.0.0.0:80             0.0.0.0:*\n"
            f"tcp   ESTAB    0      0          10.0.0.50:22    {self.client_ip}:12345\n"
        )

    def _cmd_hostname(self, args: List[str]) -> str:
        """Print hostname."""
        return self.hostname

    def _cmd_date(self, args: List[str]) -> str:
        """Print date and time."""
        now = datetime.now()
        return now.strftime("%a %b %d %H:%M:%S %Z %Y")

    def _cmd_history(self, args: List[str]) -> str:
        """Show command history."""
        if not self.commands_executed:
            return ""

        output = ""
        for i, cmd in enumerate(self.commands_executed[-20:], 1):
            output += f"  {i}  {cmd}\n"

        return output

    def _cmd_env(self, args: List[str]) -> str:
        """Show environment variables."""
        return (
            "USER=user\n"
            "SHELL=/bin/bash\n"
            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n"
            "PWD=/home/user\n"
            "LANG=en_US.UTF-8\n"
            "HOME=/home/user\n"
            "LOGNAME=user\n"
            "SSH_CLIENT={} 22\n"
            "SSH_CONNECTION={} 10.0.0.50 22\n"
        )

    def _cmd_printenv(self, args: List[str]) -> str:
        """Print environment variables."""
        return self._cmd_env(args)

    def _cmd_uptime(self, args: List[str]) -> str:
        """Show uptime."""
        return " 14:32:15 up 45 days, 12:23,  1 user,  load average: 0.12, 0.08, 0.06"

    def _cmd_free(self, args: List[str]) -> str:
        """Show memory usage."""
        if "-m" in args or "-h" in args:
            return (
                "                total        used        free      shared  buff/cache   available\n"
                "Mem:             7945        2341        3254         156        2350        5210\n"
                "Swap:            2048         512        1536\n"
            )
        else:
            return (
                "              total        used        free      shared  buff/cache   available\n"
                "Mem:        8120672     2391040     3330560      160256     2399072     5336192\n"
                "Swap:       2097152      524288     1572864\n"
            )

    def _cmd_df(self, args: List[str]) -> str:
        """Disk free space."""
        if "-h" in args:
            return (
                "Filesystem      Size  Used Avail Use% Mounted on\n"
                "udev            3.9G     0  3.9G   0% /dev\n"
                "tmpfs           798M  996K  797M   1% /run\n"
                "/dev/sda1        50G   12G   36G  26% /\n"
                "tmpfs           3.9G     0  3.9G   0% /dev/shm\n"
                "tmpfs           5.0M     0  5.0M   0% /run/lock\n"
                "tmpfs           3.9G     0  3.9G   0% /sys/fs/cgroup\n"
            )
        else:
            return (
                "Filesystem     1K-blocks    Used Available Use% Mounted on\n"
                "udev             4079460       0   4079460   0% /dev\n"
                "tmpfs             817920    1020    816900   1% /run\n"
                "/dev/sda1       52428800 12582912  37376896  26% /\n"
                "tmpfs            4089600       0   4089600   0% /dev/shm\n"
                "tmpfs               5120       0      5120   0% /run/lock\n"
            )

    def _cmd_mount(self, args: List[str]) -> str:
        """Show mounted filesystems."""
        return (
            "/dev/sda1 on / type ext4 (rw,relatime,data=ordered)\n"
            "proc on /proc type proc (rw,nosuid,nodev,noexec,relatime)\n"
            "sysfs on /sys type sysfs (rw,nosuid,nodev,noexec,relatime)\n"
            "devtmpfs on /dev type devtmpfs (rw,nosuid,size=3972800k,nr_inodes=993200,mode=755)\n"
            "tmpfs on /dev/shm type tmpfs (rw,nosuid,nodev)\n"
        )

    def _cmd_useradd(self, args: List[str]) -> str:
        """Fake useradd (fails)."""
        return "useradd: Permission denied"

    def _cmd_sudo(self, args: List[str]) -> str:
        """Fake sudo."""
        return "[sudo] password for user: "

    def _cmd_wget(self, args: List[str]) -> str:
        """Fake wget."""
        if args:
            return (
                f"--2026-04-13 14:32:15--  {args[0]}\n"
                "Resolving example.com... 93.184.216.34\n"
                "Connecting to example.com... connected.\n"
                "HTTP request sent, awaiting response... 200 OK\n"
                "Length: 1024 [text/html]\n"
                "Saving to: 'index.html'\n"
                "100%[======>] 1,024        512KB/s   in 0.002s\n"
                "2026-04-13 14:32:15 (512 KB/s) - saved\n"
            )
        else:
            return "wget: missing URL"

    def _cmd_curl(self, args: List[str]) -> str:
        """Fake curl."""
        if args:
            return (
                "<!DOCTYPE html>\n"
                "<html>\n"
                "<head><title>Example Domain</title></head>\n"
                "<body>\n"
                "<h1>Example Domain</h1>\n"
                "<p>This domain is for use in examples and documentation.</p>\n"
                "</body>\n"
                "</html>\n"
            )
        else:
            return "curl: no URL specified"

    def _cmd_help(self, args: List[str]) -> str:
        """Show available commands."""
        commands = sorted(list(self.command_handlers.keys()))
        return "Available commands:\n" + "  ".join(f"{cmd:12}" for cmd in commands)

    def _cmd_clear(self, args: List[str]) -> str:
        """Clear screen (fake)."""
        return "\033[2J\033[H"

    def _cmd_exit(self, args: List[str]) -> str:
        """Exit shell."""
        return "exit\n"

    def _cmd_logout(self, args: List[str]) -> str:
        """Logout (same as exit)."""
        return "logout\n"
