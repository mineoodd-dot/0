#!/usr/bin/env python3
"""
C2 Forensic Linux V1

Purpose:
- Collect Linux forensic artifacts related to C2 operations.
- Preserve raw, evidence-oriented outputs.
- Export per-module JSON files plus consolidated JSON and HTML summary.
"""

import os
import re
import sys
import json
import gzip
import html
import shutil
import sqlite3
import socket
import getpass
import datetime
import traceback
import platform
import subprocess
from pathlib import Path


_ORIGINAL_SUBPROCESS_RUN = subprocess.run


def _safe_subprocess_run(*args, **kwargs):
    text_mode = (
        bool(kwargs.get("text"))
        or bool(kwargs.get("universal_newlines"))
        or ("encoding" in kwargs)
    )
    if text_mode and "errors" not in kwargs:
        kwargs["errors"] = "replace"
    return _ORIGINAL_SUBPROCESS_RUN(*args, **kwargs)


subprocess.run = _safe_subprocess_run


class C2ForensicLinuxV1:
    def __init__(self, collection_config=None):
        default_config = {
            "max_text_read_bytes": 2 * 1024 * 1024,
            "max_scan_file_size_mb": 10,
            "max_scan_files_per_dir": 3000,
            "max_history_lines_per_file": 5000,
            "max_log_lines_per_file": 120000,
            "max_findings_per_rule": 2000,
            "max_recent_file_results": 5000,
            "recent_window_days": 30,
            "max_dir_depth": 6,
            "max_file_hash_size_mb": 200,
            "max_container_items": 200,
            "max_web_log_lines": 80000,
            "max_config_preview_bytes": 300000,
            "scan_roots": [
                "/etc/systemd/system",
                "/usr/local/bin",
                "/etc/cron.d",
                "/var/spool/cron",
                "/var/www",
                "/opt",
                "/tmp",
            ],
            "scan_extensions": [
                ".service",
                ".timer",
                ".socket",
                ".path",
                ".target",
                ".sh",
                ".bash",
                ".zsh",
                ".py",
                ".pl",
                ".php",
                ".conf",
                ".cfg",
                ".ini",
                ".yaml",
                ".yml",
                ".json",
                ".txt",
                ".log",
                ".desktop",
                ".cron",
            ],
        }
        if isinstance(collection_config, dict):
            default_config.update(collection_config)
        self.collection_config = default_config

        self.timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        self.output_dir = f"C2_Linux_Analysis_V1_{self.timestamp}"

        self.report = {
            "analysis_time": datetime.datetime.now().isoformat(),
            "hostname": socket.gethostname(),
            "username": getpass.getuser(),
            "platform": platform.platform(),
            "kernel": platform.release(),
            "python_version": sys.version.split()[0],
            "collector": "C2_Forensic_Linux_V1",
            "os_name": os.name,
            "linux_expected": (os.name == "posix"),
            "collection_profile": self.collection_config,
        }

    # ------------------------------
    # Common helpers
    # ------------------------------
    def create_output_directory(self):
        try:
            os.makedirs(self.output_dir, exist_ok=True)
            print(f"[+] Output directory created: {self.output_dir}")
        except Exception as exc:
            print(f"[-] Failed to create output directory: {exc}")

    def log(self, message):
        print(message)
        try:
            path = os.path.join(self.output_dir, "analysis.log")
            with open(path, "a", encoding="utf-8") as handle:
                now = datetime.datetime.now().isoformat(timespec="seconds")
                handle.write(f"{now} {message}\n")
        except Exception:
            pass

    def save_json(self, filename, data):
        try:
            path = os.path.join(self.output_dir, filename)
            with open(path, "w", encoding="utf-8") as handle:
                json.dump(data, handle, indent=2, ensure_ascii=False, default=str)
        except Exception as exc:
            self.log(f"[-] JSON save failed ({filename}): {exc}")

    def run_cmd(self, cmd, timeout=30, shell=False):
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
                shell=shell,
            )
            return {
                "ok": result.returncode == 0,
                "returncode": result.returncode,
                "stdout": result.stdout or "",
                "stderr": result.stderr or "",
                "command": cmd if isinstance(cmd, str) else " ".join(cmd),
            }
        except Exception as exc:
            return {
                "ok": False,
                "returncode": -1,
                "stdout": "",
                "stderr": str(exc),
                "command": cmd if isinstance(cmd, str) else " ".join(cmd),
            }

    def _command_exists(self, name):
        return shutil.which(name) is not None

    def _read_text_file(self, path, max_bytes=None):
        limit = (
            max_bytes
            if isinstance(max_bytes, int)
            else int(self.collection_config.get("max_text_read_bytes", 2 * 1024 * 1024))
        )
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as handle:
                return handle.read(limit)
        except Exception:
            return ""

    def _read_tail_lines(self, path, max_lines=2000, max_bytes=2 * 1024 * 1024):
        try:
            with open(path, "rb") as handle:
                handle.seek(0, os.SEEK_END)
                size = handle.tell()
                read_size = min(size, int(max_bytes))
                handle.seek(-read_size, os.SEEK_END)
                raw = handle.read(read_size)
            text = raw.decode("utf-8", errors="ignore")
            lines = text.splitlines()
            return lines[-max_lines:]
        except Exception:
            return []

    def _safe_stat(self, path):
        try:
            st = os.stat(path)
            return {
                "size_bytes": st.st_size,
                "mtime": datetime.datetime.fromtimestamp(st.st_mtime).isoformat(),
                "ctime": datetime.datetime.fromtimestamp(st.st_ctime).isoformat(),
                "atime": datetime.datetime.fromtimestamp(st.st_atime).isoformat(),
                "mode": oct(st.st_mode & 0o777),
                "uid": st.st_uid,
                "gid": st.st_gid,
            }
        except Exception:
            return {}

    def _iter_users(self):
        users = []
        try:
            if os.path.exists("/etc/passwd"):
                with open("/etc/passwd", "r", encoding="utf-8", errors="ignore") as handle:
                    for line in handle:
                        line = line.strip()
                        if not line or line.startswith("#"):
                            continue
                        parts = line.split(":")
                        if len(parts) < 7:
                            continue
                        name = parts[0]
                        home = parts[5]
                        shell = parts[6]
                        users.append({"user": name, "home": home, "shell": shell})
        except Exception:
            pass

        if not users:
            home = str(Path.home())
            users = [{"user": getpass.getuser(), "home": home, "shell": ""}]
        return users

    def _iter_candidate_homes(self):
        homes = []
        for user_item in self._iter_users():
            home = user_item.get("home", "")
            if not home:
                continue
            if home in ("/nonexistent", "/var/empty"):
                continue
            if not os.path.isdir(home):
                continue
            homes.append((user_item.get("user", "unknown"), home))
        return homes

    def _walk_limited(self, root, max_depth=None, max_files=None):
        if not os.path.isdir(root):
            return
        depth_limit = (
            int(max_depth)
            if isinstance(max_depth, int)
            else int(self.collection_config.get("max_dir_depth", 6))
        )
        files_limit = (
            int(max_files)
            if isinstance(max_files, int)
            else int(self.collection_config.get("max_scan_files_per_dir", 3000))
        )
        root_depth = root.rstrip(os.sep).count(os.sep)
        seen = 0
        for dirpath, dirnames, filenames in os.walk(root):
            current_depth = dirpath.rstrip(os.sep).count(os.sep) - root_depth
            if current_depth > depth_limit:
                dirnames[:] = []
                continue
            lower = dirpath.lower()
            if any(skip in lower for skip in ("/proc", "/sys", "/dev", "/run/docker", "/run/containerd")):
                dirnames[:] = []
                continue
            for fname in filenames:
                if seen >= files_limit:
                    return
                full = os.path.join(dirpath, fname)
                seen += 1
                yield full

    def _sha256_file(self, path, chunk_size=1024 * 1024):
        max_size = int(self.collection_config.get("max_file_hash_size_mb", 200)) * 1024 * 1024
        try:
            size = os.path.getsize(path)
            if size > max_size:
                return None
            import hashlib

            digest = hashlib.sha256()
            with open(path, "rb") as handle:
                while True:
                    chunk = handle.read(chunk_size)
                    if not chunk:
                        break
                    digest.update(chunk)
            return digest.hexdigest()
        except Exception:
            return None

    def _decode_chromium_time(self, value):
        try:
            ivalue = int(value)
            if ivalue <= 0:
                return None
            dt = datetime.datetime(1601, 1, 1) + datetime.timedelta(microseconds=ivalue)
            return dt.isoformat()
        except Exception:
            return None

    # ------------------------------
    # Collectors
    # ------------------------------
    def collect_system_context(self):
        self.log("\n[*] Collecting system context...")
        data = {
            "hostname": socket.gethostname(),
            "fqdn": socket.getfqdn(),
            "platform": platform.platform(),
            "kernel_release": platform.release(),
            "kernel_version": platform.version(),
            "architecture": platform.machine(),
            "username": getpass.getuser(),
            "current_workdir": os.getcwd(),
            "os_release": {},
            "uptime": {},
            "boot_time": {},
            "local_time": datetime.datetime.now().isoformat(),
            "utc_time": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "command_outputs": {},
        }

        if os.path.exists("/etc/os-release"):
            osr = {}
            try:
                with open("/etc/os-release", "r", encoding="utf-8", errors="ignore") as handle:
                    for line in handle:
                        line = line.strip()
                        if not line or "=" not in line:
                            continue
                        k, v = line.split("=", 1)
                        osr[k] = v.strip('"')
                data["os_release"] = osr
            except Exception:
                pass

        if os.path.exists("/proc/uptime"):
            try:
                content = self._read_text_file("/proc/uptime", max_bytes=128).strip()
                if content:
                    seconds = float(content.split()[0])
                    data["uptime"] = {
                        "seconds": int(seconds),
                        "human": str(datetime.timedelta(seconds=int(seconds))),
                    }
            except Exception:
                pass

        if self._command_exists("who"):
            out = self.run_cmd(["who", "-b"], timeout=10)
            data["boot_time"]["who_b"] = out.get("stdout", "").strip()
            data["command_outputs"]["who_b"] = out

        for cmd_name, cmd in [
            ("uname_a", ["uname", "-a"]),
            ("id", ["id"]),
            ("last_boot", ["last", "-x", "reboot", "-n", "5"]),
        ]:
            if self._command_exists(cmd[0]):
                data["command_outputs"][cmd_name] = self.run_cmd(cmd, timeout=15)

        self.report["system_context"] = data
        self.save_json("system_context.json", data)

    def collect_process_inventory(self):
        self.log("\n[*] Collecting process inventory...")
        data = {
            "processes": [],
            "suspicious_processes": [],
            "suspicious_patterns": [
                r"(?i)\b(curl|wget)\b.+https?://",
                r"(?i)\b(nc|ncat|netcat|socat)\b",
                r"(?i)\b(ssh)\b.+\s(-R|-D)\s",
                r"(?i)\b(chisel|frpc|frps|ngrok|cloudflared|tmate)\b",
                r"(?i)\b(base64)\b",
                r"(?i)\bpython\b.+(-c|exec\()",
                r"(?i)\bperl\b.+-e\s",
                r"(?i)\bnohup\b",
                r"(?i)\bsetsid\b",
            ],
            "summary": {},
            "raw_command": {},
        }

        ps_cmd = ["ps", "-eo", "pid,ppid,user,etime,stat,comm,args", "--no-headers"]
        result = self.run_cmd(ps_cmd, timeout=45)
        data["raw_command"] = result
        if not result.get("ok"):
            self.report["process_inventory"] = data
            self.save_json("process_inventory.json", data)
            return

        lines = result.get("stdout", "").splitlines()
        suspicious_name_set = {
            "nc",
            "ncat",
            "netcat",
            "socat",
            "chisel",
            "frpc",
            "frps",
            "ngrok",
            "cloudflared",
            "tmate",
            "rclone",
            "ssh",
            "sshd",
            "curl",
            "wget",
            "python",
            "python3",
            "perl",
            "ruby",
            "php",
            "node",
            "busybox",
            "openssl",
        }
        pattern_compiled = [re.compile(p) for p in data["suspicious_patterns"]]

        for line in lines:
            line = line.strip()
            if not line:
                continue
            parts = line.split(None, 6)
            if len(parts) < 6:
                continue
            entry = {
                "pid": parts[0],
                "ppid": parts[1],
                "user": parts[2],
                "etime": parts[3],
                "stat": parts[4],
                "comm": parts[5],
                "args": parts[6] if len(parts) > 6 else "",
            }
            data["processes"].append(entry)

            reasons = []
            if entry["comm"].lower() in suspicious_name_set:
                reasons.append(f"binary:{entry['comm']}")

            for regex in pattern_compiled:
                if regex.search(entry.get("args", "")):
                    reasons.append(f"pattern:{regex.pattern}")

            if reasons:
                flagged = dict(entry)
                flagged["reasons"] = sorted(set(reasons))
                data["suspicious_processes"].append(flagged)

        data["summary"] = {
            "total_processes": len(data["processes"]),
            "suspicious_processes": len(data["suspicious_processes"]),
        }

        self.log(f"[+] Processes: {len(data['processes'])}")
        self.log(f"[+] Suspicious processes: {len(data['suspicious_processes'])}")
        self.report["process_inventory"] = data
        self.save_json("process_inventory.json", data)

    def collect_network_forensics(self):
        self.log("\n[*] Collecting network forensics...")
        data = {
            "active_connections": [],
            "listening_sockets": [],
            "route_table": [],
            "arp_neighbors": [],
            "interfaces": [],
            "dns_configuration": {
                "resolv_conf": "",
                "resolvectl_dns": "",
                "resolvectl_stats": "",
            },
            "hosts_entries": [],
            "raw_outputs": {},
        }

        if self._command_exists("ss"):
            conn = self.run_cmd(["ss", "-tunap"], timeout=30)
            listen = self.run_cmd(["ss", "-lntup"], timeout=30)
        elif self._command_exists("netstat"):
            conn = self.run_cmd(["netstat", "-tunap"], timeout=30)
            listen = self.run_cmd(["netstat", "-lntup"], timeout=30)
        else:
            conn = {"ok": False, "stdout": "", "stderr": "ss/netstat not available"}
            listen = {"ok": False, "stdout": "", "stderr": "ss/netstat not available"}

        data["raw_outputs"]["active_connections"] = conn
        data["raw_outputs"]["listening_sockets"] = listen
        for line in conn.get("stdout", "").splitlines():
            line = line.strip()
            if line and not line.lower().startswith(("netid", "proto")):
                data["active_connections"].append({"raw": line})
        for line in listen.get("stdout", "").splitlines():
            line = line.strip()
            if line and not line.lower().startswith(("netid", "proto")):
                data["listening_sockets"].append({"raw": line})

        if self._command_exists("ip"):
            route = self.run_cmd(["ip", "route", "show", "table", "all"], timeout=20)
            neigh = self.run_cmd(["ip", "neigh"], timeout=20)
            addr = self.run_cmd(["ip", "-o", "addr"], timeout=20)
            data["raw_outputs"]["ip_route"] = route
            data["raw_outputs"]["ip_neigh"] = neigh
            data["raw_outputs"]["ip_addr"] = addr
            data["route_table"] = [x for x in route.get("stdout", "").splitlines() if x.strip()]
            data["arp_neighbors"] = [x for x in neigh.get("stdout", "").splitlines() if x.strip()]
            data["interfaces"] = [x for x in addr.get("stdout", "").splitlines() if x.strip()]
        elif self._command_exists("route"):
            route = self.run_cmd(["route", "-n"], timeout=20)
            data["raw_outputs"]["route_n"] = route
            data["route_table"] = [x for x in route.get("stdout", "").splitlines() if x.strip()]

        if os.path.exists("/etc/resolv.conf"):
            data["dns_configuration"]["resolv_conf"] = self._read_text_file("/etc/resolv.conf")
        if self._command_exists("resolvectl"):
            dns = self.run_cmd(["resolvectl", "dns"], timeout=15)
            st = self.run_cmd(["resolvectl", "statistics"], timeout=15)
            data["dns_configuration"]["resolvectl_dns"] = dns.get("stdout", "")
            data["dns_configuration"]["resolvectl_stats"] = st.get("stdout", "")
            data["raw_outputs"]["resolvectl_dns"] = dns
            data["raw_outputs"]["resolvectl_stats"] = st
        elif self._command_exists("systemd-resolve"):
            st = self.run_cmd(["systemd-resolve", "--statistics"], timeout=15)
            data["dns_configuration"]["resolvectl_stats"] = st.get("stdout", "")
            data["raw_outputs"]["systemd_resolve_statistics"] = st

        if os.path.exists("/etc/hosts"):
            try:
                with open("/etc/hosts", "r", encoding="utf-8", errors="ignore") as handle:
                    for line in handle:
                        line = line.strip()
                        if not line or line.startswith("#"):
                            continue
                        parts = line.split()
                        if len(parts) >= 2:
                            data["hosts_entries"].append(
                                {"ip": parts[0], "hostnames": parts[1:], "raw": line}
                            )
            except Exception:
                pass

        self.log(f"[+] Active connections: {len(data['active_connections'])}")
        self.log(f"[+] Listening sockets: {len(data['listening_sockets'])}")
        self.log(f"[+] Hosts entries: {len(data['hosts_entries'])}")

        self.report["network_forensics"] = data
        self.save_json("network_forensics.json", data)

    def collect_inbound_outbound_connections(self):
        self.log("\n[*] Classifying inbound/outbound connection snapshots...")
        data = {
            "inbound_connections": [],
            "outbound_connections": [],
            "unclassified_connections": [],
            "summary": {},
        }

        service_ports = {
            20,
            21,
            22,
            23,
            25,
            53,
            67,
            68,
            69,
            80,
            110,
            111,
            123,
            137,
            138,
            139,
            143,
            389,
            443,
            445,
            465,
            514,
            587,
            631,
            873,
            993,
            995,
            1080,
            1194,
            1433,
            1521,
            2049,
            2375,
            2376,
            3000,
            3306,
            3389,
            5432,
            5900,
            5985,
            5986,
            6379,
            6443,
            8080,
            8443,
            9200,
            11211,
            27017,
        }

        rows = self.report.get("network_forensics", {}).get("active_connections", [])
        port_re = re.compile(r"^(?P<addr>.+):(?P<port>\d+)$")

        for row in rows:
            raw = row.get("raw", "")
            tokens = raw.split()
            if len(tokens) < 5:
                data["unclassified_connections"].append({"raw": raw})
                continue

            # ss output usually: Netid State Recv-Q Send-Q Local:Port Peer:Port ...
            local = tokens[4] if len(tokens) > 4 else ""
            peer = tokens[5] if len(tokens) > 5 else ""
            local_m = port_re.search(local)
            peer_m = port_re.search(peer)
            if not local_m or not peer_m:
                data["unclassified_connections"].append({"raw": raw})
                continue

            try:
                lport = int(local_m.group("port"))
                pport = int(peer_m.group("port"))
            except Exception:
                data["unclassified_connections"].append({"raw": raw})
                continue

            item = {"raw": raw, "local": local, "peer": peer, "local_port": lport, "peer_port": pport}

            # heuristic classification
            if (lport in service_ports and pport > 1024) or (lport < 1024 and pport > 1024):
                data["inbound_connections"].append(item)
            elif (pport in service_ports and lport > 1024) or (pport < 1024 and lport > 1024):
                data["outbound_connections"].append(item)
            else:
                data["unclassified_connections"].append(item)

        data["summary"] = {
            "total_considered": len(rows),
            "inbound_connections": len(data["inbound_connections"]),
            "outbound_connections": len(data["outbound_connections"]),
            "unclassified_connections": len(data["unclassified_connections"]),
        }

        self.log(f"[+] Inbound heuristic hits: {len(data['inbound_connections'])}")
        self.log(f"[+] Outbound heuristic hits: {len(data['outbound_connections'])}")

        self.report["inbound_outbound_connections"] = data
        self.save_json("inbound_outbound_connections.json", data)

    def collect_ssh_artifacts(self):
        self.log("\n[*] Collecting SSH artifacts...")
        data = {
            "known_hosts": [],
            "authorized_keys": [],
            "ssh_config_files": [],
            "ssh_keys": [],
            "server_config": [],
            "users_scanned": [],
        }

        for user, home in self._iter_candidate_homes():
            ssh_dir = os.path.join(home, ".ssh")
            if not os.path.isdir(ssh_dir):
                continue
            data["users_scanned"].append({"user": user, "ssh_dir": ssh_dir})

            known_hosts = os.path.join(ssh_dir, "known_hosts")
            if os.path.exists(known_hosts):
                try:
                    with open(known_hosts, "r", encoding="utf-8", errors="ignore") as handle:
                        for line in handle:
                            raw = line.strip()
                            if not raw or raw.startswith("#"):
                                continue
                            parts = raw.split()
                            host = parts[0] if parts else ""
                            key_type = parts[1] if len(parts) > 1 else ""
                            data["known_hosts"].append(
                                {
                                    "user": user,
                                    "path": known_hosts,
                                    "host": host,
                                    "key_type": key_type,
                                    "raw_line": raw[:500],
                                }
                            )
                except Exception:
                    pass

            auth_keys = os.path.join(ssh_dir, "authorized_keys")
            if os.path.exists(auth_keys):
                try:
                    with open(auth_keys, "r", encoding="utf-8", errors="ignore") as handle:
                        for line in handle:
                            raw = line.strip()
                            if not raw or raw.startswith("#"):
                                continue
                            parts = raw.split()
                            key_type = parts[0] if parts else ""
                            comment = parts[-1] if len(parts) > 2 else ""
                            data["authorized_keys"].append(
                                {
                                    "user": user,
                                    "path": auth_keys,
                                    "key_type": key_type,
                                    "comment": comment,
                                    "raw_line": raw[:500],
                                }
                            )
                except Exception:
                    pass

            config_path = os.path.join(ssh_dir, "config")
            if os.path.exists(config_path):
                data["ssh_config_files"].append(
                    {
                        "user": user,
                        "path": config_path,
                        "stats": self._safe_stat(config_path),
                        "content_preview": self._read_text_file(config_path, 120000),
                    }
                )

            try:
                for item in os.listdir(ssh_dir):
                    item_path = os.path.join(ssh_dir, item)
                    if not os.path.isfile(item_path):
                        continue
                    meta = self._safe_stat(item_path)
                    first_line = self._read_text_file(item_path, 256).splitlines()
                    first_line = first_line[0] if first_line else ""
                    is_private_key = "PRIVATE KEY" in first_line
                    if (
                        item.endswith(".pub")
                        or item.startswith("id_")
                        or "key" in item.lower()
                        or is_private_key
                    ):
                        data["ssh_keys"].append(
                            {
                                "user": user,
                                "path": item_path,
                                "filename": item,
                                "is_private_key": is_private_key,
                                "stats": meta,
                            }
                        )
            except Exception:
                pass

        server_candidates = ["/etc/ssh/sshd_config"]
        server_conf_d = "/etc/ssh/sshd_config.d"
        if os.path.isdir(server_conf_d):
            try:
                for item in sorted(os.listdir(server_conf_d)):
                    if item.endswith(".conf"):
                        server_candidates.append(os.path.join(server_conf_d, item))
            except Exception:
                pass

        for conf in server_candidates:
            if os.path.exists(conf):
                data["server_config"].append(
                    {
                        "path": conf,
                        "stats": self._safe_stat(conf),
                        "content_preview": self._read_text_file(conf, 200000),
                    }
                )

        self.log(f"[+] known_hosts entries: {len(data['known_hosts'])}")
        self.log(f"[+] authorized_keys entries: {len(data['authorized_keys'])}")
        self.log(f"[+] ssh key files: {len(data['ssh_keys'])}")

        self.report["ssh_artifacts"] = data
        self.save_json("ssh_artifacts.json", data)

    def collect_authentication_logs(self):
        self.log("\n[*] Collecting authentication logs...")
        data = {
            "log_files": [],
            "ssh_success_logins": [],
            "ssh_failed_logins": [],
            "sudo_commands": [],
            "summary": {},
        }

        log_candidates = [
            "/var/log/auth.log",
            "/var/log/auth.log.1",
            "/var/log/secure",
            "/var/log/secure.1",
            "/var/log/messages",
        ]
        for base in ["/var/log/auth.log", "/var/log/secure"]:
            for idx in range(1, 8):
                gz = f"{base}.{idx}.gz"
                if os.path.exists(gz):
                    log_candidates.append(gz)

        success_re = re.compile(
            r"Accepted\s+\S+\s+for\s+(?P<user>\S+)\s+from\s+(?P<ip>[0-9a-fA-F:\.]+)",
            re.IGNORECASE,
        )
        failed_re = re.compile(
            r"Failed\s+password\s+for(?:\s+invalid user)?\s+(?P<user>\S+)\s+from\s+(?P<ip>[0-9a-fA-F:\.]+)",
            re.IGNORECASE,
        )
        sudo_re = re.compile(r"sudo:.*COMMAND=(?P<cmd>.+)", re.IGNORECASE)

        max_lines = int(self.collection_config.get("max_log_lines_per_file", 120000))

        for path in log_candidates:
            if not os.path.exists(path):
                continue

            file_record = {"path": path, "stats": self._safe_stat(path), "parsed_lines": 0}
            data["log_files"].append(file_record)

            try:
                if path.endswith(".gz"):
                    opener = gzip.open
                    open_mode = "rt"
                else:
                    opener = open
                    open_mode = "r"

                with opener(path, open_mode, encoding="utf-8", errors="ignore") as handle:
                    for idx, line in enumerate(handle, start=1):
                        if idx > max_lines:
                            break
                        file_record["parsed_lines"] = idx
                        raw = line.strip()
                        if not raw:
                            continue

                        ms = success_re.search(raw)
                        if ms:
                            data["ssh_success_logins"].append(
                                {
                                    "path": path,
                                    "line_no": idx,
                                    "user": ms.group("user"),
                                    "ip": ms.group("ip"),
                                    "raw": raw[:600],
                                }
                            )

                        mf = failed_re.search(raw)
                        if mf:
                            data["ssh_failed_logins"].append(
                                {
                                    "path": path,
                                    "line_no": idx,
                                    "user": mf.group("user"),
                                    "ip": mf.group("ip"),
                                    "raw": raw[:600],
                                }
                            )

                        md = sudo_re.search(raw)
                        if md:
                            data["sudo_commands"].append(
                                {
                                    "path": path,
                                    "line_no": idx,
                                    "command": md.group("cmd")[:400],
                                    "raw": raw[:600],
                                }
                            )
            except Exception as exc:
                file_record["error"] = str(exc)

        unique_success_ips = sorted({x["ip"] for x in data["ssh_success_logins"] if x.get("ip")})
        unique_failed_ips = sorted({x["ip"] for x in data["ssh_failed_logins"] if x.get("ip")})
        data["summary"] = {
            "log_files_scanned": len(data["log_files"]),
            "ssh_success_count": len(data["ssh_success_logins"]),
            "ssh_failed_count": len(data["ssh_failed_logins"]),
            "sudo_command_count": len(data["sudo_commands"]),
            "unique_success_ips_count": len(unique_success_ips),
            "unique_failed_ips_count": len(unique_failed_ips),
            "unique_success_ips_top50": unique_success_ips[:50],
            "unique_failed_ips_top50": unique_failed_ips[:50],
        }

        self.log(f"[+] Auth logs scanned: {len(data['log_files'])}")
        self.log(f"[+] SSH success logins: {len(data['ssh_success_logins'])}")
        self.log(f"[+] SSH failed logins: {len(data['ssh_failed_logins'])}")
        self.log(f"[+] sudo commands: {len(data['sudo_commands'])}")

        self.report["authentication_logs"] = data
        self.save_json("authentication_logs.json", data)

    def collect_persistence_artifacts(self):
        self.log("\n[*] Collecting persistence artifacts...")
        data = {
            "systemd_unit_files": [],
            "systemd_running_services": [],
            "systemd_timers": [],
            "cron_entries": [],
            "startup_scripts": [],
            "user_startup_files": [],
            "suspicious_entries": [],
            "raw_outputs": {},
        }

        suspicious_re = re.compile(
            r"(?i)(curl|wget|nc|ncat|netcat|socat|bash\s+-c|sh\s+-c|python\s+-c|perl\s+-e|"
            r"base64|/dev/tcp/|nohup|setsid|chisel|frp|ngrok|cloudflared|tmate|rclone|"
            r"ssh\s+-R|ssh\s+-D|mkfifo|openssl\s+s_client)"
        )

        if self._command_exists("systemctl"):
            for key, cmd in [
                ("systemd_unit_files", ["systemctl", "list-unit-files", "--type=service", "--no-pager", "--no-legend"]),
                ("systemd_running_services", ["systemctl", "list-units", "--type=service", "--state=running", "--no-pager", "--no-legend"]),
                ("systemd_timers", ["systemctl", "list-timers", "--all", "--no-pager", "--no-legend"]),
            ]:
                out = self.run_cmd(cmd, timeout=45)
                data["raw_outputs"][key] = out
                data[key] = [x.strip() for x in out.get("stdout", "").splitlines() if x.strip()]

        unit_dirs = [
            "/etc/systemd/system",
            "/usr/lib/systemd/system",
            "/lib/systemd/system",
        ]
        for user, home in self._iter_candidate_homes():
            unit_dirs.append(os.path.join(home, ".config", "systemd", "user"))
            unit_dirs.append(os.path.join(home, ".local", "share", "systemd", "user"))

        for root in unit_dirs:
            if not os.path.isdir(root):
                continue
            try:
                for item in os.listdir(root):
                    if not any(item.endswith(sfx) for sfx in (".service", ".timer", ".socket", ".path")):
                        continue
                    full = os.path.join(root, item)
                    if not os.path.isfile(full):
                        continue
                    content = self._read_text_file(full, 200000)
                    entry = {
                        "path": full,
                        "stats": self._safe_stat(full),
                        "has_execstart": "ExecStart=" in content,
                    }
                    if suspicious_re.search(content):
                        entry["suspicious"] = True
                        entry["match"] = suspicious_re.search(content).group(0)
                        data["suspicious_entries"].append(
                            {"source": "systemd_unit", "path": full, "match": entry["match"]}
                        )
                    data["startup_scripts"].append(entry)
            except Exception:
                continue

        cron_files = ["/etc/crontab"]
        cron_dirs = ["/etc/cron.d", "/var/spool/cron", "/var/spool/cron/crontabs"]
        for cdir in cron_dirs:
            if os.path.isdir(cdir):
                try:
                    for item in sorted(os.listdir(cdir)):
                        cron_files.append(os.path.join(cdir, item))
                except Exception:
                    pass

        for cpath in cron_files:
            if not os.path.isfile(cpath):
                continue
            content = self._read_text_file(cpath, 400000)
            lines = content.splitlines()
            parsed = []
            for idx, line in enumerate(lines, start=1):
                raw = line.strip()
                if not raw or raw.startswith("#"):
                    continue
                parsed.append({"line_no": idx, "line": raw[:600]})
                if suspicious_re.search(raw):
                    data["suspicious_entries"].append(
                        {"source": "cron", "path": cpath, "line_no": idx, "match": suspicious_re.search(raw).group(0)}
                    )
            data["cron_entries"].append(
                {"path": cpath, "stats": self._safe_stat(cpath), "entries": parsed[:2000]}
            )

        startup_names = [".bashrc", ".profile", ".bash_profile", ".zshrc", ".config/autostart"]
        for user, home in self._iter_candidate_homes():
            for name in startup_names:
                fpath = os.path.join(home, name)
                if os.path.isdir(fpath) and name.endswith("autostart"):
                    try:
                        for item in os.listdir(fpath):
                            if item.endswith(".desktop"):
                                full = os.path.join(fpath, item)
                                content = self._read_text_file(full, 120000)
                                entry = {
                                    "user": user,
                                    "path": full,
                                    "stats": self._safe_stat(full),
                                    "content_preview": content[:2000],
                                }
                                data["user_startup_files"].append(entry)
                                if suspicious_re.search(content):
                                    data["suspicious_entries"].append(
                                        {"source": "user_autostart", "path": full, "match": suspicious_re.search(content).group(0)}
                                    )
                    except Exception:
                        pass
                    continue

                if os.path.isfile(fpath):
                    content = self._read_text_file(fpath, 120000)
                    entry = {
                        "user": user,
                        "path": fpath,
                        "stats": self._safe_stat(fpath),
                        "content_preview": content[:2000],
                    }
                    data["user_startup_files"].append(entry)
                    if suspicious_re.search(content):
                        data["suspicious_entries"].append(
                            {"source": "user_profile", "path": fpath, "match": suspicious_re.search(content).group(0)}
                        )

        self.log(f"[+] systemd unit file rows: {len(data['systemd_unit_files'])}")
        self.log(f"[+] cron files parsed: {len(data['cron_entries'])}")
        self.log(f"[+] suspicious persistence entries: {len(data['suspicious_entries'])}")

        self.report["persistence_artifacts"] = data
        self.save_json("persistence_artifacts.json", data)

    def collect_command_histories(self):
        self.log("\n[*] Collecting shell command histories...")
        data = {
            "history_files": [],
            "suspicious_commands": [],
            "summary": {},
        }

        suspicious_patterns = [
            r"(?i)\b(curl|wget)\b.+https?://",
            r"(?i)\b(nc|ncat|netcat|socat)\b",
            r"(?i)\b(chisel|frpc|frps|ngrok|cloudflared|tmate)\b",
            r"(?i)\b(ssh)\b.+\s(-R|-D)\s",
            r"(?i)\b(base64)\b.*(-d|--decode)?",
            r"(?i)\b(bash|sh)\b\s+-c\s+",
            r"(?i)\b(python|python3)\b\s+-c\s+",
            r"(?i)\b(perl)\b\s+-e\s+",
            r"(?i)\b(history\s+-c|unset\s+HISTFILE|rm\s+.*\.bash_history)\b",
            r"(?i)\b(chmod\s+\+x|nohup|setsid)\b",
            r"(?i)\b(crontab)\b",
            r"(?i)\b(systemctl)\b\s+(enable|start)\b",
        ]
        compiled = [re.compile(x) for x in suspicious_patterns]
        max_lines = int(self.collection_config.get("max_history_lines_per_file", 5000))

        history_names = [
            ".bash_history",
            ".zsh_history",
            ".ash_history",
            ".python_history",
            ".mysql_history",
            ".psql_history",
            ".sqlite_history",
        ]

        for user, home in self._iter_candidate_homes():
            for name in history_names:
                fpath = os.path.join(home, name)
                if not os.path.isfile(fpath):
                    continue
                try:
                    with open(fpath, "r", encoding="utf-8", errors="ignore") as handle:
                        lines = handle.readlines()[-max_lines:]
                except Exception as exc:
                    data["history_files"].append({"user": user, "path": fpath, "error": str(exc)})
                    continue

                file_record = {
                    "user": user,
                    "path": fpath,
                    "stats": self._safe_stat(fpath),
                    "total_lines_loaded": len(lines),
                }
                data["history_files"].append(file_record)

                for line_no, line in enumerate(lines, start=1):
                    raw = line.strip()
                    if not raw:
                        continue
                    cmd = raw
                    if raw.startswith(": ") and ";" in raw:
                        cmd = raw.split(";", 1)[1].strip()
                    for regex in compiled:
                        if regex.search(cmd):
                            data["suspicious_commands"].append(
                                {
                                    "user": user,
                                    "path": fpath,
                                    "line_no": line_no,
                                    "command": cmd[:800],
                                    "pattern": regex.pattern,
                                }
                            )
                            break

        data["summary"] = {
            "history_files": len(data["history_files"]),
            "suspicious_commands": len(data["suspicious_commands"]),
        }

        self.log(f"[+] History files: {len(data['history_files'])}")
        self.log(f"[+] Suspicious commands: {len(data['suspicious_commands'])}")
        self.report["command_histories"] = data
        self.save_json("command_histories.json", data)

    def collect_remote_access_tools(self):
        self.log("\n[*] Collecting remote access/tunnel tool artifacts...")
        data = {
            "tools": {},
            "running_tool_hits": [],
            "config_files_found": [],
            "log_files_found": [],
        }

        tool_map = {
            "teamviewer": {
                "binaries": ["teamviewer", "teamviewerd"],
                "paths": ["/opt/teamviewer", "/etc/teamviewer", "/var/log/teamviewer"],
            },
            "anydesk": {
                "binaries": ["anydesk"],
                "paths": ["/etc/anydesk", "/var/log/anydesk", "/usr/share/anydesk"],
            },
            "rustdesk": {
                "binaries": ["rustdesk", "hbbs", "hbbr"],
                "paths": ["/etc/rustdesk", "/var/log/rustdesk"],
            },
            "ngrok": {
                "binaries": ["ngrok"],
                "paths": ["/etc/ngrok", "/root/.config/ngrok", str(Path.home() / ".config/ngrok")],
            },
            "cloudflared": {
                "binaries": ["cloudflared"],
                "paths": ["/etc/cloudflared", "/root/.cloudflared", str(Path.home() / ".cloudflared")],
            },
            "frp": {
                "binaries": ["frpc", "frps"],
                "paths": ["/etc/frp", "/usr/local/etc/frp", str(Path.home() / ".config/frp")],
            },
            "chisel": {
                "binaries": ["chisel"],
                "paths": ["/etc/chisel", "/usr/local/etc/chisel"],
            },
            "tmate": {
                "binaries": ["tmate"],
                "paths": [str(Path.home() / ".tmate.conf"), "/etc/tmate.conf"],
            },
            "rclone": {
                "binaries": ["rclone"],
                "paths": ["/etc/rclone", "/root/.config/rclone", str(Path.home() / ".config/rclone")],
            },
        }

        for tool, spec in tool_map.items():
            status = {"installed_binary_paths": [], "paths_found": []}
            for binary in spec.get("binaries", []):
                resolved = shutil.which(binary)
                if resolved:
                    status["installed_binary_paths"].append(resolved)
            for path in spec.get("paths", []):
                if os.path.exists(path):
                    status["paths_found"].append(path)
            data["tools"][tool] = status

        proc_data = self.report.get("process_inventory", {}).get("processes", [])
        all_tool_tokens = set()
        for spec in tool_map.values():
            for token in spec.get("binaries", []):
                all_tool_tokens.add(token.lower())
        for proc in proc_data:
            comm = str(proc.get("comm", "")).lower()
            args = str(proc.get("args", "")).lower()
            for token in all_tool_tokens:
                if token and (token in comm or re.search(rf"\b{re.escape(token)}\b", args)):
                    data["running_tool_hits"].append(
                        {
                            "token": token,
                            "pid": proc.get("pid"),
                            "user": proc.get("user"),
                            "comm": proc.get("comm"),
                            "args": proc.get("args", "")[:600],
                        }
                    )
                    break

        possible_configs = [
            "/etc/cloudflared/config.yml",
            "/etc/frp/frpc.ini",
            "/etc/frp/frps.ini",
            "/etc/rclone/rclone.conf",
            str(Path.home() / ".config/rclone/rclone.conf"),
            str(Path.home() / ".config/ngrok/ngrok.yml"),
            str(Path.home() / ".cloudflared/config.yml"),
            str(Path.home() / ".tmate.conf"),
        ]
        for cfg in possible_configs:
            if os.path.isfile(cfg):
                data["config_files_found"].append(
                    {
                        "path": cfg,
                        "stats": self._safe_stat(cfg),
                        "content_preview": self._read_text_file(cfg, 80000),
                    }
                )

        possible_logs = [
            "/var/log/teamviewer",
            "/var/log/anydesk",
            "/var/log/cloudflared.log",
            "/var/log/frp.log",
            "/var/log/auth.log",
            "/var/log/secure",
        ]
        for log_path in possible_logs:
            if os.path.isfile(log_path):
                data["log_files_found"].append({"path": log_path, "stats": self._safe_stat(log_path)})
            elif os.path.isdir(log_path):
                try:
                    for item in os.listdir(log_path):
                        full = os.path.join(log_path, item)
                        if os.path.isfile(full):
                            data["log_files_found"].append({"path": full, "stats": self._safe_stat(full)})
                except Exception:
                    pass

        self.log(f"[+] Tool running hits: {len(data['running_tool_hits'])}")
        self.log(f"[+] Tool config files: {len(data['config_files_found'])}")
        self.report["remote_access_tools"] = data
        self.save_json("remote_access_tools.json", data)

    def collect_browser_artifacts(self):
        self.log("\n[*] Collecting browser artifacts...")
        data = {
            "chromium_urls": [],
            "chromium_downloads": [],
            "firefox_urls": [],
            "profiles_scanned": [],
            "errors": [],
        }

        def parse_chromium_history(db_path, user, browser_name, profile_name):
            temp_db = os.path.join(self.output_dir, f"tmp_{browser_name}_{user}_{profile_name}_history.db")
            try:
                shutil.copy2(db_path, temp_db)
            except Exception as exc:
                data["errors"].append({"db": db_path, "error": f"copy_failed:{exc}"})
                return
            try:
                conn = sqlite3.connect(temp_db)
                cur = conn.cursor()
                cur.execute(
                    """
                    SELECT url, title, visit_count, last_visit_time
                    FROM urls
                    ORDER BY last_visit_time DESC
                    LIMIT 1000
                    """
                )
                for row in cur.fetchall():
                    data["chromium_urls"].append(
                        {
                            "user": user,
                            "browser": browser_name,
                            "profile": profile_name,
                            "url": row[0],
                            "title": row[1],
                            "visit_count": row[2],
                            "last_visit_time": self._decode_chromium_time(row[3]),
                        }
                    )
                try:
                    cur.execute(
                        """
                        SELECT target_path, tab_url, total_bytes, start_time, end_time
                        FROM downloads
                        ORDER BY start_time DESC
                        LIMIT 1000
                        """
                    )
                    for row in cur.fetchall():
                        data["chromium_downloads"].append(
                            {
                                "user": user,
                                "browser": browser_name,
                                "profile": profile_name,
                                "target_path": row[0],
                                "tab_url": row[1],
                                "total_bytes": row[2],
                                "start_time": self._decode_chromium_time(row[3]),
                                "end_time": self._decode_chromium_time(row[4]),
                            }
                        )
                except Exception:
                    pass
                conn.close()
            except Exception as exc:
                data["errors"].append({"db": db_path, "error": str(exc)})
            finally:
                try:
                    os.remove(temp_db)
                except Exception:
                    pass

        chromium_roots = [
            (".config/google-chrome", "chrome"),
            (".config/chromium", "chromium"),
            (".config/BraveSoftware/Brave-Browser", "brave"),
            (".config/microsoft-edge", "edge"),
        ]
        for user, home in self._iter_candidate_homes():
            for rel_root, browser_name in chromium_roots:
                base = os.path.join(home, rel_root)
                if not os.path.isdir(base):
                    continue
                try:
                    for profile in os.listdir(base):
                        if profile not in ("Default",) and not profile.startswith("Profile"):
                            continue
                        hist = os.path.join(base, profile, "History")
                        if os.path.isfile(hist):
                            data["profiles_scanned"].append(
                                {
                                    "user": user,
                                    "browser": browser_name,
                                    "profile": profile,
                                    "history_db": hist,
                                }
                            )
                            parse_chromium_history(hist, user, browser_name, profile)
                except Exception:
                    pass

        for user, home in self._iter_candidate_homes():
            ff_profiles = os.path.join(home, ".mozilla", "firefox")
            if not os.path.isdir(ff_profiles):
                continue
            try:
                for profile in os.listdir(ff_profiles):
                    places = os.path.join(ff_profiles, profile, "places.sqlite")
                    if not os.path.isfile(places):
                        continue
                    tmp = os.path.join(self.output_dir, f"tmp_firefox_{user}_{profile}_places.sqlite")
                    try:
                        shutil.copy2(places, tmp)
                        conn = sqlite3.connect(tmp)
                        cur = conn.cursor()
                        cur.execute(
                            """
                            SELECT url, title, visit_count, last_visit_date
                            FROM moz_places
                            ORDER BY last_visit_date DESC
                            LIMIT 1000
                            """
                        )
                        for row in cur.fetchall():
                            ts = None
                            try:
                                if row[3]:
                                    ts = datetime.datetime.utcfromtimestamp(int(row[3]) / 1000000).isoformat() + "Z"
                            except Exception:
                                pass
                            data["firefox_urls"].append(
                                {
                                    "user": user,
                                    "profile": profile,
                                    "url": row[0],
                                    "title": row[1],
                                    "visit_count": row[2],
                                    "last_visit": ts,
                                }
                            )
                        conn.close()
                    except Exception as exc:
                        data["errors"].append({"db": places, "error": str(exc)})
                    finally:
                        try:
                            os.remove(tmp)
                        except Exception:
                            pass
            except Exception:
                pass

        self.log(f"[+] Chromium URLs: {len(data['chromium_urls'])}")
        self.log(f"[+] Chromium downloads: {len(data['chromium_downloads'])}")
        self.log(f"[+] Firefox URLs: {len(data['firefox_urls'])}")

        self.report["browser_artifacts"] = data
        self.save_json("browser_artifacts.json", data)

    def collect_c2_endpoint_strings(self):
        self.log("\n[*] Searching for C2 endpoint strings...")
        data = {
            "patterns": [
                r"http[s]?://[^\s<>'\"{}|\\^`\[\]]+",
                r"\b(?:[a-zA-Z0-9-]+\.)+(?:onion|bit|tk|ml|ga|cf|gq)\b",
                r"\b(?:\d{1,3}\.){3}\d{1,3}:\d{1,5}\b",
                r"\b[a-zA-Z0-9.-]+\.(?:com|net|org|io|co|cc|xyz|top|site|online|tech|store|shop|app|dev|info|biz|ru|cn|kr|jp)\b",
            ],
            "matches": [],
            "scan_summary": {"files_scanned": 0, "sources_scanned": 0},
        }

        compiled = [re.compile(p, re.IGNORECASE) for p in data["patterns"]]

        def add_match(source_type, source_detail, content):
            if not content:
                return
            data["scan_summary"]["sources_scanned"] += 1
            text = str(content)
            for regex in compiled:
                for match in regex.finditer(text):
                    raw = match.group(0)
                    data["matches"].append(
                        {
                            "source_type": source_type,
                            "source_detail": source_detail,
                            "pattern": regex.pattern,
                            "match": raw[:500],
                            "context_preview": text[max(0, match.start() - 120): match.end() + 120][:600],
                        }
                    )

        for proc in self.report.get("process_inventory", {}).get("processes", []):
            add_match("process", f"{proc.get('comm', '')}({proc.get('pid', '')})", proc.get("args", ""))

        for row in self.report.get("command_histories", {}).get("suspicious_commands", []):
            add_match(
                "command_history",
                f"{row.get('user', '')}:{row.get('path', '')}:{row.get('line_no', '')}",
                row.get("command", ""),
            )

        for row in self.report.get("remote_access_tools", {}).get("config_files_found", []):
            add_match("tool_config", row.get("path", ""), row.get("content_preview", ""))

        for row in self.report.get("persistence_artifacts", {}).get("user_startup_files", []):
            add_match("startup_file", row.get("path", ""), row.get("content_preview", ""))

        for row in self.report.get("dns_proxy_vpn_artifacts", {}).get("dns_configs", []):
            add_match("dns_config", row.get("path", ""), row.get("content_preview", ""))
        for row in self.report.get("dns_proxy_vpn_artifacts", {}).get("proxy_configs", []):
            add_match("proxy_config", row.get("path", ""), row.get("content_preview", ""))
        for row in self.report.get("dns_proxy_vpn_artifacts", {}).get("vpn_configs", []):
            add_match("vpn_config", row.get("path", ""), row.get("content_preview", ""))

        for row in self.report.get("web_server_artifacts", {}).get("config_files", []):
            add_match("web_config", row.get("path", ""), row.get("content_preview", ""))
        for row in self.report.get("web_server_artifacts", {}).get("web_root_suspicious_files", []):
            add_match("web_root_file", row.get("path", ""), row.get("content_preview", ""))
        for row in self.report.get("web_server_artifacts", {}).get("suspicious_http_requests", []):
            add_match("web_request", row.get("path", ""), row.get("raw", ""))

        for row in self.report.get("cloud_credential_artifacts", {}).get("credential_files", []):
            add_match("cloud_credential_file", row.get("path", ""), row.get("content_preview", ""))
        for row in self.report.get("container_orchestration_artifacts", {}).get("kubernetes", {}).get("manifest_files", []):
            add_match("container_manifest", row.get("path", ""), row.get("content_preview", ""))

        fw = self.report.get("firewall_and_network_controls", {})
        add_match("firewall_rules", "iptables", fw.get("iptables", {}).get("rules_s", ""))
        add_match("firewall_rules", "nftables", fw.get("nftables", {}).get("ruleset", ""))
        add_match("firewall_rules", "ufw", fw.get("ufw", {}).get("status", ""))

        max_file_size = int(self.collection_config.get("max_scan_file_size_mb", 10)) * 1024 * 1024
        max_files_per_dir = int(self.collection_config.get("max_scan_files_per_dir", 3000))
        extensions = {x.lower() for x in self.collection_config.get("scan_extensions", [])}

        for root in self.collection_config.get("scan_roots", []):
            candidates = [root]
            if "*" in root:
                try:
                    candidates = [str(p) for p in Path("/").glob(root.lstrip("/"))]
                except Exception:
                    candidates = [root]
            for scan_root in candidates:
                if not os.path.isdir(scan_root):
                    continue
                file_count = 0
                for dirpath, dirnames, filenames in os.walk(scan_root):
                    if file_count >= max_files_per_dir:
                        break
                    lower = dirpath.lower()
                    if any(skip in lower for skip in ("/proc", "/sys", "/dev", "/run/docker")):
                        dirnames[:] = []
                        continue
                    for fname in filenames:
                        if file_count >= max_files_per_dir:
                            break
                        if extensions and os.path.splitext(fname)[1].lower() not in extensions:
                            continue
                        full = os.path.join(dirpath, fname)
                        try:
                            if not os.path.isfile(full):
                                continue
                            size = os.path.getsize(full)
                            if size > max_file_size:
                                continue
                            file_count += 1
                            data["scan_summary"]["files_scanned"] += 1
                            content = self._read_text_file(full, max_bytes=max_file_size)
                            add_match("file_scan", full, content)
                        except Exception:
                            continue

        dedup = set()
        unique = []
        for item in data["matches"]:
            key = (
                item.get("source_type"),
                item.get("source_detail"),
                item.get("pattern"),
                item.get("match", "").lower(),
            )
            if key in dedup:
                continue
            dedup.add(key)
            unique.append(item)
        data["matches"] = unique

        self.log(f"[+] C2 endpoint matches: {len(data['matches'])}")
        self.report["c2_endpoint_strings"] = data
        self.save_json("c2_endpoint_strings.json", data)

    def collect_attack_tradecraft_indicators(self):
        self.log("\n[*] Aggregating ATT&CK-style tradecraft indicators...")

        rules = [
            {
                "technique_id": "T1059.004",
                "technique": "Command and Scripting Interpreter: Unix Shell",
                "severity": "high",
                "pattern": r"(?i)\b(bash|sh|zsh)\b\s+-c\s+",
            },
            {
                "technique_id": "T1105",
                "technique": "Ingress Tool Transfer",
                "severity": "high",
                "pattern": r"(?i)\b(curl|wget)\b.+https?://",
            },
            {
                "technique_id": "T1090",
                "technique": "Proxy/Tunnel",
                "severity": "high",
                "pattern": r"(?i)(ngrok|cloudflared|frpc|frps|chisel|ssh\s+-R|ssh\s+-D|tmate|socat)",
            },
            {
                "technique_id": "T1053.003",
                "technique": "Scheduled Task/Job: Cron",
                "severity": "medium",
                "pattern": r"(?i)(crontab|/etc/cron\.|/var/spool/cron)",
            },
            {
                "technique_id": "T1543.002",
                "technique": "Create or Modify System Process: Systemd Service",
                "severity": "medium",
                "pattern": r"(?i)(systemctl\s+(enable|start|restart)|/etc/systemd/system/.+\.service)",
            },
            {
                "technique_id": "T1070.003",
                "technique": "Indicator Removal: Clear Command History",
                "severity": "high",
                "pattern": r"(?i)(history\s+-c|unset\s+HISTFILE|rm\s+.*\.bash_history|>\s*~/.bash_history)",
            },
            {
                "technique_id": "T1567",
                "technique": "Exfiltration Over Web Service",
                "severity": "medium",
                "pattern": r"(?i)(rclone|dropbox|drive\.google\.com|mega|pcloud)",
            },
            {
                "technique_id": "T1021.004",
                "technique": "Remote Services: SSH",
                "severity": "medium",
                "pattern": r"(?i)\bssh\b.+(@| -p | -i )",
            },
            {
                "technique_id": "T1552.001",
                "technique": "Unsecured Credentials: Credentials In Files",
                "severity": "high",
                "pattern": r"(?i)(aws_access_key_id|aws_secret_access_key|api[_-]?key|token|client_secret|private_key)",
            },
            {
                "technique_id": "T1572",
                "technique": "Protocol Tunneling",
                "severity": "high",
                "pattern": r"(?i)(chisel|frp|ngrok|cloudflared|ssh\s+-R|ssh\s+-D|socat\s+tcp|wireguard|openvpn)",
            },
            {
                "technique_id": "T1562.001",
                "technique": "Impair Defenses",
                "severity": "high",
                "pattern": r"(?i)(systemctl\s+stop\s+auditd|systemctl\s+stop\s+rsyslog|ufw\s+disable|iptables\s+-F|nft\s+flush)",
            },
        ]

        sources = []

        def add_source(source_type, source_detail, text):
            if not text:
                return
            sources.append(
                {
                    "source_type": source_type,
                    "source_detail": source_detail,
                    "text": str(text)[:4000],
                }
            )

        for proc in self.report.get("process_inventory", {}).get("processes", []):
            add_source("live_process", f"{proc.get('comm', '')}({proc.get('pid', '')})", proc.get("args", ""))

        for item in self.report.get("command_histories", {}).get("suspicious_commands", []):
            add_source(
                "command_history",
                f"{item.get('user', '')}:{item.get('path', '')}:{item.get('line_no', '')}",
                item.get("command", ""),
            )

        for item in self.report.get("persistence_artifacts", {}).get("suspicious_entries", []):
            add_source(
                "persistence",
                f"{item.get('source', '')}:{item.get('path', '')}",
                json.dumps(item, ensure_ascii=False),
            )

        for item in self.report.get("authentication_logs", {}).get("sudo_commands", []):
            add_source("sudo_log", f"{item.get('path', '')}:{item.get('line_no', '')}", item.get("command", ""))

        for item in self.report.get("dns_proxy_vpn_artifacts", {}).get("proxy_configs", []):
            add_source("proxy_config", item.get("path", ""), item.get("content_preview", ""))
        for item in self.report.get("dns_proxy_vpn_artifacts", {}).get("vpn_configs", []):
            add_source("vpn_config", item.get("path", ""), item.get("content_preview", ""))

        for item in self.report.get("cloud_credential_artifacts", {}).get("credential_files", []):
            add_source("cloud_credentials", item.get("path", ""), item.get("content_preview", ""))

        web = self.report.get("web_server_artifacts", {})
        for item in web.get("suspicious_http_requests", []):
            add_source("web_request", item.get("path", ""), item.get("raw", ""))
        for item in web.get("web_root_suspicious_files", []):
            add_source("web_root_file", item.get("path", ""), item.get("content_preview", ""))

        for item in self.report.get("filesystem_hunt_artifacts", {}).get("tmp_staging_files", []):
            add_source("tmp_staging", item.get("path", ""), json.dumps(item, ensure_ascii=False))

        findings = []
        dedup = set()
        max_per_rule = int(self.collection_config.get("max_findings_per_rule", 2000))

        for source in sources:
            text = source["text"]
            for rule in rules:
                try:
                    m = re.search(rule["pattern"], text, re.IGNORECASE)
                except re.error:
                    m = None
                if not m:
                    continue
                key = (
                    rule["technique_id"],
                    source["source_type"],
                    source["source_detail"],
                    m.group(0).lower(),
                )
                if key in dedup:
                    continue
                dedup.add(key)
                findings.append(
                    {
                        "technique_id": rule["technique_id"],
                        "technique": rule["technique"],
                        "severity": rule["severity"],
                        "source_type": source["source_type"],
                        "source_detail": source["source_detail"],
                        "matched_text": m.group(0)[:300],
                        "context_preview": text[:500],
                    }
                )

        by_rule_counter = {}
        capped = []
        for fnd in findings:
            tid = fnd["technique_id"]
            by_rule_counter[tid] = by_rule_counter.get(tid, 0) + 1
            if by_rule_counter[tid] <= max_per_rule:
                capped.append(fnd)

        severity_rank = {"high": 3, "medium": 2, "low": 1}
        capped.sort(key=lambda x: (-severity_rank.get(x.get("severity", "low"), 0), x.get("technique_id", "")))

        summary = {"high": 0, "medium": 0, "low": 0}
        by_technique = {}
        for item in capped:
            sev = item.get("severity", "low")
            summary[sev] = summary.get(sev, 0) + 1
            tid = item.get("technique_id", "unknown")
            by_technique[tid] = by_technique.get(tid, 0) + 1

        result = {
            "generated_at": datetime.datetime.now().isoformat(),
            "rules_version": "linux-2026-02",
            "sources_scanned": len(sources),
            "summary": {
                "total_findings": len(capped),
                "by_severity": summary,
                "by_technique": by_technique,
            },
            "findings": capped,
            "references": [
                {"title": "MITRE ATT&CK", "url": "https://attack.mitre.org/"},
                {"title": "Linux Persistence", "url": "https://attack.mitre.org/matrices/enterprise/linux/"},
            ],
        }

        self.log(f"[+] Tradecraft findings: {result['summary']['total_findings']} (High {summary.get('high', 0)})")
        self.report["attack_tradecraft_indicators"] = result
        self.save_json("attack_tradecraft_indicators.json", result)

    def collect_user_account_artifacts(self):
        self.log("\n[*] Collecting user/account artifacts...")
        data = {
            "passwd_entries": [],
            "group_entries": [],
            "uid0_accounts": [],
            "interactive_accounts": [],
            "shadow_metadata": {},
            "sudoers_files": [],
            "last_logins": {"last": "", "lastlog": "", "who": "", "w": ""},
            "failed_logins": {"lastb": ""},
            "account_policy_files": [],
            "raw_outputs": {},
        }

        # passwd/group
        try:
            with open("/etc/passwd", "r", encoding="utf-8", errors="ignore") as handle:
                for line in handle:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    parts = line.split(":")
                    if len(parts) < 7:
                        continue
                    entry = {
                        "user": parts[0],
                        "uid": parts[2],
                        "gid": parts[3],
                        "home": parts[5],
                        "shell": parts[6],
                    }
                    data["passwd_entries"].append(entry)
                    try:
                        if int(parts[2]) == 0:
                            data["uid0_accounts"].append(entry)
                    except Exception:
                        pass
                    shell_lower = parts[6].lower()
                    if not any(x in shell_lower for x in ("nologin", "false", "sync")):
                        data["interactive_accounts"].append(entry)
        except Exception:
            pass

        try:
            with open("/etc/group", "r", encoding="utf-8", errors="ignore") as handle:
                for line in handle:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    parts = line.split(":")
                    if len(parts) < 4:
                        continue
                    data["group_entries"].append(
                        {
                            "group": parts[0],
                            "gid": parts[2],
                            "members": [x for x in parts[3].split(",") if x],
                        }
                    )
        except Exception:
            pass

        # sensitive metadata
        for path in ["/etc/shadow", "/etc/gshadow", "/etc/login.defs", "/etc/pam.d/common-auth", "/etc/pam.d/system-auth"]:
            if os.path.exists(path):
                item = {"path": path, "stats": self._safe_stat(path)}
                if path.endswith(("login.defs", "common-auth", "system-auth")):
                    item["content_preview"] = self._read_text_file(path, 120000)
                if path in ("/etc/shadow", "/etc/gshadow"):
                    data["shadow_metadata"][path] = item
                else:
                    data["account_policy_files"].append(item)

        # sudoers
        sudoers_candidates = ["/etc/sudoers"]
        if os.path.isdir("/etc/sudoers.d"):
            try:
                for item in sorted(os.listdir("/etc/sudoers.d")):
                    sudoers_candidates.append(os.path.join("/etc/sudoers.d", item))
            except Exception:
                pass
        for path in sudoers_candidates:
            if os.path.isfile(path):
                data["sudoers_files"].append(
                    {
                        "path": path,
                        "stats": self._safe_stat(path),
                        "content_preview": self._read_text_file(path, 150000),
                    }
                )

        # login records
        if self._command_exists("last"):
            out = self.run_cmd(["last", "-Faiw", "-n", "400"], timeout=30)
            data["raw_outputs"]["last"] = out
            data["last_logins"]["last"] = out.get("stdout", "")
        if self._command_exists("lastlog"):
            out = self.run_cmd(["lastlog"], timeout=25)
            data["raw_outputs"]["lastlog"] = out
            data["last_logins"]["lastlog"] = out.get("stdout", "")
        if self._command_exists("who"):
            out = self.run_cmd(["who", "-a"], timeout=15)
            data["raw_outputs"]["who_a"] = out
            data["last_logins"]["who"] = out.get("stdout", "")
        if self._command_exists("w"):
            out = self.run_cmd(["w"], timeout=15)
            data["raw_outputs"]["w"] = out
            data["last_logins"]["w"] = out.get("stdout", "")
        if self._command_exists("lastb"):
            out = self.run_cmd(["lastb", "-n", "200"], timeout=20)
            data["raw_outputs"]["lastb"] = out
            data["failed_logins"]["lastb"] = out.get("stdout", "")

        self.log(f"[+] passwd users: {len(data['passwd_entries'])}")
        self.log(f"[+] uid=0 accounts: {len(data['uid0_accounts'])}")
        self.log(f"[+] interactive accounts: {len(data['interactive_accounts'])}")
        self.log(f"[+] sudoers files: {len(data['sudoers_files'])}")

        self.report["user_account_artifacts"] = data
        self.save_json("user_account_artifacts.json", data)

    def collect_privilege_escalation_artifacts(self):
        self.log("\n[*] Collecting privilege-escalation artifacts...")
        data = {
            "suid_files": [],
            "sgid_files": [],
            "linux_capabilities": [],
            "ld_preload": "",
            "world_writable_critical": [],
            "kernel_hardening": {},
            "sudo_version": "",
            "raw_outputs": {},
        }

        # suid/sgid file search
        find_targets = ["/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/opt"]
        for target in find_targets:
            if not os.path.isdir(target):
                continue
            # Use shell for grouped predicates
            cmd = f"find {target} -xdev -type f \\( -perm -4000 -o -perm -2000 \\) 2>/dev/null"
            out = self.run_cmd(cmd, timeout=90, shell=True)
            data["raw_outputs"][f"find_{target}"] = out
            for line in out.get("stdout", "").splitlines():
                path = line.strip()
                if not path:
                    continue
                mode = self._safe_stat(path).get("mode")
                item = {"path": path, "mode": mode, "stats": self._safe_stat(path)}
                if mode and str(mode).endswith(("4000", "6000", "7000")):
                    data["suid_files"].append(item)
                else:
                    data["sgid_files"].append(item)

        # capabilities
        if self._command_exists("getcap"):
            for target in ["/usr/bin", "/usr/sbin", "/usr/local/bin", "/opt"]:
                if not os.path.exists(target):
                    continue
                out = self.run_cmd(["getcap", "-r", target], timeout=60)
                data["raw_outputs"][f"getcap_{target}"] = out
                for line in out.get("stdout", "").splitlines():
                    line = line.strip()
                    if line:
                        data["linux_capabilities"].append(line)

        # ld preload
        if os.path.exists("/etc/ld.so.preload"):
            data["ld_preload"] = self._read_text_file("/etc/ld.so.preload", 20000)

        # writable critical files
        for path in ["/etc/passwd", "/etc/shadow", "/etc/sudoers", "/etc/crontab", "/etc/ssh/sshd_config"]:
            if not os.path.exists(path):
                continue
            st = self._safe_stat(path)
            mode = st.get("mode", "")
            item = {"path": path, "stats": st}
            try:
                if mode and (int(mode, 8) & 0o002):
                    item["issue"] = "world-writable"
                    data["world_writable_critical"].append(item)
                elif mode and (int(mode, 8) & 0o020):
                    item["issue"] = "group-writable"
                    data["world_writable_critical"].append(item)
            except Exception:
                pass

        # kernel hardening controls
        sysctl_keys = [
            "kernel.yama.ptrace_scope",
            "kernel.kptr_restrict",
            "kernel.dmesg_restrict",
            "fs.protected_hardlinks",
            "fs.protected_symlinks",
            "net.ipv4.conf.all.accept_redirects",
            "net.ipv4.conf.all.send_redirects",
        ]
        if self._command_exists("sysctl"):
            for key in sysctl_keys:
                out = self.run_cmd(["sysctl", "-n", key], timeout=10)
                data["kernel_hardening"][key] = out.get("stdout", "").strip()
                data["raw_outputs"][f"sysctl_{key}"] = out
        else:
            for key in sysctl_keys:
                path = "/proc/sys/" + key.replace(".", "/")
                if os.path.exists(path):
                    data["kernel_hardening"][key] = self._read_text_file(path, 128).strip()

        if self._command_exists("sudo"):
            out = self.run_cmd(["sudo", "-V"], timeout=20)
            data["raw_outputs"]["sudo_v"] = out
            data["sudo_version"] = (out.get("stdout", "") or out.get("stderr", "")).splitlines()[0:5]

        self.log(f"[+] SUID files: {len(data['suid_files'])}")
        self.log(f"[+] SGID files: {len(data['sgid_files'])}")
        self.log(f"[+] File capabilities: {len(data['linux_capabilities'])}")
        self.log(f"[+] Writable critical files: {len(data['world_writable_critical'])}")

        self.report["privilege_escalation_artifacts"] = data
        self.save_json("privilege_escalation_artifacts.json", data)

    def collect_firewall_and_network_controls(self):
        self.log("\n[*] Collecting firewall/network control artifacts...")
        data = {
            "iptables": {},
            "nftables": {},
            "ufw": {},
            "firewalld": {},
            "tcp_wrappers": {},
            "fail2ban": {},
            "raw_outputs": {},
        }

        if self._command_exists("iptables"):
            data["raw_outputs"]["iptables_S"] = self.run_cmd(["iptables", "-S"], timeout=30)
            data["raw_outputs"]["iptables_Lnv"] = self.run_cmd(["iptables", "-L", "-n", "-v"], timeout=30)
            data["iptables"]["rules_s"] = data["raw_outputs"]["iptables_S"].get("stdout", "")
            data["iptables"]["rules_lnv"] = data["raw_outputs"]["iptables_Lnv"].get("stdout", "")
        if self._command_exists("ip6tables"):
            data["raw_outputs"]["ip6tables_S"] = self.run_cmd(["ip6tables", "-S"], timeout=30)
            data["firewalld"]["ip6tables_s"] = data["raw_outputs"]["ip6tables_S"].get("stdout", "")

        if self._command_exists("nft"):
            out = self.run_cmd(["nft", "list", "ruleset"], timeout=40)
            data["raw_outputs"]["nft_ruleset"] = out
            data["nftables"]["ruleset"] = out.get("stdout", "")

        if self._command_exists("ufw"):
            data["raw_outputs"]["ufw_status"] = self.run_cmd(["ufw", "status", "verbose"], timeout=20)
            data["ufw"]["status"] = data["raw_outputs"]["ufw_status"].get("stdout", "")

        if self._command_exists("firewall-cmd"):
            data["raw_outputs"]["firewalld_state"] = self.run_cmd(["firewall-cmd", "--state"], timeout=15)
            data["raw_outputs"]["firewalld_all"] = self.run_cmd(["firewall-cmd", "--list-all"], timeout=20)
            data["firewalld"]["state"] = data["raw_outputs"]["firewalld_state"].get("stdout", "").strip()
            data["firewalld"]["list_all"] = data["raw_outputs"]["firewalld_all"].get("stdout", "")

        # tcp wrappers
        for path in ["/etc/hosts.allow", "/etc/hosts.deny"]:
            if os.path.exists(path):
                data["tcp_wrappers"][path] = self._read_text_file(path, 30000)

        # fail2ban
        for path in ["/etc/fail2ban/jail.conf", "/etc/fail2ban/jail.local", "/etc/fail2ban/fail2ban.conf"]:
            if os.path.exists(path):
                data["fail2ban"][path] = self._read_text_file(path, 120000)
        if self._command_exists("fail2ban-client"):
            out = self.run_cmd(["fail2ban-client", "status"], timeout=20)
            data["raw_outputs"]["fail2ban_status"] = out
            data["fail2ban"]["status"] = out.get("stdout", "")

        self.report["firewall_and_network_controls"] = data
        self.save_json("firewall_and_network_controls.json", data)

    def collect_dns_proxy_vpn_artifacts(self):
        self.log("\n[*] Collecting DNS/Proxy/VPN artifacts...")
        data = {
            "dns_configs": [],
            "proxy_configs": [],
            "vpn_configs": [],
            "tor_configs": [],
            "wireguard_status": "",
            "raw_outputs": {},
        }

        dns_candidates = [
            "/etc/resolv.conf",
            "/etc/nsswitch.conf",
            "/etc/systemd/resolved.conf",
            "/etc/dnsmasq.conf",
            "/etc/unbound/unbound.conf",
            "/etc/bind/named.conf",
            "/etc/hosts",
        ]
        for path in dns_candidates:
            if os.path.exists(path):
                data["dns_configs"].append(
                    {
                        "path": path,
                        "stats": self._safe_stat(path),
                        "content_preview": self._read_text_file(path, int(self.collection_config.get("max_config_preview_bytes", 300000))),
                    }
                )

        # DNS service directories
        for root in ["/etc/dnsmasq.d", "/etc/unbound/unbound.conf.d", "/etc/bind", "/etc/systemd/resolved.conf.d"]:
            if os.path.isdir(root):
                for full in self._walk_limited(root, max_depth=3, max_files=1500):
                    if os.path.isfile(full):
                        data["dns_configs"].append(
                            {
                                "path": full,
                                "stats": self._safe_stat(full),
                                "content_preview": self._read_text_file(full, 120000),
                            }
                        )

        proxy_candidates = [
            "/etc/proxychains.conf",
            "/etc/proxychains4.conf",
            "/etc/squid/squid.conf",
            "/etc/environment",
            "/etc/apt/apt.conf",
        ]
        for path in proxy_candidates:
            if os.path.exists(path):
                data["proxy_configs"].append(
                    {
                        "path": path,
                        "stats": self._safe_stat(path),
                        "content_preview": self._read_text_file(path, 200000),
                    }
                )

        vpn_roots = ["/etc/openvpn", "/etc/wireguard", "/etc/ipsec.d", "/etc/strongswan", "/etc/xl2tpd"]
        for root in vpn_roots:
            if not os.path.isdir(root):
                continue
            for full in self._walk_limited(root, max_depth=4, max_files=3000):
                if os.path.isfile(full):
                    data["vpn_configs"].append(
                        {
                            "path": full,
                            "stats": self._safe_stat(full),
                            "content_preview": self._read_text_file(full, 120000),
                        }
                    )

        for path in ["/etc/tor/torrc", "/etc/tor/torsocks.conf"]:
            if os.path.exists(path):
                data["tor_configs"].append(
                    {
                        "path": path,
                        "stats": self._safe_stat(path),
                        "content_preview": self._read_text_file(path, 120000),
                    }
                )

        if self._command_exists("wg"):
            out = self.run_cmd(["wg", "show"], timeout=20)
            data["raw_outputs"]["wg_show"] = out
            data["wireguard_status"] = out.get("stdout", "")

        self.log(f"[+] DNS configs: {len(data['dns_configs'])}")
        self.log(f"[+] Proxy configs: {len(data['proxy_configs'])}")
        self.log(f"[+] VPN configs: {len(data['vpn_configs'])}")

        self.report["dns_proxy_vpn_artifacts"] = data
        self.save_json("dns_proxy_vpn_artifacts.json", data)

    def collect_web_server_artifacts(self):
        self.log("\n[*] Collecting web server artifacts...")
        data = {
            "detected_server_processes": [],
            "config_files": [],
            "access_logs": [],
            "error_logs": [],
            "suspicious_http_requests": [],
            "web_root_suspicious_files": [],
            "raw_outputs": {},
        }

        server_tokens = ["nginx", "apache2", "httpd", "caddy", "lighttpd", "php-fpm", "openresty"]
        suspicious_http_re = re.compile(
            r"(?i)(cmd=|exec=|shell|/wp-admin|/xmlrpc\.php|/vendor/phpunit|base64|wget\s+http|curl\s+http|/etc/passwd|"
            r"\.\./\.\.|%2e%2e|;\s*(curl|wget|bash|sh))"
        )
        webshell_re = re.compile(
            r"(?i)(eval\s*\(|base64_decode\s*\(|shell_exec\s*\(|passthru\s*\(|system\s*\(|assert\s*\(|`[^`]+`)"
        )

        # running processes
        for proc in self.report.get("process_inventory", {}).get("processes", []):
            comm = str(proc.get("comm", "")).lower()
            args = str(proc.get("args", "")).lower()
            if any(tok in comm or tok in args for tok in server_tokens):
                data["detected_server_processes"].append(proc)

        # configs
        config_roots = ["/etc/nginx", "/etc/apache2", "/etc/httpd", "/etc/caddy", "/etc/lighttpd", "/usr/local/openresty/nginx/conf"]
        for root in config_roots:
            if not os.path.isdir(root):
                continue
            for full in self._walk_limited(root, max_depth=5, max_files=4000):
                if not os.path.isfile(full):
                    continue
                if os.path.splitext(full)[1].lower() not in (".conf", ".cnf", ".ini", ".vhost", ".config", ""):
                    continue
                data["config_files"].append(
                    {
                        "path": full,
                        "stats": self._safe_stat(full),
                        "content_preview": self._read_text_file(full, 150000),
                    }
                )

        # logs and suspicious HTTP parsing
        log_roots = ["/var/log/nginx", "/var/log/apache2", "/var/log/httpd", "/var/log/caddy", "/var/log/lighttpd"]
        max_lines = int(self.collection_config.get("max_web_log_lines", 80000))
        for root in log_roots:
            if not os.path.isdir(root):
                continue
            for full in self._walk_limited(root, max_depth=2, max_files=1000):
                if not os.path.isfile(full):
                    continue
                name = os.path.basename(full).lower()
                entry = {"path": full, "stats": self._safe_stat(full)}
                if "access" in name:
                    data["access_logs"].append(entry)
                    lines = self._read_tail_lines(full, max_lines=3000, max_bytes=3 * 1024 * 1024)
                    count = 0
                    for line in lines:
                        if suspicious_http_re.search(line):
                            data["suspicious_http_requests"].append(
                                {
                                    "path": full,
                                    "raw": line[:700],
                                }
                            )
                            count += 1
                            if count >= 1000:
                                break
                elif "error" in name:
                    data["error_logs"].append(entry)

        # web roots scanning for suspicious scripts/webshells
        web_roots = [
            "/var/www",
            "/srv/www",
            "/usr/share/nginx/html",
            "/usr/local/share/nginx/html",
            "/home",
            "/opt",
        ]
        script_exts = {".php", ".phtml", ".php5", ".jsp", ".asp", ".aspx", ".cgi", ".pl", ".py", ".sh"}
        for root in web_roots:
            if not os.path.exists(root):
                continue
            for full in self._walk_limited(root, max_depth=6, max_files=10000):
                if not os.path.isfile(full):
                    continue
                ext = os.path.splitext(full)[1].lower()
                if ext not in script_exts:
                    continue
                try:
                    size = os.path.getsize(full)
                except Exception:
                    continue
                if size > int(self.collection_config.get("max_scan_file_size_mb", 10)) * 1024 * 1024:
                    continue
                preview = self._read_text_file(full, 120000)
                if webshell_re.search(preview):
                    data["web_root_suspicious_files"].append(
                        {
                            "path": full,
                            "stats": self._safe_stat(full),
                            "matched_pattern": webshell_re.search(preview).group(0),
                            "sha256": self._sha256_file(full),
                            "content_preview": preview[:3000],
                        }
                    )

        # reduce noise
        if len(data["suspicious_http_requests"]) > max_lines:
            data["suspicious_http_requests"] = data["suspicious_http_requests"][:max_lines]

        self.log(f"[+] Web server processes: {len(data['detected_server_processes'])}")
        self.log(f"[+] Web config files: {len(data['config_files'])}")
        self.log(f"[+] Suspicious HTTP requests: {len(data['suspicious_http_requests'])}")
        self.log(f"[+] Suspicious web root files: {len(data['web_root_suspicious_files'])}")

        self.report["web_server_artifacts"] = data
        self.save_json("web_server_artifacts.json", data)

    def collect_database_artifacts(self):
        self.log("\n[*] Collecting database artifacts...")
        data = {
            "running_db_processes": [],
            "config_files": [],
            "log_files": [],
            "history_files": [],
            "suspicious_history_entries": [],
            "raw_outputs": {},
        }

        db_tokens = [
            "mysqld",
            "mariadbd",
            "postgres",
            "postmaster",
            "redis-server",
            "mongod",
            "memcached",
            "clickhouse",
        ]
        suspicious_query_re = re.compile(
            r"(?i)(into\s+outfile|copy\s+\(.*\)\s+to\s+program|\\!\s+|system\s*\(|xp_cmdshell|create\s+function.*soname|"
            r"load_file\s*\(|\bcurl\b|\bwget\b|base64)"
        )

        for proc in self.report.get("process_inventory", {}).get("processes", []):
            comm = str(proc.get("comm", "")).lower()
            args = str(proc.get("args", "")).lower()
            if any(tok in comm or tok in args for tok in db_tokens):
                data["running_db_processes"].append(proc)

        config_candidates = [
            "/etc/mysql",
            "/etc/my.cnf",
            "/etc/postgresql",
            "/var/lib/pgsql/data/postgresql.conf",
            "/etc/redis",
            "/etc/mongod.conf",
            "/etc/memcached.conf",
        ]
        for path in config_candidates:
            if os.path.isfile(path):
                data["config_files"].append(
                    {"path": path, "stats": self._safe_stat(path), "content_preview": self._read_text_file(path, 200000)}
                )
            elif os.path.isdir(path):
                for full in self._walk_limited(path, max_depth=4, max_files=3000):
                    if os.path.isfile(full):
                        data["config_files"].append(
                            {"path": full, "stats": self._safe_stat(full), "content_preview": self._read_text_file(full, 100000)}
                        )

        log_candidates = [
            "/var/log/mysql",
            "/var/log/postgresql",
            "/var/log/mongodb",
            "/var/log/redis",
            "/var/log/mariadb",
        ]
        for root in log_candidates:
            if not os.path.exists(root):
                continue
            if os.path.isfile(root):
                data["log_files"].append({"path": root, "stats": self._safe_stat(root)})
                continue
            for full in self._walk_limited(root, max_depth=3, max_files=2000):
                if os.path.isfile(full):
                    data["log_files"].append({"path": full, "stats": self._safe_stat(full)})

        # history files
        history_names = [".mysql_history", ".psql_history", ".sqlite_history", ".rediscli_history"]
        for user, home in self._iter_candidate_homes():
            for name in history_names:
                path = os.path.join(home, name)
                if not os.path.isfile(path):
                    continue
                lines = self._read_tail_lines(path, max_lines=3000, max_bytes=2 * 1024 * 1024)
                data["history_files"].append({"user": user, "path": path, "stats": self._safe_stat(path)})
                for idx, line in enumerate(lines, start=1):
                    if suspicious_query_re.search(line):
                        data["suspicious_history_entries"].append(
                            {
                                "user": user,
                                "path": path,
                                "line_no_tail": idx,
                                "raw": line[:600],
                            }
                        )

        self.log(f"[+] DB running processes: {len(data['running_db_processes'])}")
        self.log(f"[+] DB config files: {len(data['config_files'])}")
        self.log(f"[+] DB log files: {len(data['log_files'])}")
        self.log(f"[+] Suspicious DB history entries: {len(data['suspicious_history_entries'])}")

        self.report["database_artifacts"] = data
        self.save_json("database_artifacts.json", data)

    def collect_container_orchestration_artifacts(self):
        self.log("\n[*] Collecting container/orchestration artifacts...")
        data = {
            "docker": {
                "version": "",
                "containers": "",
                "images": "",
                "networks": "",
                "volumes": "",
                "inspect_samples": [],
            },
            "podman": {
                "version": "",
                "containers": "",
                "images": "",
            },
            "kubernetes": {
                "kubectl_contexts": "",
                "kube_configs": [],
                "manifest_files": [],
            },
            "container_runtime_files": [],
            "raw_outputs": {},
        }

        max_items = int(self.collection_config.get("max_container_items", 200))

        if self._command_exists("docker"):
            out = self.run_cmd(["docker", "version"], timeout=40)
            data["raw_outputs"]["docker_version"] = out
            data["docker"]["version"] = out.get("stdout", "")
            data["raw_outputs"]["docker_ps"] = self.run_cmd(["docker", "ps", "-a", "--no-trunc"], timeout=40)
            data["raw_outputs"]["docker_images"] = self.run_cmd(["docker", "images", "--digests"], timeout=40)
            data["raw_outputs"]["docker_network"] = self.run_cmd(["docker", "network", "ls"], timeout=30)
            data["raw_outputs"]["docker_volume"] = self.run_cmd(["docker", "volume", "ls"], timeout=30)
            data["docker"]["containers"] = data["raw_outputs"]["docker_ps"].get("stdout", "")
            data["docker"]["images"] = data["raw_outputs"]["docker_images"].get("stdout", "")
            data["docker"]["networks"] = data["raw_outputs"]["docker_network"].get("stdout", "")
            data["docker"]["volumes"] = data["raw_outputs"]["docker_volume"].get("stdout", "")

            ids_out = self.run_cmd(["docker", "ps", "-aq"], timeout=20)
            ids = [x.strip() for x in ids_out.get("stdout", "").splitlines() if x.strip()][:20]
            for cid in ids:
                insp = self.run_cmd(["docker", "inspect", cid], timeout=40)
                if insp.get("ok"):
                    data["docker"]["inspect_samples"].append({"id": cid, "inspect": insp.get("stdout", "")[:120000]})

        if self._command_exists("podman"):
            data["raw_outputs"]["podman_version"] = self.run_cmd(["podman", "version"], timeout=30)
            data["raw_outputs"]["podman_ps"] = self.run_cmd(["podman", "ps", "-a"], timeout=30)
            data["raw_outputs"]["podman_images"] = self.run_cmd(["podman", "images"], timeout=30)
            data["podman"]["version"] = data["raw_outputs"]["podman_version"].get("stdout", "")
            data["podman"]["containers"] = data["raw_outputs"]["podman_ps"].get("stdout", "")
            data["podman"]["images"] = data["raw_outputs"]["podman_images"].get("stdout", "")

        if self._command_exists("kubectl"):
            out = self.run_cmd(["kubectl", "config", "get-contexts"], timeout=30)
            data["raw_outputs"]["kubectl_contexts"] = out
            data["kubernetes"]["kubectl_contexts"] = out.get("stdout", "")

        # kube config files
        for user, home in self._iter_candidate_homes():
            path = os.path.join(home, ".kube", "config")
            if os.path.isfile(path):
                data["kubernetes"]["kube_configs"].append(
                    {
                        "user": user,
                        "path": path,
                        "stats": self._safe_stat(path),
                        "content_preview": self._read_text_file(path, 180000),
                    }
                )
        for path in ["/etc/kubernetes/admin.conf", "/etc/kubernetes/kubelet.conf"]:
            if os.path.isfile(path):
                data["kubernetes"]["kube_configs"].append(
                    {
                        "user": "root",
                        "path": path,
                        "stats": self._safe_stat(path),
                        "content_preview": self._read_text_file(path, 180000),
                    }
                )

        # container runtime files / manifests
        for root in ["/var/lib/docker/containers", "/var/lib/containerd", "/etc/kubernetes", "/opt", "/srv", "/home"]:
            if not os.path.exists(root):
                continue
            for full in self._walk_limited(root, max_depth=5, max_files=max_items * 40):
                if not os.path.isfile(full):
                    continue
                name = os.path.basename(full).lower()
                if name.endswith((".yaml", ".yml", ".json")) and (
                    "docker-compose" in name
                    or "compose" in name
                    or "kube" in full.lower()
                    or "manifest" in name
                    or "deployment" in name
                    or "pod" in name
                ):
                    data["kubernetes"]["manifest_files"].append(
                        {
                            "path": full,
                            "stats": self._safe_stat(full),
                            "content_preview": self._read_text_file(full, 100000),
                        }
                    )
                if "/var/lib/docker/containers" in full.lower() and name.endswith("-json.log"):
                    data["container_runtime_files"].append({"path": full, "stats": self._safe_stat(full)})
                if len(data["kubernetes"]["manifest_files"]) > max_items:
                    break

        self.log(f"[+] Docker inspect samples: {len(data['docker']['inspect_samples'])}")
        self.log(f"[+] Kube config files: {len(data['kubernetes']['kube_configs'])}")
        self.log(f"[+] Container manifest files: {len(data['kubernetes']['manifest_files'])}")

        self.report["container_orchestration_artifacts"] = data
        self.save_json("container_orchestration_artifacts.json", data)

    def collect_cloud_credential_artifacts(self):
        self.log("\n[*] Collecting cloud credential/config artifacts...")
        data = {
            "credential_files": [],
            "cloud_init_artifacts": [],
            "metadata_route_indicators": [],
            "raw_outputs": {},
        }

        cloud_files = [
            ".aws/credentials",
            ".aws/config",
            ".config/gcloud/configurations/config_default",
            ".config/gcloud/application_default_credentials.json",
            ".azure/accessTokens.json",
            ".azure/azureProfile.json",
            ".oci/config",
            ".config/doctl/config.yaml",
            ".config/rclone/rclone.conf",
            ".kube/config",
        ]

        for user, home in self._iter_candidate_homes():
            for rel in cloud_files:
                path = os.path.join(home, rel)
                if os.path.isfile(path):
                    data["credential_files"].append(
                        {
                            "user": user,
                            "path": path,
                            "stats": self._safe_stat(path),
                            "content_preview": self._read_text_file(path, 200000),
                        }
                    )

        for path in [
            "/var/log/cloud-init.log",
            "/var/log/cloud-init-output.log",
            "/etc/cloud/cloud.cfg",
            "/etc/cloud/cloud.cfg.d",
        ]:
            if os.path.isfile(path):
                data["cloud_init_artifacts"].append(
                    {"path": path, "stats": self._safe_stat(path), "content_preview": self._read_text_file(path, 180000)}
                )
            elif os.path.isdir(path):
                for full in self._walk_limited(path, max_depth=3, max_files=500):
                    if os.path.isfile(full):
                        data["cloud_init_artifacts"].append(
                            {"path": full, "stats": self._safe_stat(full), "content_preview": self._read_text_file(full, 120000)}
                        )

        # metadata route indicators
        if self._command_exists("ip"):
            out = self.run_cmd(["ip", "route", "show", "table", "all"], timeout=20)
            data["raw_outputs"]["ip_route"] = out
            for line in out.get("stdout", "").splitlines():
                if "169.254.169.254" in line or "169.254.0.0" in line:
                    data["metadata_route_indicators"].append(line.strip())
        if self._command_exists("route"):
            out = self.run_cmd(["route", "-n"], timeout=20)
            data["raw_outputs"]["route_n"] = out
            for line in out.get("stdout", "").splitlines():
                if "169.254" in line:
                    data["metadata_route_indicators"].append(line.strip())

        self.log(f"[+] Cloud credential files: {len(data['credential_files'])}")
        self.log(f"[+] Cloud-init artifacts: {len(data['cloud_init_artifacts'])}")
        self.log(f"[+] Metadata route indicators: {len(data['metadata_route_indicators'])}")

        self.report["cloud_credential_artifacts"] = data
        self.save_json("cloud_credential_artifacts.json", data)

    def collect_filesystem_hunt_artifacts(self):
        self.log("\n[*] Collecting filesystem hunt artifacts...")
        data = {
            "recent_executable_files": [],
            "hidden_files_in_sensitive_dirs": [],
            "tmp_staging_files": [],
            "pcap_files": [],
            "suspicious_filenames": [],
            "hashed_suspicious_files": [],
            "scan_stats": {"files_scanned": 0},
        }

        suspicious_name_re = re.compile(
            r"(?i)(kworker|kthread|systemd-|dbus-|sshd-|cron-|"
            r"[a-f0-9]{16,}|\.cache\d+|\.tmp\d+|loader|update|backdoor|reverse|miner|xmr)"
        )
        recent_days = int(self.collection_config.get("recent_window_days", 30))
        now = datetime.datetime.now().timestamp()
        recent_threshold = now - (recent_days * 86400)
        max_results = int(self.collection_config.get("max_recent_file_results", 5000))
        scan_roots = ["/tmp", "/var/tmp", "/dev/shm", "/opt", "/usr/local/bin", "/home", "/var/www"]

        for root in scan_roots:
            if not os.path.exists(root):
                continue
            for full in self._walk_limited(root, max_depth=6, max_files=12000):
                if not os.path.isfile(full):
                    continue
                data["scan_stats"]["files_scanned"] += 1
                try:
                    st = os.stat(full)
                except Exception:
                    continue

                base = os.path.basename(full)
                ext = os.path.splitext(base)[1].lower()
                is_exec = bool(st.st_mode & 0o111)
                is_hidden = base.startswith(".")
                is_recent = st.st_mtime >= recent_threshold

                if ext in (".pcap", ".pcapng", ".cap"):
                    data["pcap_files"].append({"path": full, "stats": self._safe_stat(full)})

                if suspicious_name_re.search(base):
                    data["suspicious_filenames"].append({"path": full, "stats": self._safe_stat(full)})

                if is_hidden and root in ("/tmp", "/var/tmp", "/dev/shm"):
                    data["hidden_files_in_sensitive_dirs"].append({"path": full, "stats": self._safe_stat(full)})

                if root in ("/tmp", "/var/tmp", "/dev/shm"):
                    if is_exec or ext in (".sh", ".py", ".pl", ".php", ".elf", ".bin", ".so"):
                        data["tmp_staging_files"].append({"path": full, "stats": self._safe_stat(full)})

                if is_recent and (is_exec or ext in (".sh", ".py", ".pl", ".php", ".so", ".bin", ".elf")):
                    data["recent_executable_files"].append({"path": full, "stats": self._safe_stat(full)})

                if len(data["recent_executable_files"]) > max_results:
                    break

        # hash top suspicious files
        hash_candidates = []
        hash_candidates.extend(data["tmp_staging_files"][:150])
        hash_candidates.extend(data["suspicious_filenames"][:150])
        seen = set()
        for item in hash_candidates:
            path = item.get("path")
            if not path or path in seen:
                continue
            seen.add(path)
            sha256 = self._sha256_file(path)
            data["hashed_suspicious_files"].append(
                {
                    "path": path,
                    "sha256": sha256,
                    "stats": item.get("stats", self._safe_stat(path)),
                }
            )

        self.log(f"[+] Files scanned: {data['scan_stats']['files_scanned']}")
        self.log(f"[+] Recent executable/script files: {len(data['recent_executable_files'])}")
        self.log(f"[+] Temp staging files: {len(data['tmp_staging_files'])}")
        self.log(f"[+] pcap files: {len(data['pcap_files'])}")

        self.report["filesystem_hunt_artifacts"] = data
        self.save_json("filesystem_hunt_artifacts.json", data)

    def collect_package_and_binary_artifacts(self):
        self.log("\n[*] Collecting package/binary artifacts...")
        data = {
            "package_manager_outputs": {},
            "suspicious_binaries_resolved": [],
            "compiler_toolchains": [],
            "raw_outputs": {},
        }

        # package managers
        pkg_cmds = [
            ("dpkg", ["dpkg", "-l"]),
            ("rpm", ["rpm", "-qa"]),
            ("pacman", ["pacman", "-Q"]),
            ("apk", ["apk", "info", "-vv"]),
            ("snap", ["snap", "list"]),
            ("flatpak", ["flatpak", "list"]),
        ]
        for name, cmd in pkg_cmds:
            if self._command_exists(cmd[0]):
                out = self.run_cmd(cmd, timeout=120)
                data["raw_outputs"][name] = out
                data["package_manager_outputs"][name] = out.get("stdout", "")[:700000]

        suspicious_bins = [
            "nc",
            "ncat",
            "netcat",
            "socat",
            "nmap",
            "masscan",
            "tcpdump",
            "tshark",
            "wireshark",
            "ngrok",
            "chisel",
            "frpc",
            "frps",
            "cloudflared",
            "tmate",
            "rclone",
            "curl",
            "wget",
            "python",
            "python3",
            "perl",
            "ruby",
            "node",
            "php",
            "gcc",
            "g++",
            "clang",
            "make",
            "go",
            "rustc",
            "cargo",
        ]

        for binary in suspicious_bins:
            resolved = shutil.which(binary)
            if resolved:
                data["suspicious_binaries_resolved"].append({"binary": binary, "path": resolved, "stats": self._safe_stat(resolved)})

        for tool in ["gcc", "g++", "clang", "go", "rustc", "cargo", "make", "cmake"]:
            resolved = shutil.which(tool)
            if resolved:
                out = self.run_cmd([tool, "--version"], timeout=20)
                data["compiler_toolchains"].append(
                    {
                        "tool": tool,
                        "path": resolved,
                        "version_preview": (out.get("stdout", "") or out.get("stderr", ""))[:5000],
                    }
                )

        self.log(f"[+] Resolved suspicious binaries: {len(data['suspicious_binaries_resolved'])}")
        self.log(f"[+] Compiler/toolchain binaries: {len(data['compiler_toolchains'])}")
        self.report["package_and_binary_artifacts"] = data
        self.save_json("package_and_binary_artifacts.json", data)

    def collect_journal_and_service_logs(self):
        self.log("\n[*] Collecting journal/service logs...")
        data = {
            "journal_samples": {},
            "syslog_files": [],
            "suspicious_journal_entries": [],
            "raw_outputs": {},
        }

        suspicious_re = re.compile(
            r"(?i)(curl|wget|nc|ncat|netcat|socat|bash\s+-c|python\s+-c|perl\s+-e|"
            r"chisel|ngrok|frpc|frps|cloudflared|tmate|rclone|/dev/tcp/|base64|"
            r"reverse shell|unauthorized|failed password|accepted password)"
        )

        if self._command_exists("journalctl"):
            cmds = [
                ("journal_last_5000", ["journalctl", "--no-pager", "-n", "5000", "-o", "short-iso"]),
                ("journal_sshd", ["journalctl", "--no-pager", "-u", "ssh", "-u", "sshd", "-n", "3000", "-o", "short-iso"]),
                ("journal_sudo", ["journalctl", "--no-pager", "-u", "sudo", "-n", "1500", "-o", "short-iso"]),
                ("journal_cron", ["journalctl", "--no-pager", "-u", "cron", "-u", "crond", "-n", "2000", "-o", "short-iso"]),
                ("journal_docker", ["journalctl", "--no-pager", "-u", "docker", "-u", "containerd", "-n", "2000", "-o", "short-iso"]),
            ]
            for key, cmd in cmds:
                out = self.run_cmd(cmd, timeout=90)
                data["raw_outputs"][key] = out
                text = out.get("stdout", "")
                data["journal_samples"][key] = text[:700000]
                lines = text.splitlines()
                hit_count = 0
                for line in lines:
                    if suspicious_re.search(line):
                        data["suspicious_journal_entries"].append({"source": key, "raw": line[:700]})
                        hit_count += 1
                        if hit_count > 800:
                            break

        for path in ["/var/log/syslog", "/var/log/messages", "/var/log/kern.log", "/var/log/daemon.log"]:
            if os.path.isfile(path):
                lines = self._read_tail_lines(path, max_lines=5000, max_bytes=5 * 1024 * 1024)
                data["syslog_files"].append(
                    {
                        "path": path,
                        "stats": self._safe_stat(path),
                        "tail_preview": "\n".join(lines[:2000]),
                    }
                )

        self.log(f"[+] Journal suspicious entries: {len(data['suspicious_journal_entries'])}")
        self.log(f"[+] Syslog files sampled: {len(data['syslog_files'])}")
        self.report["journal_and_service_logs"] = data
        self.save_json("journal_and_service_logs.json", data)

    def collect_forensic_readiness_controls(self):
        self.log("\n[*] Collecting forensic readiness controls...")
        data = {
            "auditd": {},
            "journald": {},
            "rsyslog": {},
            "logrotate": {},
            "process_accounting": {},
            "notes": [],
            "raw_outputs": {},
        }

        # auditd
        if self._command_exists("auditctl"):
            out = self.run_cmd(["auditctl", "-s"], timeout=20)
            data["raw_outputs"]["auditctl_s"] = out
            data["auditd"]["status"] = out.get("stdout", "")
            rules = self.run_cmd(["auditctl", "-l"], timeout=30)
            data["raw_outputs"]["auditctl_l"] = rules
            data["auditd"]["rules"] = rules.get("stdout", "")
        if self._command_exists("systemctl"):
            for svc in ["auditd", "rsyslog", "systemd-journald", "cron", "crond"]:
                out = self.run_cmd(["systemctl", "is-enabled", svc], timeout=10)
                data["raw_outputs"][f"enabled_{svc}"] = out
                data["auditd"][f"{svc}_enabled"] = out.get("stdout", "").strip()
                active = self.run_cmd(["systemctl", "is-active", svc], timeout=10)
                data["raw_outputs"][f"active_{svc}"] = active
                data["auditd"][f"{svc}_active"] = active.get("stdout", "").strip()

        # journald persistence
        for path in ["/etc/systemd/journald.conf", "/etc/systemd/journald.conf.d"]:
            if os.path.isfile(path):
                data["journald"][path] = self._read_text_file(path, 120000)
            elif os.path.isdir(path):
                for full in self._walk_limited(path, max_depth=2, max_files=300):
                    if os.path.isfile(full):
                        data["journald"][full] = self._read_text_file(full, 80000)
        data["journald"]["persistent_dir_exists"] = os.path.isdir("/var/log/journal")
        if not data["journald"]["persistent_dir_exists"]:
            data["notes"].append("Persistent journald directory /var/log/journal not found.")

        # rsyslog
        for path in ["/etc/rsyslog.conf", "/etc/rsyslog.d"]:
            if os.path.isfile(path):
                data["rsyslog"][path] = self._read_text_file(path, 120000)
            elif os.path.isdir(path):
                for full in self._walk_limited(path, max_depth=2, max_files=500):
                    if os.path.isfile(full):
                        data["rsyslog"][full] = self._read_text_file(full, 80000)

        # logrotate
        for path in ["/etc/logrotate.conf", "/etc/logrotate.d"]:
            if os.path.isfile(path):
                data["logrotate"][path] = self._read_text_file(path, 120000)
            elif os.path.isdir(path):
                for full in self._walk_limited(path, max_depth=2, max_files=500):
                    if os.path.isfile(full):
                        data["logrotate"][full] = self._read_text_file(full, 60000)

        # process accounting
        pacct_paths = ["/var/log/account/pacct", "/var/account/pacct"]
        for p in pacct_paths:
            if os.path.exists(p):
                data["process_accounting"]["pacct_path"] = p
                data["process_accounting"]["pacct_stats"] = self._safe_stat(p)
                break
        if self._command_exists("lastcomm"):
            out = self.run_cmd(["lastcomm"], timeout=25)
            data["raw_outputs"]["lastcomm"] = out
            data["process_accounting"]["lastcomm"] = out.get("stdout", "")[:400000]

        if not data["auditd"].get("auditd_active") in ("active", "activating"):
            data["notes"].append("auditd is not active; detailed process auditing may be limited.")

        self.log(f"[+] Forensic readiness notes: {len(data['notes'])}")
        self.report["forensic_readiness"] = data
        self.save_json("forensic_readiness.json", data)

    def collect_development_and_tooling_artifacts(self):
        self.log("\n[*] Collecting development/tooling artifacts...")
        data = {
            "git_repositories": [],
            "build_scripts": [],
            "ci_configs": [],
            "raw_outputs": {},
        }

        roots = ["/home", "/opt", "/srv", "/var/www", "/root"]
        for root in roots:
            if not os.path.exists(root):
                continue
            for full in self._walk_limited(root, max_depth=5, max_files=12000):
                if not os.path.exists(full):
                    continue
                name = os.path.basename(full)
                lower = name.lower()
                parent = os.path.dirname(full)
                if name == ".git" and os.path.isdir(full):
                    data["git_repositories"].append({"repo_root": parent, "stats": self._safe_stat(parent)})
                if os.path.isfile(full):
                    if lower in ("makefile", "dockerfile") or lower.endswith((".mk", ".gradle", ".sln", ".csproj")):
                        data["build_scripts"].append({"path": full, "stats": self._safe_stat(full)})
                    if lower in (".gitlab-ci.yml", "jenkinsfile") or ".github/workflows" in full.lower():
                        data["ci_configs"].append({"path": full, "stats": self._safe_stat(full)})

        self.log(f"[+] Git repositories: {len(data['git_repositories'])}")
        self.log(f"[+] Build scripts: {len(data['build_scripts'])}")
        self.report["development_and_tooling_artifacts"] = data
        self.save_json("development_and_tooling_artifacts.json", data)

    def _make_html_summary(self):
        def esc(value):
            return html.escape(str(value or ""))

        def as_int(value):
            try:
                return int(value)
            except Exception:
                return 0

        def fmt_num(value):
            try:
                return f"{int(value):,}"
            except Exception:
                return str(value)

        def sev_badge(sev):
            s = str(sev or "").lower()
            if s == "high":
                cls = "sev-high"
                label = "High"
            elif s == "medium":
                cls = "sev-medium"
                label = "Medium"
            else:
                cls = "sev-low"
                label = "Low"
            return f"<span class='sev {cls}'>{label}</span>"

        def build_table(headers, rows, max_rows=120):
            safe_rows = rows[:max_rows]
            if not safe_rows:
                col = len(headers)
                return (
                    "<table><thead><tr>"
                    + "".join(f"<th>{esc(h)}</th>" for h in headers)
                    + f"</tr></thead><tbody><tr><td colspan='{col}'>데이터 없음</td></tr></tbody></table>"
                )
            html_rows = []
            for row in safe_rows:
                html_rows.append(
                    "<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>"
                )
            return (
                "<table><thead><tr>"
                + "".join(f"<th>{esc(h)}</th>" for h in headers)
                + "</tr></thead><tbody>"
                + "".join(html_rows)
                + "</tbody></table>"
            )

        def raw_panel(title, text, max_chars=70000):
            txt = (text or "").strip()
            if not txt:
                return ""
            preview = esc(txt[:max_chars])
            return (
                f"<details class='raw'><summary>{esc(title)}</summary>"
                f"<pre>{preview}</pre></details>"
            )

        proc = self.report.get("process_inventory", {})
        net = self.report.get("network_forensics", {})
        ssh = self.report.get("ssh_artifacts", {})
        auth = self.report.get("authentication_logs", {})
        pers = self.report.get("persistence_artifacts", {})
        cmdh = self.report.get("command_histories", {})
        c2s = self.report.get("c2_endpoint_strings", {})
        trade = self.report.get("attack_tradecraft_indicators", {})
        users = self.report.get("user_account_artifacts", {})
        privesc = self.report.get("privilege_escalation_artifacts", {})
        fw = self.report.get("firewall_and_network_controls", {})
        dnsvpn = self.report.get("dns_proxy_vpn_artifacts", {})
        web = self.report.get("web_server_artifacts", {})
        db = self.report.get("database_artifacts", {})
        ctr = self.report.get("container_orchestration_artifacts", {})
        cloud = self.report.get("cloud_credential_artifacts", {})
        fs = self.report.get("filesystem_hunt_artifacts", {})
        pkg = self.report.get("package_and_binary_artifacts", {})
        jr = self.report.get("journal_and_service_logs", {})
        fr = self.report.get("forensic_readiness", {})
        devt = self.report.get("development_and_tooling_artifacts", {})
        inout = self.report.get("inbound_outbound_connections", {})

        total_trade = len(trade.get("findings", []))
        by_sev = trade.get("summary", {}).get("by_severity", {})
        high_n = as_int(by_sev.get("high", 0))
        medium_n = as_int(by_sev.get("medium", 0))
        low_n = as_int(by_sev.get("low", 0))
        risk_score = high_n * 5 + medium_n * 3 + low_n
        if risk_score >= 120:
            risk_grade = "높음"
            risk_cls = "risk-high"
        elif risk_score >= 40:
            risk_grade = "중간"
            risk_cls = "risk-medium"
        else:
            risk_grade = "낮음"
            risk_cls = "risk-low"

        # summary cards
        cards = [
            ("탐지된 C2 문자열", fmt_num(len(c2s.get("matches", []))), "c2 endpoint regex 매칭"),
            ("ATT&CK 행위 지표", fmt_num(total_trade), f"High {fmt_num(high_n)} / Medium {fmt_num(medium_n)}"),
            ("의심 프로세스", fmt_num(len(proc.get("suspicious_processes", []))), "실행 중 프로세스 기반"),
            ("지속성 의심 항목", fmt_num(len(pers.get("suspicious_entries", []))), "systemd/cron/startup"),
            ("웹 공격 흔적", fmt_num(len(web.get("suspicious_http_requests", []))), "로그 기반 의심 요청"),
            ("클라우드 자격증명 파일", fmt_num(len(cloud.get("credential_files", []))), "AWS/GCP/Azure/Kube 등"),
        ]
        cards_html = "".join(
            (
                "<div class='card'>"
                f"<div class='card-title'>{esc(title)}</div>"
                f"<div class='card-value'>{esc(value)}</div>"
                f"<div class='card-sub'>{esc(sub)}</div>"
                "</div>"
            )
            for title, value, sub in cards
        )

        summary_rows = [
            ("전체 프로세스", fmt_num(len(proc.get("processes", [])))),
            ("활성 연결", fmt_num(len(net.get("active_connections", [])))),
            ("리스닝 소켓", fmt_num(len(net.get("listening_sockets", [])))),
            ("인바운드(휴리스틱)", fmt_num(len(inout.get("inbound_connections", [])))),
            ("아웃바운드(휴리스틱)", fmt_num(len(inout.get("outbound_connections", [])))),
            ("SSH 성공 로그인", fmt_num(len(auth.get("ssh_success_logins", [])))),
            ("SSH 실패 로그인", fmt_num(len(auth.get("ssh_failed_logins", [])))),
            ("sudo 명령", fmt_num(len(auth.get("sudo_commands", [])))),
            ("UID 0 계정", fmt_num(len(users.get("uid0_accounts", [])))),
            ("SUID 파일", fmt_num(len(privesc.get("suid_files", [])))),
            ("파일 Capabilities", fmt_num(len(privesc.get("linux_capabilities", [])))),
            ("DNS 설정 파일", fmt_num(len(dnsvpn.get("dns_configs", [])))),
            ("프록시/VPN 설정", fmt_num(len(dnsvpn.get("proxy_configs", [])) + len(dnsvpn.get("vpn_configs", [])))),
            ("웹 의심 파일", fmt_num(len(web.get("web_root_suspicious_files", [])))),
            ("DB 의심 히스토리", fmt_num(len(db.get("suspicious_history_entries", [])))),
            ("컨테이너 매니페스트", fmt_num(len(ctr.get("kubernetes", {}).get("manifest_files", [])))),
            ("임시 스테이징 파일", fmt_num(len(fs.get("tmp_staging_files", [])))),
            ("패키지/바이너리 의심 해상", fmt_num(len(pkg.get("suspicious_binaries_resolved", [])))),
            ("저널 의심 로그", fmt_num(len(jr.get("suspicious_journal_entries", [])))),
            ("포렌식 준비도 경고", fmt_num(len(fr.get("notes", [])))),
            ("개발 리포지토리", fmt_num(len(devt.get("git_repositories", [])))),
        ]

        summary_table = build_table(
            ["항목", "수집 건수"],
            [[esc(k), esc(v)] for k, v in summary_rows],
            max_rows=200,
        )

        # tradecraft table
        trade_rows = []
        for item in trade.get("findings", [])[:120]:
            trade_rows.append(
                [
                    sev_badge(item.get("severity", "")),
                    esc(item.get("technique_id", "")),
                    esc(item.get("technique", "")),
                    esc(item.get("source_type", "")),
                    f"<code>{esc(item.get('matched_text', ''))}</code>",
                ]
            )
        trade_table = build_table(
            ["심각도", "기법 ID", "기법명", "소스", "매칭 문자열"],
            trade_rows,
            max_rows=120,
        )

        # c2 matches table
        c2_rows = []
        for item in c2s.get("matches", [])[:120]:
            c2_rows.append(
                [
                    esc(item.get("source_type", "")),
                    esc(item.get("source_detail", "")),
                    f"<code>{esc(item.get('match', ''))}</code>",
                    esc(item.get("pattern", ""))[:120],
                ]
            )
        c2_table = build_table(
            ["소스 타입", "소스 상세", "매칭 값", "정규식 패턴"],
            c2_rows,
            max_rows=120,
        )

        # suspicious process table
        proc_rows = []
        for item in proc.get("suspicious_processes", [])[:120]:
            proc_rows.append(
                [
                    esc(item.get("pid", "")),
                    esc(item.get("user", "")),
                    esc(item.get("comm", "")),
                    f"<code>{esc((item.get('args', '') or '')[:220])}</code>",
                    esc(", ".join(item.get("reasons", []))),
                ]
            )
        proc_table = build_table(
            ["PID", "사용자", "프로세스", "명령줄", "탐지 근거"],
            proc_rows,
            max_rows=120,
        )

        # connection table
        conn_rows = []
        for item in inout.get("inbound_connections", [])[:60]:
            conn_rows.append(
                [
                    "<span class='tag tag-in'>IN</span>",
                    esc(item.get("local", "")),
                    esc(item.get("peer", "")),
                    f"<code>{esc(item.get('raw', '')[:180])}</code>",
                ]
            )
        for item in inout.get("outbound_connections", [])[:60]:
            conn_rows.append(
                [
                    "<span class='tag tag-out'>OUT</span>",
                    esc(item.get("local", "")),
                    esc(item.get("peer", "")),
                    f"<code>{esc(item.get('raw', '')[:180])}</code>",
                ]
            )
        conn_table = build_table(
            ["구분", "로컬", "원격", "원문"],
            conn_rows,
            max_rows=120,
        )

        # auth table
        failed_by_ip = {}
        for row in auth.get("ssh_failed_logins", []):
            ip = row.get("ip") or "N/A"
            failed_by_ip[ip] = failed_by_ip.get(ip, 0) + 1
        fail_top = sorted(failed_by_ip.items(), key=lambda x: x[1], reverse=True)[:30]
        auth_rows = [[esc(ip), esc(cnt)] for ip, cnt in fail_top]
        auth_table = build_table(["실패 출발지 IP", "횟수"], auth_rows, max_rows=40)

        # persistence table
        pers_rows = []
        for row in pers.get("suspicious_entries", [])[:120]:
            pers_rows.append(
                [
                    esc(row.get("source", "")),
                    esc(row.get("path", "")),
                    esc(row.get("line_no", "")),
                    f"<code>{esc(row.get('match', ''))}</code>",
                ]
            )
        pers_table = build_table(["유형", "경로", "라인", "매칭"], pers_rows, max_rows=120)

        # web tables
        web_req_rows = []
        for row in web.get("suspicious_http_requests", [])[:100]:
            web_req_rows.append([esc(row.get("path", "")), f"<code>{esc(row.get('raw', ''))}</code>"])
        web_req_table = build_table(["로그 경로", "의심 요청"], web_req_rows, max_rows=100)

        web_file_rows = []
        for row in web.get("web_root_suspicious_files", [])[:80]:
            web_file_rows.append(
                [
                    esc(row.get("path", "")),
                    f"<code>{esc(row.get('matched_pattern', ''))}</code>",
                    esc((row.get("sha256") or "")[:16]),
                ]
            )
        web_file_table = build_table(["파일 경로", "매칭 패턴", "SHA256(앞 16)"], web_file_rows, max_rows=80)

        # cloud/credential table
        cloud_rows = []
        for row in cloud.get("credential_files", [])[:80]:
            cloud_rows.append(
                [
                    esc(row.get("user", "")),
                    esc(row.get("path", "")),
                    esc((row.get("stats", {}) or {}).get("mtime", "")),
                    esc((row.get("stats", {}) or {}).get("size_bytes", "")),
                ]
            )
        cloud_table = build_table(["사용자", "파일 경로", "수정 시각", "크기(bytes)"], cloud_rows, max_rows=80)

        # filesystem hash table
        fs_rows = []
        for row in fs.get("hashed_suspicious_files", [])[:120]:
            fs_rows.append(
                [
                    esc(row.get("path", "")),
                    f"<code>{esc((row.get('sha256') or ''))}</code>",
                    esc((row.get("stats", {}) or {}).get("mode", "")),
                    esc((row.get("stats", {}) or {}).get("size_bytes", "")),
                ]
            )
        fs_table = build_table(["경로", "SHA256", "권한", "크기"], fs_rows, max_rows=120)

        # readiness note list
        notes = fr.get("notes", []) or []
        if notes:
            notes_html = "<ul class='note-list'>" + "".join(
                f"<li>{esc(n)}</li>" for n in notes[:80]
            ) + "</ul>"
        else:
            notes_html = "<div class='empty-note'>경고 없음</div>"

        # raw panels
        raw_blocks = []
        raw_blocks.append(raw_panel("Raw: 네트워크 연결(ss/netstat)", net.get("raw_outputs", {}).get("active_connections", {}).get("stdout", "")))
        raw_blocks.append(raw_panel("Raw: 방화벽 iptables -S", fw.get("iptables", {}).get("rules_s", "")))
        raw_blocks.append(raw_panel("Raw: nftables ruleset", fw.get("nftables", {}).get("ruleset", "")))
        raw_blocks.append(raw_panel("Raw: journald 샘플", jr.get("journal_samples", {}).get("journal_last_5000", "")))
        raw_blocks.append(raw_panel("Raw: docker ps -a", ctr.get("docker", {}).get("containers", "")))
        raw_blocks.append(raw_panel("Raw: C2 매칭 context(상위 50)", "\n".join([x.get("context_preview", "") for x in c2s.get("matches", [])[:50]])))
        raw_html = "".join(x for x in raw_blocks if x)

        return f"""<!DOCTYPE html>
<html lang="ko">
<head>
<meta charset="utf-8" />
<title>C2 리눅스 포렌식 보고서 V1</title>
<style>
:root {{
  --bg: #f3f6fb;
  --panel: #ffffff;
  --line: #d7e1eb;
  --ink: #14212b;
  --muted: #4c6172;
  --accent: #0f4d7a;
  --good: #1f7a3d;
  --warn: #9b5b00;
  --bad: #b42318;
}}
body {{
  font-family: "Malgun Gothic", "Noto Sans KR", Arial, sans-serif;
  margin: 0;
  background: linear-gradient(180deg, #eef3f8 0%, #f8fafd 100%);
  color: var(--ink);
}}
.container {{
  max-width: 1480px;
  margin: 0 auto;
  padding: 24px;
}}
.header {{
  background: var(--panel);
  border: 1px solid var(--line);
  border-radius: 12px;
  padding: 18px 20px;
  margin-bottom: 16px;
}}
.title {{
  font-size: 28px;
  font-weight: 800;
  margin: 0 0 8px 0;
  color: #0b3554;
}}
.sub {{
  color: var(--muted);
  font-size: 13px;
}}
.risk {{
  margin-top: 12px;
  display: inline-block;
  padding: 6px 10px;
  border-radius: 8px;
  font-weight: 700;
}}
.risk-high {{ background: #ffe3e0; color: #7d0f05; border: 1px solid #f7b8b1; }}
.risk-medium {{ background: #fff2d5; color: #7c4a03; border: 1px solid #f3d39a; }}
.risk-low {{ background: #e6f6ea; color: #1b6333; border: 1px solid #bfe7c9; }}
.grid {{
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
  gap: 12px;
  margin-bottom: 16px;
}}
.card {{
  background: var(--panel);
  border: 1px solid var(--line);
  border-radius: 12px;
  padding: 14px;
}}
.card-title {{
  font-size: 12px;
  color: #426076;
}}
.card-value {{
  font-size: 30px;
  font-weight: 800;
  margin-top: 6px;
  color: #0f3f63;
}}
.card-sub {{
  font-size: 12px;
  color: #5b7285;
  margin-top: 4px;
}}
.section {{
  background: var(--panel);
  border: 1px solid var(--line);
  border-radius: 12px;
  padding: 14px;
  margin-bottom: 14px;
}}
.section h2 {{
  margin: 0 0 10px 0;
  color: #0d4269;
  font-size: 19px;
}}
.section h3 {{
  margin: 16px 0 8px 0;
  color: #1a4e74;
  font-size: 15px;
}}
table {{
  width: 100%;
  border-collapse: collapse;
  table-layout: fixed;
}}
th, td {{
  border: 1px solid #dce5ee;
  padding: 7px 8px;
  text-align: left;
  vertical-align: top;
  font-size: 12px;
  word-break: break-word;
}}
th {{
  background: #eef4fa;
  color: #204660;
  font-weight: 700;
}}
code {{
  font-family: Consolas, "Courier New", monospace;
  background: #f1f5f9;
  border: 1px solid #e0e8ef;
  padding: 1px 4px;
  border-radius: 4px;
}}
.sev {{
  display: inline-block;
  border-radius: 999px;
  padding: 2px 8px;
  font-size: 11px;
  font-weight: 700;
}}
.sev-high {{ background: #ffe4e1; color: #8d1b13; border: 1px solid #f5bab3; }}
.sev-medium {{ background: #fff2dc; color: #8a5207; border: 1px solid #f0d4a8; }}
.sev-low {{ background: #e9f6eb; color: #216a37; border: 1px solid #c5e6cb; }}
.tag {{
  display: inline-block;
  border-radius: 6px;
  font-size: 11px;
  padding: 2px 6px;
  font-weight: 700;
}}
.tag-in {{ background: #e8f2ff; color: #174b87; border: 1px solid #bfd5ef; }}
.tag-out {{ background: #fff1e8; color: #8a3d07; border: 1px solid #f0c9ac; }}
.note-list {{
  margin: 0;
  padding-left: 20px;
}}
.note-list li {{
  margin-bottom: 4px;
  font-size: 13px;
}}
.empty-note {{
  font-size: 13px;
  color: #4e6779;
}}
details.raw {{
  margin-top: 8px;
  border: 1px solid #dce5ee;
  border-radius: 8px;
  background: #fbfdff;
}}
details.raw summary {{
  cursor: pointer;
  padding: 8px 10px;
  font-weight: 700;
  color: #2a4e69;
}}
details.raw pre {{
  margin: 0;
  padding: 10px;
  border-top: 1px solid #e3e9ef;
  max-height: 320px;
  overflow: auto;
  background: #f6f9fc;
  font-size: 12px;
  line-height: 1.45;
  white-space: pre-wrap;
  word-break: break-word;
}}
.dual {{
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 12px;
}}
@media (max-width: 980px) {{
  .dual {{
    grid-template-columns: 1fr;
  }}
}}
</style>
</head>
<body>
<div class="container">
  <section class="header">
    <h1 class="title">C2 리눅스 포렌식 보고서 V1</h1>
    <div class="sub">
      분석 시각: {esc(self.report.get("analysis_time"))} | 호스트: {esc(self.report.get("hostname"))} | 사용자: {esc(self.report.get("username"))} | 커널: {esc(self.report.get("kernel"))}
    </div>
    <div class="risk {risk_cls}">위험도: {esc(risk_grade)} (Score: {fmt_num(risk_score)})</div>
  </section>

  <section class="grid">
    {cards_html}
  </section>

  <section class="section">
    <h2>1) 전체 수집 요약</h2>
    {summary_table}
  </section>

  <section class="section">
    <h2>2) ATT&CK/행위 지표</h2>
    <div class="sub">High: {fmt_num(high_n)} / Medium: {fmt_num(medium_n)} / Low: {fmt_num(low_n)}</div>
    {trade_table}
  </section>

  <section class="section">
    <h2>3) C2 엔드포인트 문자열 매칭</h2>
    {c2_table}
  </section>

  <section class="section dual">
    <div>
      <h2>4) 의심 프로세스</h2>
      {proc_table}
    </div>
    <div>
      <h2>5) 네트워크 인/아웃바운드</h2>
      {conn_table}
    </div>
  </section>

  <section class="section dual">
    <div>
      <h2>6) 인증/계정 이상 징후</h2>
      {auth_table}
    </div>
    <div>
      <h2>7) 지속성 의심 항목</h2>
      {pers_table}
    </div>
  </section>

  <section class="section dual">
    <div>
      <h2>8) 웹 공격/웹셸 흔적</h2>
      <h3>의심 요청</h3>
      {web_req_table}
      <h3>의심 파일</h3>
      {web_file_table}
    </div>
    <div>
      <h2>9) 자격증명/파일 헌팅</h2>
      <h3>클라우드 자격증명 파일</h3>
      {cloud_table}
      <h3>의심 파일 해시</h3>
      {fs_table}
    </div>
  </section>

  <section class="section">
    <h2>10) 포렌식 준비도 경고</h2>
    {notes_html}
  </section>

  <section class="section">
    <h2>11) Raw 데이터 미리보기</h2>
    <div class="sub">아래는 수집된 원문(raw) 일부로, 세부 검증에 사용합니다.</div>
    {raw_html}
  </section>
</div>
</body>
</html>"""

    def generate_html_report(self):
        self.log("\n[*] Generating HTML report...")
        try:
            html_content = self._make_html_summary()
            out_path = os.path.join(self.output_dir, "C2_Linux_Data_Report_V1.html")
            with open(out_path, "w", encoding="utf-8") as handle:
                handle.write(html_content)
            self.log(f"[+] HTML report created: {out_path}")
        except Exception as exc:
            self.log(f"[-] HTML report generation failed: {exc}")

    # ------------------------------
    # Runner
    # ------------------------------
    def run_full_collection(self):
        print("=" * 72)
        print("  C2 Forensic Linux Collector V1")
        print("=" * 72)
        if os.name != "posix":
            print("[!] Warning: This script is designed for Linux/Unix-like systems.")
            print("[!] Continue for development/testing only.\n")

        self.create_output_directory()

        steps = [
            ("System context", self.collect_system_context),
            ("User/account artifacts", self.collect_user_account_artifacts),
            ("Process inventory", self.collect_process_inventory),
            ("Network forensics", self.collect_network_forensics),
            ("Inbound/outbound connection snapshot", self.collect_inbound_outbound_connections),
            ("Firewall/network controls", self.collect_firewall_and_network_controls),
            ("DNS/Proxy/VPN artifacts", self.collect_dns_proxy_vpn_artifacts),
            ("SSH artifacts", self.collect_ssh_artifacts),
            ("Authentication logs", self.collect_authentication_logs),
            ("Persistence artifacts", self.collect_persistence_artifacts),
            ("Privilege escalation artifacts", self.collect_privilege_escalation_artifacts),
            ("Shell command histories", self.collect_command_histories),
            ("Remote access tools", self.collect_remote_access_tools),
            ("Web server artifacts", self.collect_web_server_artifacts),
            ("Database artifacts", self.collect_database_artifacts),
            ("Container/orchestration artifacts", self.collect_container_orchestration_artifacts),
            ("Cloud credential artifacts", self.collect_cloud_credential_artifacts),
            ("Browser artifacts", self.collect_browser_artifacts),
            ("Filesystem hunt artifacts", self.collect_filesystem_hunt_artifacts),
            ("Package/binary artifacts", self.collect_package_and_binary_artifacts),
            ("Journal/service logs", self.collect_journal_and_service_logs),
            ("Forensic readiness controls", self.collect_forensic_readiness_controls),
            ("Development/tooling artifacts", self.collect_development_and_tooling_artifacts),
            ("C2 endpoint string scan", self.collect_c2_endpoint_strings),
            ("Tradecraft indicators", self.collect_attack_tradecraft_indicators),
        ]

        for idx, (name, func) in enumerate(steps, start=1):
            self.log(f"\n[*] ({idx}/{len(steps)}) {name}")
            try:
                func()
            except Exception as exc:
                self.log(f"[-] Step failed ({name}): {exc}")
                self.log(traceback.format_exc())

        self.save_json("c2_full_data.json", self.report)
        self.generate_html_report()

        print("\n" + "=" * 72)
        print("[+] Collection completed")
        print(f"[+] Output directory: {os.path.abspath(self.output_dir)}")
        print(f"[+] Consolidated JSON: {os.path.abspath(os.path.join(self.output_dir, 'c2_full_data.json'))}")
        print(f"[+] HTML report: {os.path.abspath(os.path.join(self.output_dir, 'C2_Linux_Data_Report_V1.html'))}")
        print("=" * 72)


def main():
    try:
        analyzer = C2ForensicLinuxV1()
        analyzer.run_full_collection()
    except KeyboardInterrupt:
        print("\n[!] Collection interrupted by user.")
    except Exception as exc:
        print(f"\n[!] Error: {exc}")
        print(traceback.format_exc())
        try:
            with open("C2_Linux_error_log.txt", "w", encoding="utf-8") as handle:
                handle.write(f"Error time: {datetime.datetime.now().isoformat()}\n")
                handle.write(f"Error: {exc}\n\n")
                handle.write(traceback.format_exc())
        except Exception:
            pass


if __name__ == "__main__":
    main()
