from collections import deque
import logging
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from controller.core.db import DefenseDatabase
from controller.core.models import CowrieEvent, MitigationRecord
from controller.mitigation.allowlist import AllowlistManager
from controller.mitigation.firewall import FirewallController

logger = logging.getLogger(__name__)

DEFAULT_FAILED_LOGIN_THRESHOLD: int = 5
DEFAULT_TIME_WINDOW_SECONDS: float = 30.0

CRITICAL_COMMAND_PATTERNS: List[str] = [
    "wget ",
    "curl ",
    "chmod +x",
    "rm -rf",
    "nc -e",
    "/bin/sh",
    "/bin/bash",
    "cat /etc/passwd",
    "cat /etc/shadow",
]

MQTT_HONEY_TOPIC_PREFIXES: List[str] = [
    "home/admin/",
    "home/debug/",
    "home/system/",
    "home/gateway/",
]

MQTT_HONEY_TOPIC_EXACT: List[str] = [
    "home/admin/config",
    "home/admin/credentials",
    "home/debug/shell",
    "home/system/firmware_update",
    "home/gateway/exec",
]

MAX_MQTT_PAYLOAD_BYTES: int = 32 * 1024  # 32 KB
DEFAULT_MQTT_RATE_LIMIT: int = 20  # Max 20 msgs in 5s
DEFAULT_MQTT_RATE_WINDOW: float = 5.0

IGNORED_COWRIE_LIFECYCLE_EVENTS = frozenset({
    "cowrie.client.kex",
    "cowrie.client.size",
    "cowrie.client.var",
    "cowrie.session.params",
    "cowrie.log.closed",
    "cowrie.session.closed",
})

CAMERA_EXPLOIT_PATTERNS: Tuple[str, ...] = (
    "wget",
    "curl",
    "/cgi-bin/",
    "../",
    "chmod +x",
    "rm -rf",
    "nc -e",
    "/bin/sh",
    "/bin/bash",
    "/etc/passwd",
    "/etc/shadow",
    "cmd=",
    "exec=",
    "shell",
)


class IntrusionDetector:
    """
    Evaluates honeypot telemetry in real time using in-memory sliding windows.
    Autonomously executes kernel firewall bans and logs audit trails upon policy breaches.
    """

    def __init__(
        self,
        firewall: Optional[FirewallController] = None,
        db: Optional[DefenseDatabase] = None,
        allowlist: Optional[AllowlistManager] = None,
        failed_login_threshold: int = DEFAULT_FAILED_LOGIN_THRESHOLD,
        time_window_seconds: float = DEFAULT_TIME_WINDOW_SECONDS,
        on_mitigation_callback: Optional[Callable[[MitigationRecord], Any]] = None,
    ) -> None:
        self.firewall: FirewallController = firewall or FirewallController(dry_run=True)
        self.db: DefenseDatabase = db or DefenseDatabase()
        self.allowlist: AllowlistManager = allowlist or AllowlistManager()
        self.failed_login_threshold: int = failed_login_threshold
        self.time_window_seconds: float = time_window_seconds
        self.on_mitigation_callback = on_mitigation_callback

        # In-memory sliding windows: key -> deque of timestamps
        self._failed_attempts: Dict[str, deque] = {}
        self._probe_attempts: Dict[str, deque] = {}
        self._seen_probe_sessions: deque = deque(maxlen=1000)
        self._camera_probe_times: Dict[str, deque] = {}
        # In-memory sliding window for MQTT publish rates: tracking_key -> deque of timestamps
        self._mqtt_publish_times: Dict[str, deque] = {}
        # In-memory sliding window for CoAP probes: IP -> deque of timestamps
        self._coap_probe_times: Dict[str, deque] = {}

        # Telemetry analytics counters
        self._attack_counts: Dict[str, int] = {"brute_force": 0, "exploit": 0, "probe": 0}
        self._username_counts: Dict[str, int] = {}
        self._password_counts: Dict[str, int] = {}
        self._port_counts: Dict[str, int] = {"2222": 0, "2223": 0, "1883": 0, "5683": 0, "8088": 0, "8554": 0}
        self._events_history: List[Dict[str, Any]] = []

        # Hydrate threat analytics and recent event history from persistent storage
        self._hydrate_analytics_from_db()

    def _hydrate_analytics_from_db(self) -> None:
        """Hydrates in-memory threat counters and event history from SQLite."""
        try:
            persisted = self.db.get_persisted_threat_analytics()
            if persisted.get("total_threat_events", 0) > 0:
                self._attack_counts.update(persisted.get("attack_breakdown", {}))
                self._username_counts = dict(persisted.get("top_usernames", []))
                self._password_counts = dict(persisted.get("top_passwords", []))
                self._port_counts.update(persisted.get("target_ports", {}))

            recent = self.db.get_recent_threat_events(limit=500)
            if recent:
                self._events_history = recent
            logger.info("IntrusionDetector analytics hydrated from database (%d events).", len(recent))
        except Exception as e:
            logger.warning("Could not hydrate IntrusionDetector analytics from database: %s", e)

    def _prune_window(self, bucket: Dict[str, deque], key: str, now: float, window_seconds: Optional[float] = None) -> None:
        """Removes timestamps outside the rolling time window."""
        queue = bucket.get(key)
        if not queue:
            return
        cutoff = now - (self.time_window_seconds if window_seconds is None else window_seconds)
        while queue and queue[0] < cutoff:
            queue.popleft()
        if not queue:
            bucket.pop(key, None)

    def _prune_expired_attempts(self, ip: str, now: float) -> None:
        """Removes failed-login timestamps outside the rolling time window."""
        self._prune_window(self._failed_attempts, ip, now)

    def process_event(self, event: CowrieEvent) -> Optional[MitigationRecord]:
        """
        Analyzes an incoming CowrieEvent and returns a MitigationRecord if autonomous
        action was triggered.
        """
        if not event or not event.src_ip:
            return None

        src_ip = event.src_ip.strip()

        # Invariant check: Allowlisted and management IPs are never processed as threats or counted in telemetry
        if self.allowlist.is_ip_protected(src_ip):
            logger.debug("Source IP %s is protected by allowlist; skipping policy evaluation.", src_ip)
            return None

        # Skip noisy Cowrie handshake metadata / teardown events so analytics reflect real attack vectors
        if event.eventid in IGNORED_COWRIE_LIFECYCLE_EVENTS:
            return None

        # Deduplicate cowrie.client.version when cowrie.session.connect already recorded this session
        if event.eventid == "cowrie.client.version" and event.session:
            if event.session in self._seen_probe_sessions:
                return None

        if event.eventid == "cowrie.session.connect" and event.session:
            self._seen_probe_sessions.append(event.session)

        # Update telemetry analytics counters
        if event.dst_port:
            port_key = str(event.dst_port)
            self._port_counts[port_key] = self._port_counts.get(port_key, 0) + 1
        elif event.eventid.startswith("cowrie"):
            self._port_counts["2222"] = self._port_counts.get("2222", 0) + 1

        if event.username:
            self._username_counts[event.username] = self._username_counts.get(event.username, 0) + 1
        if event.password:
            self._password_counts[event.password] = self._password_counts.get(event.password, 0) + 1

        attack_type = "probe"
        if event.eventid == "cowrie.login.failed":
            self._attack_counts["brute_force"] = self._attack_counts.get("brute_force", 0) + 1
            attack_type = "brute_force"
        elif event.eventid in ["cowrie.client.version", "cowrie.session.connect"]:
            self._attack_counts["probe"] = self._attack_counts.get("probe", 0) + 1
            attack_type = "probe"
        elif event.eventid == "cowrie.command.input":
            self._attack_counts["exploit"] = self._attack_counts.get("exploit", 0) + 1
            attack_type = "exploit"
        elif event.eventid == "cowrie.login.success":
            attack_type = "brute_force"
        else:
            return None

        event_record = {
            "timestamp": event.timestamp,
            "src_ip": src_ip,
            "dst_port": event.dst_port or 2222,
            "eventid": event.eventid,
            "attack_type": attack_type,
            "username": event.username or "",
            "password": event.password or "",
            "input_command": event.input_command or "",
            "message": event.message or "",
        }
        self._events_history.append(event_record)
        if len(self._events_history) > 500:
            self._events_history = self._events_history[-500:]

        try:
            self.db.record_threat_event(event_record)
        except Exception as e:
            logger.error("Failed to persist threat event to database: %s", e)

        now = time.time()
        mitigation: Optional[MitigationRecord] = None

        # 1a. Evaluate Repeated Authentication Failures (SSH / Telnet Brute-Force)
        if event.eventid == "cowrie.login.failed":
            self._failed_attempts.setdefault(src_ip, deque()).append(now)
            self._prune_window(self._failed_attempts, src_ip, now)
            attempts_count = len(self._failed_attempts.get(src_ip, []))

            logger.info(
                "Honeypot authentication failure from %s (attempt %d/%d in window).",
                src_ip,
                attempts_count,
                self.failed_login_threshold,
            )

            if attempts_count >= self.failed_login_threshold:
                if not self.firewall.is_ip_banned(src_ip):
                    reason = f"Brute-force attack: {attempts_count} failed logins in {self.time_window_seconds:.0f}s"
                    mitigation = self._execute_ban(src_ip, reason=reason, severity="HIGH")

        # 1b. Evaluate Rapid Connection / Reconnaissance Sweeps (separate from failed logins)
        elif event.eventid in ["cowrie.client.version", "cowrie.session.connect"]:
            # Give real concurrent SSH/Hydra connections headroom to actually submit logins;
            # simulated sessionless port sweeps keep exact failed_login_threshold parity.
            probe_threshold = max(self.failed_login_threshold + 5, 10) if event.session else self.failed_login_threshold
            self._probe_attempts.setdefault(src_ip, deque()).append(now)
            self._prune_window(self._probe_attempts, src_ip, now)
            probe_count = len(self._probe_attempts.get(src_ip, []))

            logger.info(
                "Honeypot reconnaissance probe from %s (probe %d/%d in window).",
                src_ip,
                probe_count,
                probe_threshold,
            )

            if probe_count >= probe_threshold:
                if not self.firewall.is_ip_banned(src_ip):
                    reason = f"Reconnaissance sweep: {probe_count} rapid probes in {self.time_window_seconds:.0f}s"
                    mitigation = self._execute_ban(src_ip, reason=reason, severity="HIGH")

        # 2. Evaluate Command Execution (Exploitation & Payload Ingestion)
        elif event.eventid == "cowrie.command.input" and event.input_command:
            cmd = event.input_command.lower()
            for pattern in CRITICAL_COMMAND_PATTERNS:
                if pattern in cmd:
                    logger.warning("Critical exploit command detected from %s: '%s'", src_ip, event.input_command)
                    if not self.firewall.is_ip_banned(src_ip):
                        reason = f"Critical terminal exploit execution: '{event.input_command[:40]}'"
                        mitigation = self._execute_ban(src_ip, reason=reason, severity="CRITICAL")
                    break

        return mitigation

    def is_honey_topic(self, topic: str) -> bool:
        """Determines if an MQTT topic belongs to a deceptive honey-topic namespace."""
        clean_topic = topic.strip().lower()
        if clean_topic in MQTT_HONEY_TOPIC_EXACT:
            return True
        for prefix in MQTT_HONEY_TOPIC_PREFIXES:
            if clean_topic.startswith(prefix):
                return True
        return False

    def evaluate_mqtt_message(
        self,
        topic: str,
        payload: str,
        src_ip: Optional[str] = None,
        device_id: Optional[str] = None,
    ) -> Optional[MitigationRecord]:
        """
        Inspects an incoming MQTT message for deceptive honey-topic breaches, command injections,
        oversized buffer anomalies, and publish rate flooding.
        """
        now = time.time()
        clean_topic = topic.strip()
        effective_ip = (src_ip or "").strip()
        tracking_key = effective_ip or device_id or clean_topic

        # Track publish rate in sliding window
        if tracking_key:
            if tracking_key not in self._mqtt_publish_times:
                self._mqtt_publish_times[tracking_key] = deque()
            queue = self._mqtt_publish_times[tracking_key]
            queue.append(now)
            cutoff = now - DEFAULT_MQTT_RATE_WINDOW
            while queue and queue[0] < cutoff:
                queue.popleft()

        reason: Optional[str] = None
        severity = "HIGH"
        attack_type = "mqtt_exploit"

        # 1. Check Deceptive Honey-Topic Access
        if self.is_honey_topic(clean_topic):
            reason = f"MQTT honey-topic breach on '{clean_topic}'"
            severity = "CRITICAL"
            attack_type = "mqtt_trap"

        # 2. Check Payload Command Injection Patterns
        if not reason and payload:
            lowered_payload = payload.lower()
            for pattern in CRITICAL_COMMAND_PATTERNS:
                if pattern in lowered_payload:
                    reason = f"MQTT payload exploit command detected: '{pattern.strip()}' in '{clean_topic}'"
                    severity = "CRITICAL"
                    attack_type = "mqtt_exploit"
                    break

        # 3. Check Buffer Overflow / Oversized Payload Anomaly
        if not reason and len(payload.encode("utf-8", errors="replace")) > MAX_MQTT_PAYLOAD_BYTES:
            reason = f"MQTT oversized payload anomaly ({len(payload)} bytes) on '{clean_topic}'"
            severity = "HIGH"
            attack_type = "mqtt_exploit"

        # 4. Check Publish Rate Flooding
        if not reason and tracking_key:
            rate_count = len(self._mqtt_publish_times.get(tracking_key, []))
            if rate_count > DEFAULT_MQTT_RATE_LIMIT:
                reason = f"MQTT publish rate anomaly: {rate_count} msgs in {DEFAULT_MQTT_RATE_WINDOW:.0f}s on '{clean_topic}'"
                severity = "HIGH"
                attack_type = "mqtt_flood"

        if not reason:
            return None

        # Record threat analytics
        self._port_counts["1883"] = self._port_counts.get("1883", 0) + 1
        self._attack_counts["exploit"] = self._attack_counts.get("exploit", 0) + 1
        event_record = {
            "timestamp": now,
            "src_ip": effective_ip or f"mqtt:{device_id or clean_topic}",
            "dst_port": 1883,
            "eventid": f"mqtt.{attack_type}",
            "attack_type": attack_type,
            "username": device_id or "",
            "password": "",
            "input_command": payload[:80] if payload else "",
            "message": reason,
        }
        self._events_history.append(event_record)
        if len(self._events_history) > 500:
            self._events_history = self._events_history[-500:]

        try:
            self.db.record_threat_event(event_record)
        except Exception as e:
            logger.error("Failed to record MQTT threat event: %s", e)

        # Invariant check: Allowlisted and management IPs are never banned
        if effective_ip and self.allowlist.is_ip_protected(effective_ip):
            logger.debug("MQTT source IP %s is protected by allowlist; skipping firewall ban.", effective_ip)
            return None

        if effective_ip:
            if not self.firewall.is_ip_banned(effective_ip):
                return self._execute_ban(effective_ip, reason=reason, severity=severity)

        record = MitigationRecord(
            src_ip=effective_ip or f"mqtt:{device_id or clean_topic}",
            action="MQTT_ISOLATE" if device_id else "IPTABLES_DROP",
            reason=reason,
            severity=severity,
            timestamp=now,
        )
        return record

    def evaluate_coap_probe(
        self,
        src_ip: str,
        uri_path: str,
        payload: str = "",
    ) -> Optional[MitigationRecord]:
        """
        Inspects incoming CoAP decoy datagrams:
        - Blocks and bans immediate shell injections or actuator exploits
        - Tracks multi-probe reconnaissance sweeps across the CoAP decoy
        - Records forensic timeline events into persistent SQLite storage
        """
        now = time.time()
        clean_ip = src_ip.strip()

        # Update telemetry counters
        self._port_counts["5683"] = self._port_counts.get("5683", 0) + 1
        self._attack_counts["probe"] = self._attack_counts.get("probe", 0) + 1

        # Persist probe event to SQLite database
        self.db.record_threat_event({
            "timestamp": now,
            "src_ip": clean_ip,
            "dst_port": 5683,
            "eventid": "coap.probe",
            "attack_type": "probe",
            "input_command": f"{uri_path} {payload}".strip()[:256],
            "message": payload[:1024] if payload else None,
        })

        # Allowlist safety check
        if self.allowlist.is_ip_protected(clean_ip):
            logger.info("CoAP interaction from protected IP %s permitted without mitigation", clean_ip)
            return None

        # 1. Critical Command Injection / Exploit in URI or payload
        combined = f"{uri_path} {payload}".lower()
        exploit_detected = False
        matched_pattern = ""
        for pat in [
            "curl", "wget", "/bin/sh", "/bin/bash", "nc -e", "chmod +x",
            "rm -rf", "cat /etc/shadow", "botnet", "mirai",
        ]:
            if pat in combined:
                exploit_detected = True
                matched_pattern = pat
                break

        if exploit_detected:
            self._attack_counts["exploit"] = self._attack_counts.get("exploit", 0) + 1
            reason = f"Critical CoAP decoy exploit command detected: '{matched_pattern}' in '{uri_path}'"
            if not self.firewall.is_ip_banned(clean_ip):
                return self._execute_ban(clean_ip, reason=reason, severity="CRITICAL")
            return MitigationRecord(
                src_ip=clean_ip,
                action="IPTABLES_DROP",
                reason=reason,
                severity="CRITICAL",
                timestamp=now,
            )

        # 2. Unauthorized actuator mutation attempt
        if uri_path.startswith("/actuators") or "override" in combined:
            self._attack_counts["exploit"] = self._attack_counts.get("exploit", 0) + 1
            reason = f"Unauthorized CoAP actuator tampering attempt: '{uri_path}'"
            if not self.firewall.is_ip_banned(clean_ip):
                return self._execute_ban(clean_ip, reason=reason, severity="HIGH")
            return MitigationRecord(
                src_ip=clean_ip,
                action="IPTABLES_DROP",
                reason=reason,
                severity="HIGH",
                timestamp=now,
            )

        # 3. Sliding-window reconnaissance sweep tracking
        if clean_ip not in self._coap_probe_times:
            self._coap_probe_times[clean_ip] = deque()

        queue = self._coap_probe_times[clean_ip]
        queue.append(now)

        cutoff = now - self.time_window_seconds
        while queue and queue[0] < cutoff:
            queue.popleft()

        if len(queue) >= 5:
            reason = f"CoAP decoy reconnaissance sweep: {len(queue)} rapid probes in {int(self.time_window_seconds)}s"
            if not self.firewall.is_ip_banned(clean_ip):
                return self._execute_ban(clean_ip, reason=reason, severity="HIGH")
            return MitigationRecord(
                src_ip=clean_ip,
                action="IPTABLES_DROP",
                reason=reason,
                severity="HIGH",
                timestamp=now,
            )

        return None

    def evaluate_camera_gateway_event(
        self,
        src_ip: str,
        dst_port: int,
        method: str = "",
        path: str = "/",
        headers_text: str = "",
        device_id: Optional[str] = None,
        has_auth_header: bool = False,
    ) -> Tuple[Optional[MitigationRecord], str]:
        """
        Evaluates inbound HTTP/RTSP Camera Gateway Proxy traffic for exploit injections,
        credential brute-force attempts, or rapid scanning sweeps against guarded CCTV assets.
        Returns (MitigationRecord_if_banned, detected_attack_type).
        """
        now = time.time()
        clean_ip = src_ip.strip()
        if not clean_ip or self.allowlist.is_ip_protected(clean_ip):
            return None, ""

        lower_req = f"{method} {path} {headers_text}".lower()
        port_key = str(int(dst_port or 8088))
        matched_pat = next((pat for pat in CAMERA_EXPLOIT_PATTERNS if pat in lower_req), "")

        attack_type = "probe"
        reason: Optional[str] = None
        severity = "HIGH"

        if matched_pat:
            attack_type = "exploit"
            severity = "CRITICAL"
            reason = f"Camera Gateway exploit attempt ('{matched_pat}') against {device_id or 'cctv'} on port {port_key}"
            self._attack_counts["exploit"] = self._attack_counts.get("exploit", 0) + 1
        elif has_auth_header or method.upper() in {"DESCRIBE", "SETUP"}:
            attack_type = "brute_force"
            self._attack_counts["brute_force"] = self._attack_counts.get("brute_force", 0) + 1
        else:
            self._attack_counts["probe"] = self._attack_counts.get("probe", 0) + 1

        self._port_counts[port_key] = self._port_counts.get(port_key, 0) + 1
        event_record = {
            "timestamp": now,
            "src_ip": clean_ip,
            "dst_port": int(port_key),
            "eventid": f"camera.{attack_type}",
            "attack_type": attack_type,
            "username": device_id or "",
            "password": "",
            "input_command": f"{method} {path}".strip()[:120],
            "message": reason or f"Camera Gateway {method or 'TCP'} {path}",
        }
        self._events_history.append(event_record)
        if len(self._events_history) > 500:
            self._events_history = self._events_history[-500:]
        try:
            self.db.record_threat_event(event_record)
        except Exception as e:
            logger.error("Failed to record camera gateway threat event: %s", e)

        if matched_pat:
            mit = (
                self._execute_ban(clean_ip, reason=reason, severity=severity)
                if not self.firewall.is_ip_banned(clean_ip)
                else MitigationRecord(src_ip=clean_ip, action="IPTABLES_DROP", reason=reason, severity=severity, timestamp=now)
            )
            return mit, attack_type

        window_key = f"{clean_ip}:{port_key}"
        self._camera_probe_times.setdefault(window_key, deque()).append(now)
        self._prune_window(self._camera_probe_times, window_key, now)
        burst = len(self._camera_probe_times.get(window_key, []))

        if burst >= self.failed_login_threshold:
            reason = (
                f"Camera Gateway {'credential brute-force' if attack_type == 'brute_force' else 'reconnaissance flood'}: "
                f"{burst} requests to {device_id or 'cctv'} in {int(self.time_window_seconds)}s"
            )
            mit = (
                self._execute_ban(clean_ip, reason=reason, severity="HIGH")
                if not self.firewall.is_ip_banned(clean_ip)
                else MitigationRecord(src_ip=clean_ip, action="IPTABLES_DROP", reason=reason, severity="HIGH", timestamp=now)
            )
            return mit, attack_type

        return None, attack_type

    def _execute_ban(self, ip: str, reason: str, severity: str) -> MitigationRecord:
        """Executes firewall drop rule, records audit log in SQLite, and invokes listeners."""
        logger.warning("AUTONOMOUS MITIGATION TRIGGERED -> Target: %s | Reason: %s", ip, reason)

        # Enforce kernel firewall drop
        self.firewall.ban_ip(ip)

        # Persist audit record to SQLite database
        record = MitigationRecord(
            src_ip=ip,
            action="IPTABLES_DROP",
            reason=reason,
            severity=severity,
            timestamp=time.time(),
        )
        record_id = self.db.record_mitigation(record)
        record.id = record_id

        # Dispatch to callback (e.g., SSE event broadcast pool)
        if self.on_mitigation_callback:
            try:
                self.on_mitigation_callback(record)
            except Exception as e:
                logger.error("Error executing mitigation callback: %s", e)

        return record

    def manual_unban(self, ip: str, admin_user: str = "admin") -> bool:
        """Manually unbans an IP, removing firewall drop rule and recording audit trail."""
        sanitized_ip = ip.strip()
        success = self.firewall.unban_ip(sanitized_ip)
        if success:
            record = MitigationRecord(
                src_ip=sanitized_ip,
                action="UNBAN",
                reason=f"Manual unban executed by {admin_user}",
                severity="LOW",
                timestamp=time.time(),
            )
            self.db.record_mitigation(record)
            # Clear in-memory attempt windows
            self._failed_attempts.pop(sanitized_ip, None)
            self._probe_attempts.pop(sanitized_ip, None)
            for k in [k for k in self._camera_probe_times if k.startswith(f"{sanitized_ip}:")]:
                self._camera_probe_times.pop(k, None)
            logger.info("Manual unban completed for %s.", sanitized_ip)
        return success

    def reset_all_bans(self, admin_user: str = "admin") -> bool:
        """Clears all firewall drop rules and updates database records."""
        success = self.firewall.flush_blocklist()
        if success:
            self.db.clear_all_bans()
            self._failed_attempts.clear()
            self._probe_attempts.clear()
            self._camera_probe_times.clear()
            record = MitigationRecord(
                src_ip="0.0.0.0/0",
                action="RESET_ALL_BANS",
                reason=f"Global firewall reset executed by {admin_user}",
                severity="LOW",
                timestamp=time.time(),
            )
            self.db.record_mitigation(record)
            logger.info("Global firewall reset completed.")
        return success

    def reset_full_database(self) -> bool:
        """Completely purges database history, active bans, and in-memory analytics."""
        self.firewall.flush_blocklist()
        self.db.reset_database()
        self._failed_attempts.clear()
        self._probe_attempts.clear()
        self._seen_probe_sessions.clear()
        self._camera_probe_times.clear()
        self._mqtt_publish_times.clear()
        self._coap_probe_times.clear()
        self._attack_counts = {"brute_force": 0, "exploit": 0, "probe": 0}
        self._username_counts.clear()
        self._password_counts.clear()
        self._port_counts = {"2222": 0, "2223": 0, "1883": 0, "5683": 0, "8088": 0, "8554": 0}
        self._events_history.clear()
        logger.info("Complete system reset: Netfilter rules flushed, database wiped, in-memory analytics cleared.")
        return True

    def get_analytics(self) -> Dict[str, Any]:
        """Returns aggregated threat intelligence and log analytics statistics."""
        sorted_users = sorted(self._username_counts.items(), key=lambda x: x[1], reverse=True)[:5]
        sorted_passwords = sorted(self._password_counts.items(), key=lambda x: x[1], reverse=True)[:5]
        total_threats = sum(self._attack_counts.values())

        return {
            "total_threat_events": total_threats,
            "attack_breakdown": self._attack_counts,
            "top_usernames": sorted_users,
            "top_passwords": sorted_passwords,
            "target_ports": self._port_counts,
            "recent_events_count": len(self._events_history),
        }

    def get_ip_forensics(self, ip: str) -> Dict[str, Any]:
        """Returns deep forensic timeline and event history for a specific offending IP."""
        sanitized_ip = ip.strip()
        try:
            matched_events = self.db.get_threat_events_by_ip(sanitized_ip, limit=50)
            if not matched_events:
                matched_events = [ev for ev in self._events_history if ev.get("src_ip") == sanitized_ip]
        except Exception as e:
            logger.warning("Falling back to in-memory events for IP forensics (%s): %s", sanitized_ip, e)
            matched_events = [ev for ev in self._events_history if ev.get("src_ip") == sanitized_ip]

        is_banned = self.firewall.is_ip_banned(sanitized_ip)

        history = self.db.get_history(limit=50)
        ip_mitigations = [m for m in history if m.get("src_ip") == sanitized_ip]

        return {
            "src_ip": sanitized_ip,
            "is_banned": is_banned,
            "total_events": len(matched_events),
            "events": matched_events[-25:],
            "mitigations": ip_mitigations,
        }

