#!/usr/bin/env python3
"""
Host-Side TCP Perimeter Gatekeeper Proxy (SSH:2222, Telnet:2223, MQTT:1883).

Runs natively on the Mac/Linux host via scripts/host_discovery_agent.py outside
Docker Desktop NAT so:
  1. True LAN attacker IPs (e.g. Kali 10.123.238.207) are preserved for Cowrie
     via HAProxy PROXY protocol v1 and for Mosquitto MQTT publish inspection.
  2. When the Defense Controller bans an IP, the host gatekeeper drops all
     subsequent connections from that IP immediately on ports 2222, 2223, 1883.
  3. Manual unban, Reset Bans, and Reset Database synchronize immediately to clear
     the host blocklist back to normal.
"""

import asyncio
import ipaddress
import json
import logging
import os
import threading
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Set, Tuple

logger = logging.getLogger("host_perimeter_proxy")

PROTECTED_CLIENT_NETS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.20.0.0/16"),
    ipaddress.ip_network("172.21.0.0/16"),
    ipaddress.ip_network("192.168.65.0/24"),
)


def normalize_ip(raw_ip: str) -> str:
    """Strips IPv6 zone IDs and unwraps ::ffff:x.x.x.x mapped IPv4 addresses."""
    cleaned = str(raw_ip or "").split("%", 1)[0].strip()
    try:
        ip_obj = ipaddress.ip_address(cleaned)
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped:
            return str(ip_obj.ipv4_mapped)
        return str(ip_obj)
    except ValueError:
        return cleaned


def format_haproxy_v1_header(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
) -> bytes:
    """Formats an HAProxy PROXY protocol v1 header line for Twisted/Cowrie listeners."""
    clean_src = normalize_ip(src_ip)
    clean_dst = normalize_ip(dst_ip)
    try:
        src_obj = ipaddress.ip_address(clean_src)
        dst_obj = ipaddress.ip_address(clean_dst)
    except ValueError:
        return b"PROXY UNKNOWN\r\n"

    if src_obj.version == 4 and dst_obj.version == 4:
        return f"PROXY TCP4 {clean_src} {clean_dst} {int(src_port)} {int(dst_port)}\r\n".encode("ascii")
    if src_obj.version == 6 and dst_obj.version == 6:
        return f"PROXY TCP6 {clean_src} {clean_dst} {int(src_port)} {int(dst_port)}\r\n".encode("ascii")
    if src_obj.version == 4:
        return f"PROXY TCP4 {clean_src} 127.0.0.1 {int(src_port)} {int(dst_port)}\r\n".encode("ascii")
    return b"PROXY UNKNOWN\r\n"


def _decode_mqtt_remaining_length(buf: bytearray, offset: int) -> Tuple[Optional[int], int]:
    """Decodes MQTT variable-byte Remaining Length field. Returns (length, next_offset)."""
    multiplier = 1
    value = 0
    idx = offset
    for _ in range(4):
        if idx >= len(buf):
            return None, offset
        encoded = buf[idx]
        idx += 1
        value += (encoded & 0x7F) * multiplier
        if (encoded & 0x80) == 0:
            return value, idx
        multiplier *= 128
    # Malformed variable int
    return -1, idx


def parse_mqtt_publishes(buf: bytearray, protocol_level: int = 4) -> Tuple[List[Tuple[str, str]], int]:
    """
    Incrementally parses complete MQTT packets from `buf` (consuming complete frames)
    and extracts (topic, payload) pairs for all PUBLISH (type 3) packets alongside
    detected MQTT protocol level from CONNECT (type 1) packets.
    """
    publishes: List[Tuple[str, str]] = []
    pos = 0

    while pos < len(buf):
        if pos + 2 > len(buf):
            break
        first_byte = buf[pos]
        packet_type = (first_byte >> 4) & 0x0F
        rem_len, var_start = _decode_mqtt_remaining_length(buf, pos + 1)
        if rem_len is None:
            break
        if rem_len < 0:
            # Resync past malformed header
            pos += 1
            continue

        pkt_end = var_start + rem_len
        if pkt_end > len(buf):
            break

        body = bytes(buf[var_start:pkt_end])
        if packet_type == 1 and len(body) >= 7:
            # CONNECT: 2-byte proto name len + proto name + 1-byte protocol level
            proto_len = int.from_bytes(body[0:2], "big")
            level_idx = 2 + proto_len
            if level_idx < len(body):
                protocol_level = int(body[level_idx])

        elif packet_type == 3 and len(body) >= 2:
            # PUBLISH: 2-byte topic len + topic + [2-byte pkt_id if QoS>0] + [v5 props] + payload
            topic_len = int.from_bytes(body[0:2], "big")
            idx = 2
            if idx + topic_len <= len(body):
                topic = body[idx:idx + topic_len].decode("utf-8", errors="replace")
                idx += topic_len
                qos = (first_byte >> 1) & 0x03
                if qos > 0:
                    idx += 2
                if protocol_level >= 5 and idx < len(body):
                    prop_len, prop_end = _decode_mqtt_remaining_length(bytearray(body), idx)
                    if prop_len is not None and prop_len >= 0:
                        idx = prop_end + prop_len
                payload = body[idx:].decode("utf-8", errors="replace") if idx <= len(body) else ""
                publishes.append((topic, payload))

        pos = pkt_end

    if pos > 0:
        del buf[:pos]

    return publishes, protocol_level


SAFE_CAMERA_PATHS = (
    "/video",
    "/shot.jpg",
    "/snapshot.jpg",
    "/onvif/snapshot",
    "/videofeed",
    "/mjpeg",
    "/favicon.ico",
)

CAMERA_EXPLOIT_KEYWORDS = (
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
)


def parse_http_rtsp_request_head(raw_bytes: bytes) -> Dict[str, Any]:
    """Extracts method, path, headers, auth flag, and threat hint from initial HTTP/RTSP bytes."""
    text = raw_bytes.decode("utf-8", errors="replace")
    lines = text.splitlines()
    method = ""
    path = ""
    if lines:
        parts = lines[0].strip().split()
        if len(parts) >= 2:
            method = parts[0].upper()
            path = parts[1]
    headers_text = "\n".join(lines[1:15])
    lower_all = text.lower()
    has_auth = "authorization:" in lower_all
    has_exploit = any(kw in lower_all for kw in CAMERA_EXPLOIT_KEYWORDS)
    clean_path = path.split("?", 1)[0].lower() if path else ""
    is_benign_stream = (
        method == "GET"
        and not has_exploit
        and not has_auth
        and (clean_path == "/" or any(clean_path.startswith(p) for p in SAFE_CAMERA_PATHS))
    )
    return {
        "method": method,
        "path": path or "/",
        "headers_text": headers_text[:500],
        "has_auth_header": has_auth,
        "has_exploit": has_exploit,
        "is_benign_stream": is_benign_stream,
    }


class HostPerimeterProxy:
    """
    Runs async TCP gatekeeper servers on host ports (2222, 2223, 1883), enforcing
    per-IP blocklists, preserving real client IPs via HAProxy PROXY v1 (for Cowrie),
    and forwarding real-IP MQTT publish events to the Defense Controller.
    """

    def __init__(
        self,
        controller_url: Optional[str] = None,
        agent_token: Optional[str] = None,
        host_ips_provider: Optional[Any] = None,
    ) -> None:
        self.controller_url = (
            controller_url
            or os.environ.get("HOST_CONTROLLER_URL")
            or "http://127.0.0.1:8050"
        ).strip().rstrip("/")
        self.agent_token = (
            agent_token
            if agent_token is not None
            else (os.environ.get("HOST_AGENT_TOKEN") or "")
        ).strip()
        self._host_ips_provider = host_ips_provider

        self._lock = threading.Lock()
        self._blocked_ips: Set[str] = set()
        self._protected_cameras: List[Dict[str, Any]] = []
        self._active_writers: Dict[str, Set[asyncio.StreamWriter]] = {}

        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._thread: Optional[threading.Thread] = None
        self._stop_event: Optional[asyncio.Event] = None
        self._servers: List[asyncio.base_events.Server] = []
        self._started = False

    def _is_protected_ip(self, ip_str: str) -> bool:
        clean = normalize_ip(ip_str)
        if not clean:
            return True
        try:
            ip_obj = ipaddress.ip_address(clean)
        except ValueError:
            return True
        if ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_unspecified:
            return True
        if any(ip_obj in net for net in PROTECTED_CLIENT_NETS):
            return True
        if self._host_ips_provider:
            try:
                host_ips = self._host_ips_provider()
                if clean in host_ips:
                    return True
            except Exception:
                pass
        return False

    def is_ip_blocked(self, ip_str: str) -> bool:
        clean = normalize_ip(ip_str)
        if self._is_protected_ip(clean):
            return False
        with self._lock:
            return clean in self._blocked_ips

    def list_blocked_ips(self) -> List[str]:
        with self._lock:
            return sorted(self._blocked_ips)

    def _close_active_for_ip_on_loop(self, ip_str: str) -> None:
        writers = list(self._active_writers.get(ip_str, ()))
        for writer in writers:
            try:
                transport = getattr(writer, "transport", None)
                if transport is not None and hasattr(transport, "abort"):
                    transport.abort()
                else:
                    writer.close()
            except Exception:
                pass

    def ban_ip(self, ip_str: str) -> bool:
        clean = normalize_ip(ip_str)
        if self._is_protected_ip(clean):
            return False
        with self._lock:
            self._blocked_ips.add(clean)
        if self._loop and self._loop.is_running():
            self._loop.call_soon_threadsafe(self._close_active_for_ip_on_loop, clean)
        logger.warning("Host Perimeter DROP armed for IP: %s", clean)
        return True

    def unban_ip(self, ip_str: str) -> bool:
        clean = normalize_ip(ip_str)
        with self._lock:
            self._blocked_ips.discard(clean)
        logger.info("Host Perimeter DROP removed for IP: %s", clean)
        return True

    def reset_all(self) -> None:
        with self._lock:
            self._blocked_ips.clear()
        logger.info("Host Perimeter blocklist flushed cleanly.")

    def sync_bans(self, banned_ips: List[str]) -> None:
        normalized = {normalize_ip(ip) for ip in banned_ips if ip}
        safe = {ip for ip in normalized if not self._is_protected_ip(ip)}
        with self._lock:
            newly_added = safe - self._blocked_ips
            self._blocked_ips = safe
        if newly_added and self._loop and self._loop.is_running():
            for ip in newly_added:
                self._loop.call_soon_threadsafe(self._close_active_for_ip_on_loop, ip)

    def sync_state(
        self,
        banned_ips: List[str],
        protected_cameras: Optional[List[Dict[str, Any]]] = None,
    ) -> None:
        self.sync_bans(banned_ips)
        if protected_cameras is not None:
            with self._lock:
                self._protected_cameras = list(protected_cameras)

    def get_primary_camera(self, prefer_rtsp: bool = False) -> Optional[Dict[str, Any]]:
        with self._lock:
            cams = list(self._protected_cameras)
        if not cams:
            return None
        if prefer_rtsp:
            rtsp = [c for c in cams if int(c.get("port") or 0) == 554 or "rtsp" in str(c.get("snapshot_url") or "").lower()]
            if rtsp:
                return rtsp[0]
        http_cams = [c for c in cams if int(c.get("port") or 0) in (8080, 80, 8000, 8081, 4747, 8888)]
        return http_cams[0] if http_cams else cams[0]

    def mark_camera_blocked_local(self, device_id: str, blocked: bool = True) -> None:
        with self._lock:
            for cam in self._protected_cameras:
                if cam.get("device_id") == device_id:
                    cam["blocked"] = blocked

    def _report_mqtt_publish(self, src_ip: str, topic: str, payload: str) -> Dict[str, Any]:
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if self.agent_token:
            headers["X-Host-Agent-Token"] = self.agent_token
        body = json.dumps({
            "src_ip": src_ip,
            "dst_port": 1883,
            "topic": topic,
            "payload": payload,
        }).encode("utf-8")
        req = urllib.request.Request(
            f"{self.controller_url}/api/defense/host-perimeter/mqtt-event",
            data=body,
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=1.5) as resp:
                parsed = json.loads(resp.read().decode("utf-8"))
                return parsed.get("data") or {}
        except Exception as exc:
            logger.debug("Controller MQTT inspection callback note (%s): %s", src_ip, exc)
            return {}

    def _pull_controller_state(self) -> Optional[Dict[str, Any]]:
        headers = {"Accept": "application/json"}
        if self.agent_token:
            headers["X-Host-Agent-Token"] = self.agent_token
        req = urllib.request.Request(
            f"{self.controller_url}/api/defense/host-perimeter/bans",
            headers=headers,
            method="GET",
        )
        try:
            with urllib.request.urlopen(req, timeout=1.5) as resp:
                parsed = json.loads(resp.read().decode("utf-8"))
                return parsed.get("data") or {}
        except Exception:
            return None

    def _report_camera_event(
        self,
        src_ip: str,
        dst_port: int,
        device_id: str,
        method: str,
        path: str,
        headers_text: str,
        has_auth_header: bool,
    ) -> Dict[str, Any]:
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if self.agent_token:
            headers["X-Host-Agent-Token"] = self.agent_token
        body = json.dumps({
            "src_ip": src_ip,
            "dst_port": int(dst_port),
            "device_id": device_id,
            "method": method,
            "path": path,
            "headers_text": headers_text,
            "has_auth_header": has_auth_header,
        }).encode("utf-8")
        req = urllib.request.Request(
            f"{self.controller_url}/api/defense/host-perimeter/camera-event",
            data=body,
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=1.5) as resp:
                parsed = json.loads(resp.read().decode("utf-8"))
                return parsed.get("data") or {}
        except Exception as exc:
            logger.debug("Controller camera inspection callback note (%s): %s", src_ip, exc)
            return {}

    async def _pipe_bytes(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        try:
            while True:
                chunk = await reader.read(8192)
                if not chunk:
                    break
                writer.write(chunk)
                await writer.drain()
        except Exception:
            pass
        finally:
            try:
                if not writer.is_closing():
                    writer.close()
            except Exception:
                pass

    async def _pipe_mqtt_client_to_broker(
        self,
        peer_ip: str,
        client_reader: asyncio.StreamReader,
        backend_writer: asyncio.StreamWriter,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        buf = bytearray()
        proto_level = 4
        loop = asyncio.get_running_loop()
        check_client = not self._is_protected_ip(peer_ip)

        try:
            while True:
                chunk = await client_reader.read(8192)
                if not chunk:
                    break

                if check_client:
                    buf.extend(chunk)
                    if len(buf) > 131072:
                        buf = buf[-65536:]
                    publishes, proto_level = parse_mqtt_publishes(buf, proto_level)
                    for topic, msg_payload in publishes:
                        verdict = await loop.run_in_executor(
                            None,
                            self._report_mqtt_publish,
                            peer_ip,
                            topic,
                            msg_payload,
                        )
                        if verdict.get("blocked"):
                            self.ban_ip(peer_ip)
                            try:
                                client_writer.close()
                            except Exception:
                                pass
                            try:
                                backend_writer.close()
                            except Exception:
                                pass
                            return

                backend_writer.write(chunk)
                await backend_writer.drain()
        except Exception:
            pass
        finally:
            try:
                if not backend_writer.is_closing():
                    backend_writer.close()
            except Exception:
                pass

    def _register_writer(self, ip_str: str, writer: asyncio.StreamWriter) -> None:
        self._active_writers.setdefault(ip_str, set()).add(writer)

    def _unregister_writer(self, ip_str: str, writer: asyncio.StreamWriter) -> None:
        bucket = self._active_writers.get(ip_str)
        if bucket:
            bucket.discard(writer)
            if not bucket:
                self._active_writers.pop(ip_str, None)

    async def _handle_connection(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        backend_port: int,
        logical_port: int,
        use_haproxy: bool = False,
        inspect_mqtt: bool = False,
    ) -> None:
        peer = client_writer.get_extra_info("peername") or ("0.0.0.0", 0)
        sock = client_writer.get_extra_info("sockname") or ("127.0.0.1", logical_port)
        peer_ip = normalize_ip(peer[0])
        peer_port = int(peer[1]) if len(peer) > 1 else 0
        local_ip = normalize_ip(sock[0])

        if self.is_ip_blocked(peer_ip):
            try:
                transport = getattr(client_writer, "transport", None)
                if transport is not None and hasattr(transport, "abort"):
                    transport.abort()
                else:
                    client_writer.close()
            except Exception:
                pass
            return

        self._register_writer(peer_ip, client_writer)
        backend_writer: Optional[asyncio.StreamWriter] = None
        try:
            backend_reader, backend_writer = await asyncio.wait_for(
                asyncio.open_connection("127.0.0.1", backend_port),
                timeout=3.0,
            )

            if use_haproxy:
                header = format_haproxy_v1_header(peer_ip, local_ip, peer_port, logical_port)
                backend_writer.write(header)
                await backend_writer.drain()

            if inspect_mqtt:
                c2b = self._pipe_mqtt_client_to_broker(peer_ip, client_reader, backend_writer, client_writer)
            else:
                c2b = self._pipe_bytes(client_reader, backend_writer)
            b2c = self._pipe_bytes(backend_reader, client_writer)
            await asyncio.gather(c2b, b2c, return_exceptions=True)
        except Exception as exc:
            logger.debug("Perimeter relay %s:%s -> 127.0.0.1:%d closed (%s)", peer_ip, peer_port, backend_port, exc)
        finally:
            self._unregister_writer(peer_ip, client_writer)
            for w in (client_writer, backend_writer):
                if w is not None:
                    try:
                        if not w.is_closing():
                            w.close()
                    except Exception:
                        pass

    async def _send_http_json_response(
        self,
        writer: asyncio.StreamWriter,
        status_line: str,
        body_bytes: bytes,
    ) -> None:
        header = (
            f"HTTP/1.1 {status_line}\r\n"
            "Content-Type: application/json\r\n"
            f"Content-Length: {len(body_bytes)}\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        writer.write(header + body_bytes)
        await writer.drain()
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass

    async def _handle_camera_connection(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        listen_port: int,
        prefer_rtsp: bool = False,
    ) -> None:
        peer = client_writer.get_extra_info("peername") or ("0.0.0.0", 0)
        peer_ip = normalize_ip(peer[0])

        if self.is_ip_blocked(peer_ip):
            try:
                transport = getattr(client_writer, "transport", None)
                if transport is not None and hasattr(transport, "abort"):
                    transport.abort()
                else:
                    client_writer.close()
            except Exception:
                pass
            return

        # Read initial request bytes first so macOS TCP doesn't send RST over unread data on 403/503
        initial_bytes = b""
        try:
            initial_bytes = await asyncio.wait_for(client_reader.read(4096), timeout=0.35)
        except asyncio.TimeoutError:
            initial_bytes = b""
        except Exception:
            initial_bytes = b""

        cam = self.get_primary_camera(prefer_rtsp=prefer_rtsp)
        parsed = parse_http_rtsp_request_head(initial_bytes)
        should_inspect = (
            not self._is_protected_ip(peer_ip)
            and (not parsed["is_benign_stream"] or not initial_bytes)
        )

        if should_inspect:
            loop = asyncio.get_running_loop()
            verdict = await loop.run_in_executor(
                None,
                self._report_camera_event,
                peer_ip,
                listen_port,
                str((cam or {}).get("device_id") or ""),
                parsed["method"],
                parsed["path"],
                parsed["headers_text"],
                bool(parsed["has_auth_header"]),
            )
            if verdict.get("blocked"):
                self.ban_ip(peer_ip)
                if cam and cam.get("device_id"):
                    self.mark_camera_blocked_local(str(cam["device_id"]), True)
                if not prefer_rtsp:
                    await self._send_http_json_response(
                        client_writer,
                        "403 Forbidden",
                        b'{"status":"blocked","detail":"Malicious camera attack blocked and device quarantined."}',
                    )
                else:
                    client_writer.close()
                return

        if not cam:
            if not prefer_rtsp:
                await self._send_http_json_response(
                    client_writer,
                    "503 Service Unavailable",
                    b'{"status":"error","detail":"No registered Live CCTV camera configured behind gateway."}',
                )
            else:
                client_writer.close()
            return

        if cam.get("blocked"):
            if not prefer_rtsp:
                await self._send_http_json_response(
                    client_writer,
                    "403 Forbidden",
                    b'{"status":"quarantined","detail":"Camera quarantined by Autonomous IoT SOC Defense."}',
                )
            else:
                client_writer.close()
            return

        self._register_writer(peer_ip, client_writer)
        backend_writer: Optional[asyncio.StreamWriter] = None
        try:
            backend_reader, backend_writer = await asyncio.wait_for(
                asyncio.open_connection(str(cam["ip_address"]), int(cam["port"])),
                timeout=3.0,
            )
            if initial_bytes:
                backend_writer.write(initial_bytes)
                await backend_writer.drain()

            await asyncio.gather(
                self._pipe_bytes(client_reader, backend_writer),
                self._pipe_bytes(backend_reader, client_writer),
                return_exceptions=True,
            )
        except Exception as exc:
            logger.debug("Camera gateway relay %s -> %s:%s closed (%s)", peer_ip, cam.get("ip_address"), cam.get("port"), exc)
        finally:
            self._unregister_writer(peer_ip, client_writer)
            for w in (client_writer, backend_writer):
                if w is not None:
                    try:
                        if not w.is_closing():
                            w.close()
                    except Exception:
                        pass

    async def _reconcile_loop(self) -> None:
        loop = asyncio.get_running_loop()
        while self._stop_event and not self._stop_event.is_set():
            state = await loop.run_in_executor(None, self._pull_controller_state)
            if isinstance(state, dict):
                bans = state.get("banned_ips")
                cams = state.get("protected_cameras")
                if isinstance(bans, list):
                    self.sync_state(bans, cams if isinstance(cams, list) else None)
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=3.0)
            except asyncio.TimeoutError:
                continue

    async def _run_async(self) -> None:
        self._stop_event = asyncio.Event()
        ssh_bind = int(os.environ.get("HOST_PERIMETER_SSH_PORT", "2222"))
        ssh_target = int(os.environ.get("HOST_PERIMETER_SSH_TARGET", "12222"))
        telnet_bind = int(os.environ.get("HOST_PERIMETER_TELNET_PORT", "2223"))
        telnet_target = int(os.environ.get("HOST_PERIMETER_TELNET_TARGET", "12223"))
        mqtt_bind = int(os.environ.get("HOST_PERIMETER_MQTT_PORT", "1883"))
        mqtt_target = int(os.environ.get("HOST_PERIMETER_MQTT_TARGET", "11883"))
        cam_http_bind = int(os.environ.get("HOST_PERIMETER_CAM_HTTP_PORT", "8088"))
        cam_rtsp_bind = int(os.environ.get("HOST_PERIMETER_CAM_RTSP_PORT", "8554"))

        listeners = [
            ("SSH-Decoy", ssh_bind, ssh_target, 2222, True, False),
            ("Telnet-Decoy", telnet_bind, telnet_target, 2223, True, False),
            ("MQTT-Gatekeeper", mqtt_bind, mqtt_target, 1883, False, True),
        ]

        for label, l_port, t_port, log_port, use_ha, is_mqtt in listeners:
            try:
                srv = await asyncio.start_server(
                    lambda r, w, tp=t_port, lp=log_port, ha=use_ha, mq=is_mqtt: self._handle_connection(
                        r, w, tp, lp, use_haproxy=ha, inspect_mqtt=mq
                    ),
                    host="0.0.0.0",
                    port=l_port,
                    reuse_address=True,
                )
                self._servers.append(srv)
                logger.info(
                    "Host Perimeter %s listening on 0.0.0.0:%d -> 127.0.0.1:%d (%s)",
                    label,
                    l_port,
                    t_port,
                    "PROXY-v1" if use_ha else "MQTT-Inspect",
                )
            except OSError as exc:
                logger.warning("Failed to bind Host Perimeter %s on port %d: %s", label, l_port, exc)

        for label, c_port, is_rtsp in (("Camera-HTTP-Guard", cam_http_bind, False), ("Camera-RTSP-Guard", cam_rtsp_bind, True)):
            try:
                srv = await asyncio.start_server(
                    lambda r, w, lp=c_port, rt=is_rtsp: self._handle_camera_connection(
                        r, w, lp, prefer_rtsp=rt
                    ),
                    host="0.0.0.0",
                    port=c_port,
                    reuse_address=True,
                )
                self._servers.append(srv)
                logger.info(
                    "Host Perimeter %s listening on 0.0.0.0:%d -> Guarded Registered Camera",
                    label,
                    c_port,
                )
            except OSError as exc:
                logger.warning("Failed to bind %s on port %d: %s", label, c_port, exc)

        reconcile_task = asyncio.create_task(self._reconcile_loop())
        try:
            await self._stop_event.wait()
        finally:
            reconcile_task.cancel()
            for srv in self._servers:
                srv.close()
                try:
                    await srv.wait_closed()
                except Exception:
                    pass
            self._servers.clear()

    def start(self) -> None:
        if self._started:
            return
        self._started = True

        def _runner() -> None:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            self._loop = loop
            try:
                loop.run_until_complete(self._run_async())
            finally:
                loop.close()

        self._thread = threading.Thread(target=_runner, name="HostPerimeterProxyThread", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        if not self._started:
            return
        self._started = False
        if self._loop and self._stop_event:
            self._loop.call_soon_threadsafe(self._stop_event.set)
        if self._thread:
            self._thread.join(timeout=2.0)
