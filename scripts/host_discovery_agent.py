#!/usr/bin/env python3
"""
Host-Side LAN Auto-Discovery Agent for Autonomous IoT Cyber Defense System.

Runs directly on the host OS (macOS / Linux / Windows) outside Docker NAT so the
containerized SOC controller can:
  1. Dynamically detect the host machine's active Wi-Fi/Ethernet IP & subnet CIDR
     with zero hardcoded subnets.
  2. Send real ONVIF WS-Discovery UDP multicast probes (239.255.255.250:3702)
     bound to the physical Wi-Fi interface.
  3. Execute fast concurrent host-native TCP sweeps + ARP neighbor inspection
     without Docker Desktop hypervisor NAT throttling.

Security:
  - Only accepts connections from loopback or local Docker bridge interfaces.
  - Validates X-Host-Agent-Token using constant-time hmac.compare_digest when set.
  - Enforces SSRF subnet blocklists matching controller/core/device_discovery.py.
"""

import asyncio
import hmac
import ipaddress
import json
import logging
import os
import platform
import re
import socket
import subprocess
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Set, Tuple

logger = logging.getLogger("host_discovery_agent")

try:
    from scripts.host_perimeter_proxy import HostPerimeterProxy
except ImportError:
    from host_perimeter_proxy import HostPerimeterProxy

PERIMETER_PROXY: Optional[HostPerimeterProxy] = None
_HOST_IP_CACHE: Tuple[float, Set[str]] = (0.0, set())


def get_cached_host_ips() -> Set[str]:
    """Returns host interface IPv4 addresses cached briefly to avoid spawning ifconfig per TCP accept."""
    global _HOST_IP_CACHE
    now = time.time()
    if now - _HOST_IP_CACHE[0] < 10.0 and _HOST_IP_CACHE[1]:
        return _HOST_IP_CACHE[1]
    ips: Set[str] = set()
    ctx = detect_host_network_context()
    if ctx.get("host_ip"):
        ips.add(str(ctx["host_ip"]).strip())
    try:
        for res in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ips.add(res[4][0])
    except Exception:
        pass
    _HOST_IP_CACHE = (now, ips)
    return ips

DEFAULT_PORT = int(os.environ.get("HOST_DISCOVERY_PORT", "8051"))
BIND_HOST = os.environ.get("HOST_DISCOVERY_BIND", "0.0.0.0")
AGENT_TOKEN = os.environ.get("HOST_AGENT_TOKEN", "").strip()

ONVIF_DISCOVERY_ADDR = "239.255.255.250"
ONVIF_DISCOVERY_PORT = 3702
ONVIF_PROBE_XML = (
    '<?xml version="1.0" encoding="utf-8"?>'
    '<Envelope xmlns="http://www.w3.org/2003/05/soap-envelope" '
    'xmlns:dn="http://www.onvif.org/ver10/network/wsdl" '
    'xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing">'
    "<Header>"
    "<wsa:MessageID>uuid:84ede3de-7da5-466e-ae88-92445e35222c</wsa:MessageID>"
    "<wsa:To>urn:schemas-xmlsoap-org:ws:2005:04/discovery</wsa:To>"
    "<wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</wsa:Action>"
    "</Header>"
    "<Body>"
    '<Probe xmlns="http://schemas.xmlsoap.org/ws/2004/08/discovery">'
    "<Types>dn:NetworkVideoTransmitter</Types>"
    "</Probe>"
    "</Body>"
    "</Envelope>"
)

BLOCKED_SUBNETS = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("172.20.0.0/16"),
    ipaddress.ip_network("172.21.0.0/16"),
    ipaddress.ip_network("192.168.65.0/24"),
]

ALLOWED_CLIENT_NETS = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("192.168.65.0/24"),  # Docker Desktop VM host bridge
    ipaddress.ip_network("172.16.0.0/12"),    # Docker local bridge networks
]

COMMON_IOT_PORTS: List[Tuple[int, str, str, str]] = [
    (8080, "http_cam", "cctv_camera", "rtsp_http"),
    (554, "rtsp", "cctv_camera", "rtsp_http"),
    (8000, "cctv_web", "cctv_camera", "rtsp_http"),
    (4747, "droidcam", "cctv_camera", "rtsp_http"),
    (8081, "mjpeg_cam", "cctv_camera", "rtsp_http"),
    (1883, "mqtt", "iot_sensor", "mqtt"),
    (80, "http_web", "iot_sensor", "http_webhook"),
]


def _is_valid_lan_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False
    if (
        ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_unspecified
        or ip_obj.is_reserved
    ):
        return False
    if isinstance(ip_obj, ipaddress.IPv4Address) and int(ip_obj) & 0xFF == 255:
        return False
    return not any(ip_obj in blk for blk in BLOCKED_SUBNETS)


def _is_valid_lan_subnet(net: ipaddress.IPv4Network) -> bool:
    if net.is_reserved or any(net.overlaps(blk) for blk in BLOCKED_SUBNETS):
        return False
    cgnat = ipaddress.ip_network("100.64.0.0/10")
    return bool(net.is_private or net.overlaps(cgnat))


def detect_host_network_context() -> Dict[str, Any]:
    """
    Dynamically inspects the host OS routing table, active Wi-Fi/Ethernet interface,
    and ARP neighbor cache to identify the live LAN subnet and IP.
    """
    sys_name = platform.system()
    iface = ""
    host_ip: Optional[str] = None
    primary_subnet: Optional[str] = None
    arp_ips: List[str] = []

    try:
        if sys_name == "Darwin":
            rt = subprocess.run(
                ["route", "-n", "get", "default"],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                timeout=2,
                check=False,
            )
            m_iface = re.search(r"interface:\s*(\S+)", rt.stdout or "")
            if m_iface:
                iface = m_iface.group(1).strip()

            if not iface:
                iface = "en0"

            ifcfg = subprocess.run(
                ["ifconfig", iface],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                timeout=2,
                check=False,
            )
            m_ip = re.search(
                r"inet\s+(\d+\.\d+\.\d+\.\d+)\s+netmask\s+0x([0-9a-fA-F]+)",
                ifcfg.stdout or "",
            )
            if m_ip:
                host_ip = m_ip.group(1)
                mask_int = int(m_ip.group(2), 16)
                mask_ip = str(ipaddress.IPv4Address(mask_int))
                net = ipaddress.IPv4Network(f"{host_ip}/{mask_ip}", strict=False)
                if _is_valid_lan_subnet(net):
                    primary_subnet = f"{net.network_address}/{net.prefixlen}"

        elif sys_name == "Linux":
            rt = subprocess.run(
                ["ip", "-4", "route", "get", "1.1.1.1"],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                timeout=2,
                check=False,
            )
            m_dev = re.search(r"\bdev\s+(\S+)", rt.stdout or "")
            m_src = re.search(r"\bsrc\s+(\d+\.\d+\.\d+\.\d+)", rt.stdout or "")
            if m_dev:
                iface = m_dev.group(1)
            if m_src:
                host_ip = m_src.group(1)
            if iface:
                addr_out = subprocess.run(
                    ["ip", "-4", "-o", "addr", "show", "dev", iface],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    text=True,
                    timeout=2,
                    check=False,
                )
                m_cidr = re.search(r"inet\s+(\d+\.\d+\.\d+\.\d+/\d+)", addr_out.stdout or "")
                if m_cidr:
                    net = ipaddress.IPv4Network(m_cidr.group(1), strict=False)
                    if _is_valid_lan_subnet(net):
                        primary_subnet = f"{net.network_address}/{net.prefixlen}"

        elif sys_name == "Windows":
            ipcfg = subprocess.run(
                ["ipconfig"],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                timeout=3,
                check=False,
            )
            current_adapter = ""
            pending_ip: Optional[str] = None
            for raw_line in (ipcfg.stdout or "").splitlines():
                line = raw_line.strip()
                if raw_line and not raw_line.startswith(" ") and raw_line.endswith(":"):
                    current_adapter = raw_line.rstrip(":").strip()
                    pending_ip = None
                ip_m = re.search(r"IPv4 Address[^:]*:\s*(\d+\.\d+\.\d+\.\d+)", line, re.IGNORECASE)
                if ip_m:
                    cand = ip_m.group(1)
                    if _is_valid_lan_ip(cand):
                        pending_ip = cand
                mask_m = re.search(r"Subnet Mask[^:]*:\s*(\d+\.\d+\.\d+\.\d+)", line, re.IGNORECASE)
                if mask_m and pending_ip and not host_ip:
                    mask_ip = mask_m.group(1)
                    try:
                        net = ipaddress.IPv4Network(f"{pending_ip}/{mask_ip}", strict=False)
                        if _is_valid_lan_subnet(net):
                            host_ip = pending_ip
                            primary_subnet = f"{net.network_address}/{net.prefixlen}"
                            iface = current_adapter or "Ethernet/Wi-Fi"
                            break
                    except ValueError:
                        pass
    except Exception as exc:
        logger.debug("OS route interface lookup fallback: %s", exc)

    # Cross-platform socket outbound fallback if OS command unavailable
    if not host_ip:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect(("8.8.8.8", 80))
                cand_ip = s.getsockname()[0]
                if _is_valid_lan_ip(cand_ip):
                    host_ip = cand_ip
        except Exception:
            pass

    if host_ip and not primary_subnet and _is_valid_lan_ip(host_ip):
        net = ipaddress.IPv4Network(f"{host_ip}/24", strict=False)
        if _is_valid_lan_subnet(net):
            primary_subnet = f"{net.network_address}/{net.prefixlen}"

    # Read live ARP neighbors on the host LAN
    try:
        arp_cmd = ["arp", "-an"] if sys_name in ("Darwin", "Linux") else ["arp", "-a"]
        arp_res = subprocess.run(
            arp_cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=2,
            check=False,
        )
        for line in (arp_res.stdout or "").splitlines():
            if "incomplete" in line.lower():
                continue
            for match in re.findall(r"\b(\d+\.\d+\.\d+\.\d+)\b", line):
                if _is_valid_lan_ip(match) and match not in arp_ips:
                    arp_ips.append(match)
    except Exception:
        pass

    candidates: List[str] = []
    if primary_subnet:
        candidates.append(primary_subnet)

    for ip_str in arp_ips:
        try:
            net = ipaddress.IPv4Network(f"{ip_str}/24", strict=False)
            net_str = f"{net.network_address}/{net.prefixlen}"
            if _is_valid_lan_subnet(net) and net_str not in candidates:
                candidates.append(net_str)
        except Exception:
            pass

    for fallback in ("192.168.1.0/24", "192.168.0.0/24", "10.0.0.0/24", "192.168.43.0/24"):
        if fallback not in candidates:
            candidates.append(fallback)

    return {
        "interface": iface or "default",
        "host_ip": host_ip or "",
        "default_subnet": primary_subnet or candidates[0],
        "candidate_subnets": candidates,
        "arp_neighbors": arp_ips,
    }


def _detect_camera_stream_url(ip_str: str, port: int) -> str:
    """
    Quickly checks common HTTP camera paths on discovered port so snapshot_url
    matches the exact live stream (/video, /shot.jpg, /snapshot.jpg).
    """
    if port == 4747:
        return f"http://{ip_str}:4747/video"
    if port == 554:
        return ""

    paths = (
        ["/video", "/shot.jpg", "/snapshot.jpg", "/onvif/snapshot"]
        if port == 8080
        else ["/onvif/snapshot", "/snapshot.jpg", "/video", "/shot.jpg"]
    )
    for path in paths:
        url = f"http://{ip_str}:{port}{path}"
        try:
            req = urllib.request.Request(url, method="GET")
            with urllib.request.urlopen(req, timeout=0.6) as resp:
                ct = (resp.headers.get("Content-Type") or "").lower()
                if resp.status == 200 and ("multipart" in ct or "image" in ct):
                    return url
        except Exception:
            continue

    return f"http://{ip_str}:8080/video" if port == 8080 else f"http://{ip_str}:{port}/snapshot.jpg"


def _parse_onvif_response(xml_bytes: bytes) -> Optional[Dict[str, Any]]:
    try:
        raw_text = xml_bytes.decode("utf-8", errors="replace")
        xaddrs_match = re.search(
            r"<(?:[a-zA-Z0-9_-]+:)?XAddrs>([^<]+)</(?:[a-zA-Z0-9_-]+:)?XAddrs>",
            raw_text,
        )
        scopes_match = re.search(
            r"<(?:[a-zA-Z0-9_-]+:)?Scopes>([^<]+)</(?:[a-zA-Z0-9_-]+:)?Scopes>",
            raw_text,
        )
        if not xaddrs_match:
            return None
        urls = xaddrs_match.group(1).strip().split()
        if not urls:
            return None
        primary_url = urls[0]
        parsed = urllib.parse.urlparse(primary_url)
        ip_str = parsed.hostname
        if not ip_str or not _is_valid_lan_ip(ip_str):
            return None
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        scopes = scopes_match.group(1).strip() if scopes_match else ""
        cam_name = f"ONVIF Camera ({ip_str})"
        for item in scopes.split():
            if "name/" in item:
                cam_name = urllib.parse.unquote(item.split("name/")[-1]).replace("_", " ")
                break
            if "hardware/" in item:
                cam_name = urllib.parse.unquote(item.split("hardware/")[-1]).replace("_", " ")
        return {
            "device_id": f"cam_{ip_str.replace('.', '_')}",
            "name": cam_name,
            "device_type": "cctv_camera",
            "protocol": "rtsp_http",
            "ip_address": ip_str,
            "port": port,
            "snapshot_url": f"http://{ip_str}:{port}/onvif/snapshot",
            "discovery_method": "onvif_ws_discovery",
            "details": f"ONVIF Service: {primary_url}",
        }
    except Exception:
        return None


def _host_onvif_probe(host_ip: str, timeout: float = 1.6) -> List[Dict[str, Any]]:
    discovered: List[Dict[str, Any]] = []
    seen_ips: Set[str] = set()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.settimeout(timeout)
    try:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        if host_ip and _is_valid_lan_ip(host_ip):
            try:
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(host_ip))
            except OSError:
                pass
        sock.sendto(ONVIF_PROBE_XML.encode("utf-8"), (ONVIF_DISCOVERY_ADDR, ONVIF_DISCOVERY_PORT))
        start = time.time()
        while time.time() - start < timeout:
            try:
                data, _ = sock.recvfrom(65535)
                dev = _parse_onvif_response(data)
                if dev and dev["ip_address"] not in seen_ips:
                    seen_ips.add(dev["ip_address"])
                    discovered.append(dev)
            except socket.timeout:
                break
            except Exception:
                break
    except Exception as exc:
        logger.debug("Host ONVIF multicast probe note: %s", exc)
    finally:
        sock.close()
    return discovered


async def _probe_tcp(ip_str: str, port: int, timeout: float = 0.55) -> bool:
    try:
        conn = asyncio.open_connection(ip_str, port)
        _, writer = await asyncio.wait_for(conn, timeout=timeout)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return True
    except Exception:
        return False


async def run_host_discovery(subnet_cidr: Optional[str] = None, timeout: float = 2.0) -> Dict[str, Any]:
    """
    Runs direct host Wi-Fi/LAN discovery (ONVIF multicast + high-speed asyncio TCP sweep
    across the resolved subnet + active ARP neighbors).
    """
    net_ctx = detect_host_network_context()
    target_subnet = (subnet_cidr or "").strip() or net_ctx["default_subnet"]

    try:
        net = ipaddress.IPv4Network(target_subnet, strict=False)
    except Exception as exc:
        raise ValueError(f"Invalid subnet CIDR '{target_subnet}': {exc}") from exc

    if any(net.overlaps(blk) for blk in BLOCKED_SUBNETS):
        raise ValueError(f"Subnet '{target_subnet}' overlaps with a protected/blocked network.")

    resolved_cidr = f"{net.network_address}/{net.prefixlen}"
    host_ip = str(net_ctx.get("host_ip") or "").strip()
    excluded_self_ips: Set[str] = {host_ip} if host_ip else set()
    # Also resolve machine hostname IPs so multi-interface host addresses are excluded
    try:
        for res in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            excluded_self_ips.add(res[4][0])
    except Exception:
        pass

    target_ips: List[str] = [
        str(h)
        for h in list(net.hosts())[:254]
        if _is_valid_lan_ip(str(h)) and str(h) not in excluded_self_ips
    ]

    # Include any live ARP neighbors on the host that fall within the selected subnet or valid LAN
    for arp_ip in net_ctx.get("arp_neighbors", []):
        if (
            _is_valid_lan_ip(arp_ip)
            and arp_ip not in excluded_self_ips
            and ipaddress.IPv4Address(arp_ip) in net
            and arp_ip not in target_ips
        ):
            target_ips.insert(0, arp_ip)

    probe_timeout = max(0.45, min(float(timeout or 0.6), 0.8))
    sem = asyncio.Semaphore(180)
    loop = asyncio.get_running_loop()

    onvif_future = loop.run_in_executor(None, _host_onvif_probe, net_ctx.get("host_ip", ""), min(float(timeout or 1.6), 1.8))

    async def _scan_host_port(ip_str: str, port_info: Tuple[int, str, str, str]) -> Optional[Dict[str, Any]]:
        port, label, dev_type, proto = port_info
        async with sem:
            ok = await _probe_tcp(ip_str, port, timeout=probe_timeout)
        if not ok:
            return None

        snapshot_url = ""
        if dev_type == "cctv_camera":
            snapshot_url = await loop.run_in_executor(None, _detect_camera_stream_url, ip_str, port)

        friendly_name = (
            f"LAN IP Camera ({ip_str}:{port})"
            if dev_type == "cctv_camera"
            else f"Smart IoT Node ({ip_str}:{port})"
        )
        return {
            "device_id": f"{label}_{ip_str.replace('.', '_')}",
            "name": friendly_name,
            "device_type": dev_type,
            "protocol": proto,
            "ip_address": ip_str,
            "port": port,
            "snapshot_url": snapshot_url,
            "discovery_method": f"host_tcp_{label}",
            "details": f"Discovered directly on host Wi-Fi ({net_ctx.get('interface', 'lan')}) TCP/{port}",
        }

    tcp_tasks = [_scan_host_port(ip_s, p_info) for ip_s in target_ips for p_info in COMMON_IOT_PORTS]
    onvif_res, tcp_res = await asyncio.gather(
        onvif_future,
        asyncio.gather(*tcp_tasks, return_exceptions=True),
    )

    discovered_map: Dict[str, Dict[str, Any]] = {}
    if isinstance(onvif_res, list):
        for dev in onvif_res:
            ip_s = dev.get("ip_address", "")
            if ip_s not in excluded_self_ips:
                probe_port = int(dev.get("port") or 80)
                detected_stream = await loop.run_in_executor(None, _detect_camera_stream_url, ip_s, probe_port)
                if detected_stream:
                    dev["snapshot_url"] = detected_stream
                discovered_map[ip_s] = dev

    per_ip_matches: Dict[str, List[Dict[str, Any]]] = {}
    for item in tcp_res:
        if isinstance(item, dict) and item.get("ip_address") not in excluded_self_ips:
            per_ip_matches.setdefault(item["ip_address"], []).append(item)

    for ip_s, matches in per_ip_matches.items():
        if ip_s in discovered_map:
            continue
        cams = [m for m in matches if m.get("device_type") == "cctv_camera"]
        discovered_map[ip_s] = cams[0] if cams else matches[0]

    return {
        "devices": list(discovered_map.values()),
        "scanned_subnet": resolved_cidr,
        "host_context": {
            "interface": net_ctx["interface"],
            "host_ip": net_ctx["host_ip"],
            "default_subnet": net_ctx["default_subnet"],
        },
    }


class HostAgentHandler(BaseHTTPRequestHandler):
    """Minimal HTTP handler exposing /health, /subnets, and /discover to the Docker controller."""

    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:
        logger.debug(format, *args)

    def _is_authorized(self) -> bool:
        try:
            peer_str = str(self.client_address[0]).split("%", 1)[0].strip()
            peer = ipaddress.ip_address(peer_str)
            if isinstance(peer, ipaddress.IPv6Address) and peer.ipv4_mapped:
                peer = peer.ipv4_mapped
                peer_str = str(peer)
            allowed = any(peer in net for net in ALLOWED_CLIENT_NETS) or (peer_str in get_cached_host_ips())
            if not allowed:
                return False
        except ValueError:
            return False

        if AGENT_TOKEN:
            supplied = (self.headers.get("X-Host-Agent-Token") or "").strip()
            return hmac.compare_digest(AGENT_TOKEN, supplied)
        return True

    def _send_json(self, status_code: int, payload: Dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if not self._is_authorized():
            self._send_json(403, {"status": "error", "detail": "Unauthorized host agent caller."})
            return

        if self.path.rstrip("/") == "/health":
            ctx = detect_host_network_context()
            self._send_json(200, {"status": "ok", "host_context": ctx})
            return

        if self.path.rstrip("/") == "/subnets":
            ctx = detect_host_network_context()
            self._send_json(200, {"status": "success", "data": ctx})
            return

        if self.path.rstrip("/") == "/perimeter/bans":
            bans = PERIMETER_PROXY.list_blocked_ips() if PERIMETER_PROXY else []
            self._send_json(200, {"status": "success", "data": {"banned_ips": bans}})
            return

        self._send_json(404, {"status": "error", "detail": "Not found"})

    def do_POST(self) -> None:
        if not self._is_authorized():
            self._send_json(403, {"status": "error", "detail": "Unauthorized host agent caller."})
            return

        clean_path = self.path.rstrip("/")
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(min(length, 8192)) if length > 0 else b"{}"
        try:
            body = json.loads(raw.decode("utf-8") or "{}")
        except Exception:
            body = {}

        if clean_path == "/perimeter/ban":
            target_ip = str(body.get("ip") or "").strip()
            ok = PERIMETER_PROXY.ban_ip(target_ip) if (PERIMETER_PROXY and target_ip) else False
            self._send_json(200, {"status": "success", "data": {"banned": ok, "ip": target_ip}})
            return

        if clean_path == "/perimeter/unban":
            target_ip = str(body.get("ip") or "").strip()
            ok = PERIMETER_PROXY.unban_ip(target_ip) if (PERIMETER_PROXY and target_ip) else False
            self._send_json(200, {"status": "success", "data": {"unbanned": ok, "ip": target_ip}})
            return

        if clean_path == "/perimeter/reset":
            if PERIMETER_PROXY:
                PERIMETER_PROXY.reset_all()
            self._send_json(200, {"status": "success", "data": {"reset": True}})
            return

        if clean_path != "/discover":
            self._send_json(404, {"status": "error", "detail": "Not found"})
            return

        subnet = body.get("subnet")
        timeout = float(body.get("timeout") or 2.0)

        try:
            result = asyncio.run(run_host_discovery(subnet_cidr=subnet, timeout=timeout))
            self._send_json(200, {"status": "success", "data": result})
        except ValueError as exc:
            self._send_json(400, {"status": "error", "detail": str(exc)})
        except Exception as exc:
            logger.error("Host discovery error: %s", exc)
            self._send_json(500, {"status": "error", "detail": str(exc)})


def main() -> None:
    global PERIMETER_PROXY
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] [HostDiscoveryAgent] %(message)s",
    )
    if (os.environ.get("HOST_PERIMETER_ENABLED") or "").strip().lower() in {"1", "true", "yes"}:
        PERIMETER_PROXY = HostPerimeterProxy(
            controller_url=os.environ.get("HOST_CONTROLLER_URL", "http://127.0.0.1:8050"),
            agent_token=AGENT_TOKEN,
            host_ips_provider=get_cached_host_ips,
        )
        PERIMETER_PROXY.start()

    server = ThreadingHTTPServer((BIND_HOST, DEFAULT_PORT), HostAgentHandler)
    ctx = detect_host_network_context()
    logger.info(
        "Host LAN Discovery Agent listening on %s:%d | Interface=%s | HostIP=%s | DefaultSubnet=%s | Perimeter=%s",
        BIND_HOST,
        DEFAULT_PORT,
        ctx.get("interface"),
        ctx.get("host_ip"),
        ctx.get("default_subnet"),
        "ENABLED" if PERIMETER_PROXY else "OFF",
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        logger.info("Host Discovery Agent shutting down...")
    finally:
        if PERIMETER_PROXY:
            PERIMETER_PROXY.stop()
        server.server_close()


if __name__ == "__main__":
    main()
