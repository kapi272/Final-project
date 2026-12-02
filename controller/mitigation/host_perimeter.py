"""
Host Perimeter Gatekeeper Synchronization Client.

Bridges container-level Netfilter enforcement (IOT_DEFENSE_BLOCKLIST) with the
native host-side perimeter proxy running on macOS/Linux outside Docker Desktop NAT.
Ensures external LAN attacker bans, manual unbans, and DB resets apply at the host
socket perimeter in real time.
"""

import hmac
import json
import logging
import os
import urllib.error
import urllib.request
from typing import Any, Dict, Optional

logger = logging.getLogger(__name__)


def is_host_perimeter_enabled() -> bool:
    """Returns True only when host perimeter proxy synchronization is explicitly enabled."""
    flag = (os.environ.get("HOST_PERIMETER_ENABLED") or "").strip().lower()
    url = (os.environ.get("HOST_DISCOVERY_AGENT_URL") or "").strip()
    return flag in {"1", "true", "yes"} and bool(url)


def verify_host_agent_request(supplied_token: Optional[str], client_host: Optional[str] = None) -> bool:
    """
    Verifies inbound callbacks from the native host agent using constant-time token
    comparison when HOST_AGENT_TOKEN is configured.
    """
    expected = (os.environ.get("HOST_AGENT_TOKEN") or "").strip()
    if expected:
        provided = (supplied_token or "").strip()
        if not provided or not hmac.compare_digest(expected, provided):
            return False
    return True


class HostPerimeterClient:
    """HTTP client notifying the host-side perimeter gatekeeper of ban/unban/reset actions."""

    def __init__(
        self,
        agent_url: Optional[str] = None,
        agent_token: Optional[str] = None,
        enabled: Optional[bool] = None,
        timeout: float = 0.6,
    ) -> None:
        self._explicit_url = agent_url
        self._explicit_token = agent_token
        self._explicit_enabled = enabled
        self.timeout = timeout

    def _config(self) -> tuple[bool, str, str]:
        url = (
            self._explicit_url
            if self._explicit_url is not None
            else (os.environ.get("HOST_DISCOVERY_AGENT_URL") or "")
        ).strip().rstrip("/")
        token = (
            self._explicit_token
            if self._explicit_token is not None
            else (os.environ.get("HOST_AGENT_TOKEN") or "")
        ).strip()
        if self._explicit_enabled is not None:
            enabled = bool(self._explicit_enabled and url)
        else:
            flag = (os.environ.get("HOST_PERIMETER_ENABLED") or "").strip().lower()
            enabled = flag in {"1", "true", "yes"} and bool(url)
        return enabled, url, token

    def is_enabled(self) -> bool:
        enabled, _, _ = self._config()
        return enabled

    def _post(self, path: str, payload: Dict[str, Any]) -> bool:
        enabled, url, token = self._config()
        if not enabled:
            return False

        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if token:
            headers["X-Host-Agent-Token"] = token

        body = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(f"{url}{path}", data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return 200 <= resp.status < 300
        except urllib.error.URLError as exc:
            logger.debug("Host perimeter %s notification skipped (%s)", path, exc)
            return False
        except Exception as exc:
            logger.debug("Host perimeter %s error (%s)", path, exc)
            return False

    def ban_ip(self, ip: str) -> bool:
        """Notifies the host perimeter gatekeeper to drop ingress connections from ip."""
        return self._post("/perimeter/ban", {"ip": ip.strip()})

    def unban_ip(self, ip: str) -> bool:
        """Notifies the host perimeter gatekeeper to restore ingress from ip."""
        return self._post("/perimeter/unban", {"ip": ip.strip()})

    def reset_all(self) -> bool:
        """Notifies the host perimeter gatekeeper to flush all blocked IPs."""
        return self._post("/perimeter/reset", {})
