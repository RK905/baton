"""Minimal, dependency-free client for the Baton team server."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request
from typing import Any


class BatonApiError(Exception):
    def __init__(self, status: int, code: str, message: str, details: Any = None):
        super().__init__(f"{status} {code}: {message}")
        self.status, self.code, self.details = status, code, details


class BatonClient:
    """
    >>> client = BatonClient("https://baton.example.com", token=os.environ["BATON_API_KEY"])
    >>> up = client.upload_packet(packet)
    >>> link = client.create_link(up["id"], expires_in_hours=24)
    """

    def __init__(self, base_url: str | None = None, token: str | None = None, timeout: float = 30.0):
        self.base_url = (base_url or os.environ.get("BATON_SERVER", "")).rstrip("/")
        self.token = token or os.environ.get("BATON_API_KEY")
        self.timeout = timeout
        if not self.base_url:
            raise ValueError("base_url or BATON_SERVER is required")

    def _req(self, method: str, path: str, body: Any = None, query: dict | None = None) -> Any:
        url = self.base_url + path
        if query:
            url += "?" + urllib.parse.urlencode({k: v for k, v in query.items() if v is not None})
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("accept", "application/json")
        req.add_header("user-agent", "baton-sdk-python/0.1")
        if data is not None:
            req.add_header("content-type", "application/json")
        if self.token:
            req.add_header("authorization", f"Bearer {self.token}")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:  # noqa: S310 — URL is caller-configured
                raw = r.read()
                return json.loads(raw) if raw else None
        except urllib.error.HTTPError as e:
            try:
                err = json.loads(e.read()).get("error", {})
            except Exception:
                err = {}
            raise BatonApiError(e.code, err.get("code", "http_error"), err.get("message", str(e)), err.get("details")) from None

    def me(self) -> dict:
        return self._req("GET", "/v1/me")

    def upload_packet(self, packet: dict, expires_in_days: int | None = None) -> dict:
        return self._req("POST", "/v1/packets", {"packet": packet, **({"expires_in_days": expires_in_days} if expires_in_days else {})})

    def get_packet(self, packet_id: str) -> dict:
        return self._req("GET", f"/v1/packets/{urllib.parse.quote(packet_id)}")

    def list_packets(self, **filters: Any) -> dict:
        return self._req("GET", "/v1/packets", query=filters)

    def query_packet(self, packet_id: str, question: str, limit: int | None = None) -> dict:
        return self._req("POST", f"/v1/packets/{urllib.parse.quote(packet_id)}/query", {"question": question, **({"limit": limit} if limit else {})})

    def revoke_packet(self, packet_id: str, reason: str | None = None) -> dict:
        return self._req("POST", f"/v1/packets/{urllib.parse.quote(packet_id)}/revoke", {"reason": reason} if reason else {})

    def create_link(self, packet_id: str, *, expires_in_hours: int | None = None, anonymous: bool = False, max_views: int | None = None) -> dict:
        body: dict[str, Any] = {"anonymous": anonymous}
        if expires_in_hours:
            body["expires_in_hours"] = expires_in_hours
        if max_views:
            body["max_views"] = max_views
        return self._req("POST", f"/v1/packets/{urllib.parse.quote(packet_id)}/links", body)

    def open_link(self, url_or_token: str) -> dict:
        token = url_or_token.rstrip("/").rsplit("/s/", 1)[-1]
        return self._req("GET", f"/v1/shared/{urllib.parse.quote(token)}")

    def audit(self, **filters: Any) -> dict:
        return self._req("GET", "/v1/audit", query=filters)
