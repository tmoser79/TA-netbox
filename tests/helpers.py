"""Shared test helpers. HTTP is mocked; tests never call a real NetBox."""

from __future__ import annotations

import json
import os
import sys
from typing import Any, Dict, List, Optional, Tuple

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "bin"))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)


class MockHttp:
    def __init__(self, routes: Dict[str, Any]):
        self.routes = routes
        self.calls: List[Dict[str, Any]] = []

    def __call__(
        self,
        method: str,
        url: str,
        headers: Dict[str, str],
        timeout: float,
        verify_ssl: bool,
    ) -> Tuple[int, Dict[str, str], bytes]:
        self.calls.append(
            {
                "method": method,
                "url": url,
                "headers": dict(headers),
                "timeout": timeout,
                "verify_ssl": verify_ssl,
            }
        )
        handler = self.routes.get(url)
        if handler is None:
            # Allow matching without caring about query order by exact URL first,
            # then by path prefix used in retry tests.
            raise AssertionError("Unexpected URL: {0}".format(url))
        if callable(handler):
            result = handler(self.calls[-1])
        else:
            result = handler
        status, resp_headers, payload = result
        if isinstance(payload, (dict, list)):
            body = json.dumps(payload).encode("utf-8")
        elif isinstance(payload, str):
            body = payload.encode("utf-8")
        else:
            body = payload
        return status, {k.lower(): v for k, v in (resp_headers or {}).items()}, body


def page(results: List[Dict[str, Any]], next_url: Optional[str] = None) -> Dict[str, Any]:
    return {
        "count": None,
        "next": next_url,
        "previous": None,
        "results": results,
    }
