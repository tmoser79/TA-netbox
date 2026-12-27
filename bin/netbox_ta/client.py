"""Read-only NetBox REST client with pagination and retries."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request
from functools import partial
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple

from netbox_ta.auth import authorization_header, permission_error


RETRY_STATUSES = {429, 500, 502, 503, 504}
MAX_PAGE_SIZE = 1000
DEFAULT_PAGE_SIZE = 250
DEFAULT_TIMEOUT = 60.0
DEFAULT_RETRIES = 5


class NetBoxAPIError(RuntimeError):
    def __init__(self, message: str, status: Optional[int] = None):
        super().__init__(message)
        self.status = status


HttpFn = Callable[[str, str, Dict[str, str], float, bool], Tuple[int, Dict[str, str], bytes]]


def normalize_base_url(netbox_url: str, *, allow_http: bool = False) -> str:
    url = str(netbox_url or "").strip().rstrip("/")
    if not url:
        raise ValueError("netbox_url is required")
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https" and not (parsed.scheme == "http" and allow_http):
        raise ValueError("Use HTTPS or explicitly enable Allow HTTP for this NetBox account")
    if (not parsed.hostname or parsed.username is not None or parsed.query or parsed.fragment
            or parsed.port == 0 or any(c.isspace() or c == "\\" for c in url)):
        raise ValueError("Invalid NetBox base URL")
    for suffix in ("/api/status", "/api"):
        if url.endswith(suffix):
            return url[:-len(suffix)]
    return url


def clamp_page_size(page_size: Any) -> int:
    try:
        size = int(page_size)
    except (TypeError, ValueError) as exc:
        raise ValueError("page_size must be an integer") from exc
    if size < 1:
        raise ValueError("page_size must be at least 1")
    if size > MAX_PAGE_SIZE:
        return MAX_PAGE_SIZE
    return size


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        # Never pass the Authorization header to a redirect target.
        return None


def default_http(
    method: str,
    url: str,
    headers: Dict[str, str],
    timeout: float,
    verify_ssl: bool,
    *, allow_http: bool = False,
) -> Tuple[int, Dict[str, str], bytes]:
    if method.upper() != "GET":
        raise NetBoxAPIError("NetBox client only issues GET requests")
    if not verify_ssl:
        raise NetBoxAPIError("TLS certificate verification cannot be disabled")
    scheme = urllib.parse.urlsplit(url).scheme
    if scheme != "https" and not (allow_http and scheme == "http"):
        raise NetBoxAPIError("HTTP requires explicit permission for this account")
    request = urllib.request.Request(url, method="GET", headers=headers)
    opener = urllib.request.build_opener(NoRedirect())
    try:
        response = opener.open(request, timeout=timeout)
        try:
            status = getattr(response, "status", None) or response.getcode()
            raw_headers = {k.lower(): v for k, v in response.headers.items()}
            body = response.read()
        finally:
            response.close()
        return int(status), raw_headers, body
    except urllib.error.HTTPError as exc:
        raw_headers = {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}
        body = exc.read() if exc.fp else b""
        return int(exc.code), raw_headers, body


class NetBoxClient:
    def __init__(
        self,
        netbox_url: str,
        token: str,
        verify_ssl: bool = True,
        page_size: int = DEFAULT_PAGE_SIZE,
        timeout: float = DEFAULT_TIMEOUT,
        max_retries: int = DEFAULT_RETRIES,
        http_fn: Optional[HttpFn] = None,
        sleeper: Callable[[float], None] = time.sleep,
        allow_http: bool = False,
    ):
        self.base_url = normalize_base_url(netbox_url, allow_http=allow_http)
        self.origin = urllib.parse.urlsplit(self.base_url)[:2]
        self.token = token
        self.verify_ssl = bool(verify_ssl)
        self.page_size = clamp_page_size(page_size)
        self.timeout = float(timeout)
        self.max_retries = int(max_retries)
        self.http_fn = http_fn or partial(default_http, allow_http=allow_http)
        self.sleeper = sleeper
        self.auth_header = authorization_header(token)

    def request_headers(self) -> Dict[str, str]:
        return {
            "Authorization": self.auth_header,
            "Accept": "application/json",
            "User-Agent": "TA-netbox/1.0.0",
        }

    def get_json(self, url: str) -> Dict[str, Any]:
        status, headers, body = self._get_with_retries(url)
        if status < 200 or status >= 300:
            if status in (401, 403):
                snippet = permission_error(body, status, url)
            else:
                snippet = body.decode("utf-8", "replace")[:500]
            raise NetBoxAPIError(
                "NetBox GET {0} failed with HTTP {1}: {2}".format(url, status, snippet),
                status=status,
            )
        try:
            payload = json.loads(body.decode("utf-8"))
        except ValueError as exc:
            raise NetBoxAPIError("NetBox GET {0} returned invalid JSON".format(url)) from exc
        if not isinstance(payload, dict):
            raise NetBoxAPIError("NetBox GET {0} returned a non-object JSON payload".format(url))
        return payload

    def iter_pages(
        self,
        endpoint: str,
        start_url: Optional[str] = None,
        pagination: str = "cursor",
    ) -> Iterator[Dict[str, Any]]:
        url = start_url or self.first_page_url(endpoint, pagination=pagination)
        seen = set()
        pages = 0
        while url:
            if url in seen:
                raise NetBoxAPIError("Pagination loop detected at {0}".format(url))
            seen.add(url)
            pages += 1
            if pages > 100000:
                raise NetBoxAPIError("Pagination exceeded the safety limit")

            try:
                payload = self.get_json(url)
            except NetBoxAPIError as exc:
                if (
                    pagination == "cursor"
                    and start_url is None
                    and pages == 1
                    and exc.status == 400
                ):
                    # Older NetBox releases reject the cursor `start` parameter.
                    pagination = "offset"
                    url = self.first_page_url(endpoint, pagination="offset")
                    seen.clear()
                    pages = 0
                    continue
                raise

            results = payload.get("results")
            if not isinstance(results, list):
                raise NetBoxAPIError("NetBox list response is missing a results array")

            # Honor an explicit next=null as the end of the list. Only invent a
            # following page when the server omitted the next key entirely.
            if "next" in payload:
                next_url = self._absolute_url(payload.get("next"))
            elif results and len(results) >= self.page_size:
                next_url = self._fallback_next(url, results, pagination)
            else:
                next_url = None

            yield {
                "url": url,
                "results": results,
                "next": next_url,
                "pagination": pagination,
            }
            url = next_url

    def first_page_url(self, endpoint: str, pagination: str = "cursor") -> str:
        path = endpoint if endpoint.startswith("/") else "/" + endpoint
        query = {"limit": str(self.page_size)}
        if pagination == "cursor":
            query["start"] = "0"
        else:
            query["offset"] = "0"
        return "{0}{1}?{2}".format(
            self.base_url, path, urllib.parse.urlencode(query)
        )

    def _fallback_next(
        self, current_url: str, results: List[Any], pagination: str
    ) -> Optional[str]:
        parsed = urllib.parse.urlparse(current_url)
        query = urllib.parse.parse_qs(parsed.query)
        query["limit"] = [str(self.page_size)]
        if pagination == "cursor":
            last = results[-1] if results else None
            last_id = last.get("id") if isinstance(last, dict) else None
            if last_id is None:
                return None
            query.pop("offset", None)
            query["start"] = [str(int(last_id) + 1)]
        else:
            offset = int((query.get("offset") or ["0"])[0])
            query.pop("start", None)
            query["offset"] = [str(offset + len(results))]
        new_query = urllib.parse.urlencode(
            {key: values[-1] for key, values in query.items()}
        )
        return urllib.parse.urlunparse(parsed._replace(query=new_query))

    def _absolute_url(self, next_url: Optional[str]) -> Optional[str]:
        if not next_url:
            return None
        return urllib.parse.urljoin(self.base_url + "/", next_url)

    def _get_with_retries(self, url: str) -> Tuple[int, Dict[str, str], bytes]:
        # NetBox next links and checkpoints may be absolute URLs.
        if urllib.parse.urlsplit(url)[:2] != self.origin:
            raise NetBoxAPIError("Refusing to send the API token to a different NetBox origin")
        attempt = 0
        last_error: Optional[Exception] = None
        while attempt <= self.max_retries:
            try:
                status, headers, body = self.http_fn(
                    "GET",
                    url,
                    self.request_headers(),
                    self.timeout,
                    self.verify_ssl,
                )
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                last_error = exc
                if attempt >= self.max_retries:
                    raise NetBoxAPIError(
                        "NetBox GET {0} failed after retries: {1}".format(url, exc)
                    ) from exc
                self.sleeper(self._backoff(attempt, None))
                attempt += 1
                continue

            if status in RETRY_STATUSES and attempt < self.max_retries:
                self.sleeper(self._backoff(attempt, headers.get("retry-after")))
                attempt += 1
                continue
            return status, headers, body

        raise NetBoxAPIError(
            "NetBox GET {0} failed after retries: {1}".format(url, last_error)
        )

    def _backoff(self, attempt: int, retry_after: Optional[str]) -> float:
        if retry_after:
            try:
                return max(0.0, float(retry_after))
            except ValueError:
                pass
        return float(min(30, 2 ** attempt))
