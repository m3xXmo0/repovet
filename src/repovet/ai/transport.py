"""Strictly opt-in HTTP transport for AI triage (OpenAI-compatible chat completions).

Security guardrails:
- Only ``http`` and ``https`` URLs are accepted.
- Localhost endpoints (``127.0.0.1``, ``localhost``, ``::1``) are allowed by default.
- Non-localhost endpoints require ``allow_remote=True`` AND ``https://``.
- HTTP 3xx redirects are blocked outright (SSRF protection).
- Responses are size-bounded to 64 KiB.
"""

from __future__ import annotations

import json
import ssl
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urlsplit

from repovet import __version__

_LOCALHOST_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})
MAX_RESPONSE_BYTES = 64 * 1024


class TriageConfigError(ValueError):
    """Raised when the AI triage endpoint configuration violates security rules."""


class TriageTransportError(RuntimeError):
    """Raised when an AI triage HTTP call fails or violates transport guardrails."""


def validate_endpoint(url: str, *, allow_remote: bool = False) -> str:
    """Validate an AI triage endpoint URL against localhost/HTTPS guardrails."""
    cleaned = url.strip()
    if not cleaned:
        raise TriageConfigError("AI triage endpoint URL must not be empty")

    try:
        parts = urlsplit(cleaned)
        _ = parts.port
    except ValueError:
        raise TriageConfigError(f"invalid AI triage endpoint URL: {cleaned!r}") from None

    scheme = parts.scheme.lower()
    if scheme not in {"http", "https"}:
        raise TriageConfigError(
            f"AI triage endpoint must use http or https, got {scheme or 'no scheme'!r}"
        )

    host = (parts.hostname or "").lower()
    if not host:
        raise TriageConfigError("AI triage endpoint URL is missing a hostname")

    if parts.username is not None or parts.password is not None:
        raise TriageConfigError("AI triage endpoint URL must not contain embedded credentials")

    is_local = host in _LOCALHOST_HOSTS
    if not is_local:
        if not allow_remote:
            raise TriageConfigError(
                f"remote AI triage endpoint {host!r} blocked; pass --ai-triage-allow-remote "
                "to send redacted finding summaries to a remote HTTPS server"
            )
        if scheme != "https":
            raise TriageConfigError(
                f"remote AI triage endpoint {host!r} must use https:// (refused {scheme}://)"
            )

    return cleaned


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Reject every HTTP 3xx redirect to prevent SSRF via local-to-remote redirects."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        raise TriageTransportError(f"HTTP redirect ({code}) blocked by AI triage SSRF protection")


def _extract_assistant_content(data: object) -> str:
    if not isinstance(data, dict):
        raise TriageTransportError("AI triage endpoint returned non-object JSON")
    choices = data.get("choices")
    if isinstance(choices, list) and choices:
        first = choices[0]
        if isinstance(first, dict):
            message = first.get("message")
            if isinstance(message, dict):
                content = message.get("content")
                if isinstance(content, str):
                    return content
    message = data.get("message")
    if isinstance(message, dict):
        content = message.get("content")
        if isinstance(content, str):
            return content
    raise TriageTransportError("AI triage response did not contain assistant message content")


def _build_opener() -> urllib.request.OpenerDirector:
    opener = urllib.request.OpenerDirector()
    opener.add_handler(urllib.request.HTTPHandler())
    opener.add_handler(urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    opener.add_handler(_NoRedirectHandler())
    opener.add_handler(urllib.request.HTTPErrorProcessor())
    opener.add_handler(urllib.request.HTTPDefaultErrorHandler())
    return opener


def post_chat_completion(
    url: str,
    payload: dict[str, Any],
    *,
    api_key: str | None = None,
    timeout: float = 20.0,
    allow_remote: bool = False,
) -> str:
    """POST a chat completion payload and return the assistant text content."""
    validated = validate_endpoint(url, allow_remote=allow_remote)
    body = json.dumps(payload, ensure_ascii=True).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": f"repovet/{__version__}",
    }
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    opener = _build_opener()

    req = urllib.request.Request(validated, data=body, headers=headers, method="POST")  # noqa: S310
    try:
        response = opener.open(req, timeout=timeout)
        if response is None:
            raise TriageTransportError("no HTTP handler available for AI triage endpoint")
        with response:
            raw = response.read(MAX_RESPONSE_BYTES + 1)
    except TriageTransportError:
        raise
    except urllib.error.HTTPError as exc:
        raise TriageTransportError(f"AI triage endpoint returned HTTP {exc.code}") from None
    except (urllib.error.URLError, OSError, TimeoutError, ValueError) as exc:
        raise TriageTransportError(f"AI triage request failed: {type(exc).__name__}") from None

    if len(raw) > MAX_RESPONSE_BYTES:
        raise TriageTransportError(
            f"AI triage response exceeded {MAX_RESPONSE_BYTES // 1024} KiB limit"
        )
    try:
        parsed: object = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise TriageTransportError("AI triage endpoint returned invalid JSON") from None
    return _extract_assistant_content(parsed)
