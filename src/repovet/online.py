"""Strictly opt-in ``--online`` GitHub repository metadata trust enrichment.

Never called unless the user explicitly enables ``--online``. Uses HTTPS-only
requests to ``https://api.github.com`` with a 10-second timeout and blocks
redirects to any non-GitHub host. All network or API errors are recorded in
``CoverageCollector`` so scans never crash offline.
"""

from __future__ import annotations

import json
import os
import ssl
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote, urljoin, urlsplit

from repovet import __version__
from repovet.analysis.ir import AnalyzerContext
from repovet.models import CoverageStatus
from repovet.sources.remote import GitHubRepo

API_ROOT = "https://api.github.com"
_API_VERSION = "2022-11-28"
_TIMEOUT_SECONDS = 10.0
_MAX_RESPONSE_BYTES = 512 * 1024
_MAX_REDIRECTS = 3
_TOKEN_ENV_VARS = ("GITHUB_TOKEN", "GH_TOKEN")

_NEW_OWNER_DAYS = 30
_NEW_OWNER_MIN_STARS = 100
_YOUNG_REPO_DAYS = 14
_YOUNG_REPO_MIN_STARS = 200
_FORK_STAR_MULTIPLIER = 5
_STALE_PUSH_DAYS = 730


class OnlineFetchError(RuntimeError):
    """Raised when an opt-in GitHub API fetch fails."""


def _validate_github_api_url(url: str) -> str:
    parts = urlsplit(url)
    if parts.scheme != "https" or (parts.hostname or "").lower() != "api.github.com":
        raise OnlineFetchError("only https://api.github.com URLs are permitted")
    if parts.port not in (None, 443) or parts.username is not None or parts.password is not None:
        raise OnlineFetchError("invalid port or credentials in GitHub API URL")
    if ".." in parts.path or not parts.path.startswith("/"):
        raise OnlineFetchError("invalid path in GitHub API URL")
    return url


class _GitHubRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Allow redirects strictly within https://api.github.com (capped)."""

    def __init__(self, max_redirects: int = _MAX_REDIRECTS) -> None:
        super().__init__()
        self._max_redirects = max_redirects
        self._seen = 0

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        self._seen += 1
        if self._seen > self._max_redirects:
            raise OnlineFetchError("too many GitHub API redirects")
        resolved = urljoin(req.full_url, newurl)
        _validate_github_api_url(resolved)
        return super().redirect_request(req, fp, code, msg, headers, resolved)


def _default_fetch(url: str, headers: dict[str, str]) -> dict[str, Any] | None:
    _validate_github_api_url(url)
    opener = urllib.request.OpenerDirector()
    opener.add_handler(urllib.request.ProxyHandler())
    opener.add_handler(urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    opener.add_handler(_GitHubRedirectHandler())
    opener.add_handler(urllib.request.HTTPErrorProcessor())
    opener.add_handler(urllib.request.HTTPDefaultErrorHandler())

    req = urllib.request.Request(url, headers=dict(headers), method="GET")  # noqa: S310
    try:
        response = opener.open(req, timeout=_TIMEOUT_SECONDS)
        if response is None:
            raise OnlineFetchError("no HTTP handler available")
        with response:
            raw = response.read(_MAX_RESPONSE_BYTES + 1)
    except OnlineFetchError:
        raise
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None
        raise OnlineFetchError(f"GitHub API returned HTTP {exc.code}") from None
    except (urllib.error.URLError, OSError, TimeoutError, ValueError) as exc:
        raise OnlineFetchError(f"GitHub API request failed: {type(exc).__name__}") from None

    if len(raw) > _MAX_RESPONSE_BYTES:
        raise OnlineFetchError("GitHub API response exceeded size limit")
    try:
        parsed: object = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise OnlineFetchError("GitHub API returned invalid JSON") from None
    if not isinstance(parsed, dict):
        raise OnlineFetchError("GitHub API returned non-object JSON")
    return parsed


def _build_headers(environ: Mapping[str, str]) -> tuple[dict[str, str], str | None]:
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": _API_VERSION,
        "User-Agent": f"repovet/{__version__}",
    }
    token: str | None = None
    for name in _TOKEN_ENV_VARS:
        value = environ.get(name, "").strip()
        if value:
            token = value
            headers["Authorization"] = f"Bearer {token}"
            break
    return headers, token


def _redact(text: str, token: str | None) -> str:
    return text.replace(token, "***") if token else text


def _parse_iso(value: object) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is not None:
        return parsed
    return datetime(
        parsed.year,
        parsed.month,
        parsed.day,
        parsed.hour,
        parsed.minute,
        parsed.second,
        parsed.microsecond,
        tzinfo=UTC,
    )


def _age_days(moment: datetime | None, now: datetime) -> int | None:
    if moment is None:
        return None
    return max(0, (now - moment).days)


def _int_field(data: Mapping[str, Any], key: str) -> int | None:
    value = data.get(key)
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _str_field(data: Mapping[str, Any], key: str) -> str | None:
    value = data.get(key)
    return value if isinstance(value, str) and value else None


def enrich_online_trust(
    repo: GitHubRepo,
    ctx: AnalyzerContext,
    *,
    local_head: str | None = None,
    environ: Mapping[str, str] | None = None,
    fetcher: Callable[[str, dict[str, str]], dict[str, Any] | None] | None = None,
    now: datetime | None = None,
) -> dict[str, object]:
    """Query GitHub metadata for ``repo`` and emit compact ``RC-TRUST-*`` findings."""
    env = os.environ if environ is None else environ
    headers, token = _build_headers(env)
    do_fetch = _default_fetch if fetcher is None else fetcher
    current_time = datetime.now(UTC) if now is None else now

    owner_seg = quote(repo.owner, safe="")
    repo_seg = quote(repo.name, safe="")
    repo_url = f"{API_ROOT}/repos/{owner_seg}/{repo_seg}"

    try:
        repo_data = do_fetch(repo_url, headers)
    except Exception as exc:
        ctx.coverage.add(
            "trust",
            CoverageStatus.FAILED,
            f"GitHub API error: {_redact(str(exc), token)[:160]}",
        )
        return {}

    if repo_data is None:
        ctx.coverage.add(
            "trust",
            CoverageStatus.FAILED,
            f"GitHub repository {repo.owner}/{repo.name} not found (HTTP 404)",
        )
        return {}

    stars = _int_field(repo_data, "stargazers_count") or 0
    forks = _int_field(repo_data, "forks_count") or 0
    archived = bool(repo_data.get("archived") is True)
    created_at = _str_field(repo_data, "created_at")
    pushed_at = _str_field(repo_data, "pushed_at")

    owner_obj = repo_data.get("owner")
    owner_login = (
        _str_field(owner_obj, "login") if isinstance(owner_obj, Mapping) else None
    ) or repo.owner
    owner_url = f"{API_ROOT}/users/{quote(owner_login, safe='')}"

    owner_created_at: str | None = None
    try:
        owner_data = do_fetch(owner_url, headers)
        if owner_data is not None:
            owner_created_at = _str_field(owner_data, "created_at")
    except Exception as exc:
        ctx.coverage.add(
            "trust",
            CoverageStatus.FAILED,
            f"GitHub owner lookup failed: {_redact(str(exc), token)[:160]}",
        )

    owner_age = _age_days(_parse_iso(owner_created_at), current_time)
    if owner_age is not None and owner_age < _NEW_OWNER_DAYS and stars >= _NEW_OWNER_MIN_STARS:
        ctx.emit(
            "RC-TRUST-001",
            None,
            None,
            f"Owner {owner_login} account is {owner_age} days old with {stars} stars",
            evidence=f"owner_created_at={owner_created_at}, stars={stars}",
        )

    repo_age = _age_days(_parse_iso(created_at), current_time)
    if repo_age is not None and repo_age < _YOUNG_REPO_DAYS and stars >= _YOUNG_REPO_MIN_STARS:
        ctx.emit(
            "RC-TRUST-002",
            None,
            None,
            f"Repository is {repo_age} days old with {stars} stars",
            evidence=f"created_at={created_at}, stars={stars}",
        )

    parent_obj = repo_data.get("parent")
    if repo_data.get("fork") is True and isinstance(parent_obj, Mapping):
        parent_stars = _int_field(parent_obj, "stargazers_count") or 0
        parent_name = _str_field(parent_obj, "full_name") or "parent repository"
        if parent_stars >= _FORK_STAR_MULTIPLIER * max(stars, 1):
            ctx.emit(
                "RC-TRUST-004",
                None,
                None,
                f"Fork of {parent_name} ({parent_stars} stars vs {stars} stars)",
                evidence=f"parent={parent_name}, parent_stars={parent_stars}, stars={stars}",
            )

    if archived:
        ctx.emit(
            "RC-TRUST-006",
            None,
            None,
            f"GitHub repository {repo.owner}/{repo.name} is archived",
            evidence="archived=true",
        )

    push_age = _age_days(_parse_iso(pushed_at), current_time)
    if push_age is not None and push_age > _STALE_PUSH_DAYS:
        ctx.emit(
            "RC-TRUST-007",
            None,
            None,
            f"No push recorded on GitHub for {push_age} days (last push {pushed_at})",
            evidence=f"pushed_at={pushed_at}",
        )

    if local_head:
        commit_url = f"{API_ROOT}/repos/{owner_seg}/{repo_seg}/commits/{quote(local_head, safe='')}"
        try:
            commit_data = do_fetch(commit_url, headers)
        except Exception as exc:
            ctx.coverage.add(
                "trust",
                CoverageStatus.FAILED,
                f"GitHub commit lookup failed: {_redact(str(exc), token)[:160]}",
            )
        else:
            if commit_data is None:
                ctx.emit(
                    "RC-TRUST-008",
                    None,
                    None,
                    f"Local HEAD {local_head[:12]} was not found on {repo.owner}/{repo.name}",
                    evidence=f"local_head={local_head}",
                )

    trust_facts: dict[str, object] = {
        "stars": stars,
        "forks": forks,
        "archived": archived,
        "created_at": created_at,
        "pushed_at": pushed_at,
        "owner_created_at": owner_created_at,
    }
    ctx.facts["trust"] = trust_facts
    return trust_facts
