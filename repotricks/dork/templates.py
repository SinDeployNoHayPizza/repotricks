"""Search query templates for GitHub, GitLab, and code search engines.

Each template function returns a ``(query, url)`` tuple suitable for
populating a ``Dork`` model object.
"""

from __future__ import annotations

import re
from typing import Protocol
from urllib.parse import quote


# ── URL builders ──────────────────────────────────────────────────────


def _github_search_url(query: str) -> str:
    """Build a GitHub Code Search URL from a query string."""
    return f"https://github.com/search?q={quote(query)}&type=code"


def _gitlab_search_url(query: str) -> str:
    """Build a GitLab search URL from a query string."""
    return f"https://gitlab.com/search?search={quote(query)}"


def _generic_search_url(query: str) -> str:
    """Build a generic code search URL (uses GitHub as baseline)."""
    return _github_search_url(query)


# ── Helpers ───────────────────────────────────────────────────────────


def _sanitize_query(text: str, max_len: int = 120) -> str:
    """Strip non-printable chars and truncate for use as a search query."""
    clean = re.sub(r"[^\w\s/.\-{}()\[\]:;@]", " ", text)
    clean = re.sub(r"\s+", " ", clean).strip()
    return clean[:max_len]


def _extract_keywords(text: str, max_words: int = 6) -> str:
    """Extract the most relevant keywords from a snippet.

    Filters out common shell noise (operators, punctuation) and returns
    a space-joined string.
    """
    tokens = re.findall(r"[a-zA-Z0-9/.\-_]{3,}", text)
    # Deduplicate preserving order
    seen: set[str] = set()
    unique: list[str] = []
    for t in tokens:
        lower = t.lower()
        if lower not in seen:
            seen.add(lower)
            unique.append(t)
    return " ".join(unique[:max_words])


# ── Dork category templates ──────────────────────────────────────────


def code_fragment(match: str) -> tuple[str, str, str]:
    """Generate a dork for an exact code fragment.

    Returns ``(query, url, category)`` where category is ``"code_fragment"``.
    """
    query = _sanitize_query(match, max_len=80)
    quoted = f'"{query}"'
    url = _github_search_url(quoted)
    return quoted, url, "code_fragment"


def file_technique(
    filename: str, technique: str
) -> tuple[str, str, str]:
    """Generate a dork combining a filename pattern with a technique keyword.

    Returns ``(query, url, "file_technique")``.
    """
    fname = _sanitize_query(filename, max_len=40)
    tech = _sanitize_query(technique, max_len=40)
    query = f"filename:{fname} {tech}"
    url = _github_search_url(query)
    return query, url, "file_technique"


def ioc_search(ioc_type: str, ioc_value: str) -> tuple[str, str, str]:
    """Generate a dork from an indicator of compromise.

    Returns ``(query, url, "ioc")``.
    """
    if ioc_type in ("ip", "domain"):
        query = f'"{ioc_value}"'
    elif ioc_type == "url":
        # Extract hostname from URL
        try:
            from urllib.parse import urlparse

            parsed = urlparse(ioc_value)
            host = parsed.hostname or ioc_value
        except Exception:
            host = ioc_value
        query = f'"{host}"'
    elif ioc_type == "hash":
        query = ioc_value[:20]  # first 20 chars is enough
    else:
        query = _sanitize_query(ioc_value, max_len=60)
    url = _github_search_url(query)
    return query, url, "ioc"


def boilerplate(snippet: str) -> tuple[str, str, str]:
    """Generate a dork for a common obfuscation or boilerplate pattern.

    Returns ``(query, url, "boilerplate")``.
    """
    keywords = _extract_keywords(snippet, max_words=5)
    query = f'"{keywords}"' if keywords else _sanitize_query(snippet, max_len=60)
    url = _github_search_url(query)
    return query, url, "boilerplate"


def metadata(description: str) -> tuple[str, str, str]:
    """Generate a dork based on descriptive metadata.

    Returns ``(query, url, "metadata")``.
    """
    keywords = _extract_keywords(description, max_words=4)
    query = keywords if keywords else _sanitize_query(description, max_len=60)
    url = _github_search_url(query)
    return query, url, "metadata"


# ── Router ────────────────────────────────────────────────────────────


class TemplateFn(Protocol):
    """Callable signature for a template function."""

    def __call__(self, *args: str, **kwargs: str) -> tuple[str, str, str]: ...


_TEMPLATES: dict[str, TemplateFn] = {
    "code_fragment": code_fragment,
    "file_technique": file_technique,
    "ioc": ioc_search,
    "boilerplate": boilerplate,
    "metadata": metadata,
}


def get_template(name: str) -> TemplateFn | None:
    """Retrieve a template function by category name."""
    return _TEMPLATES.get(name)


def all_categories() -> list[str]:
    """Return the list of supported dork category names."""
    return list(_TEMPLATES.keys())
