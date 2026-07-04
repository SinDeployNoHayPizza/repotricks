"""Pytest fixtures for all tests — re-exports fixtures from tests/fixtures/conftest.py."""

from __future__ import annotations

from pathlib import Path

import pytest

FIXTURES_DIR = Path(__file__).parent / "fixtures"


@pytest.fixture
def malicious_dir() -> Path:
    """Path to the malicious fixtures directory."""
    return FIXTURES_DIR / "malicious"


@pytest.fixture
def benign_dir() -> Path:
    """Path to the benign fixtures directory."""
    return FIXTURES_DIR / "benign"
