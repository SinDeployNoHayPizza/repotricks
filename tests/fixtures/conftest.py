"""Pytest fixtures for static detector tests."""

from pathlib import Path

import pytest

FIXTURES_DIR = Path(__file__).parent


@pytest.fixture
def malicious_dir() -> Path:
    """Path to the malicious fixtures directory."""
    return FIXTURES_DIR / "malicious"


@pytest.fixture
def benign_dir() -> Path:
    """Path to the benign fixtures directory."""
    return FIXTURES_DIR / "benign"
