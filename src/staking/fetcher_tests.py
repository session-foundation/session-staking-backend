import pytest

from .. import config
from . import fetcher


def test_the_fetcher_refuses_to_start_without_the_listener(monkeypatch):
    monkeypatch.setattr(config.backend, "ws_enabled", False)

    def reached(*args):
        raise AssertionError("the fetcher went on starting")

    monkeypatch.setattr(fetcher, "validate_oxen_rpc", reached)

    with pytest.raises(RuntimeError, match="ws_enabled"):
        fetcher.App("fetcher")
