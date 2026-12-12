"""Gateway configuration: PAYER_MODE is checked, and key mode needs its key."""
import pytest

from spend_guard.gateway import Config

BASE = {"CHAIN_URL": "http://127.0.0.1:8888", "CONTRACT": "agentgov", "AGENT": "agent1",
        "GW_WALLET": "agentgw", "GW_WALLET_PW_FILE": "/dev/null"}


def config(monkeypatch, **env):
    for k in ("PAYER_MODE", "PAYER_PRIVATE_KEY"):
        monkeypatch.delenv(k, raising=False)
    for k, v in {**BASE, **env}.items():
        monkeypatch.setenv(k, v)
    return Config.from_env(files=["/nonexistent.env"])


def test_mpc_mode_needs_no_key_and_ignores_case(monkeypatch):
    assert config(monkeypatch, PAYER_MODE="MPC").payer_mode == "mpc"


def test_key_mode_is_the_default_and_needs_the_key(monkeypatch):
    with pytest.raises(ValueError, match="PAYER_PRIVATE_KEY"):
        config(monkeypatch)
    assert config(monkeypatch, PAYER_PRIVATE_KEY="0x" + "11" * 32).payer_mode == "key"


def test_an_unknown_mode_is_refused(monkeypatch):
    with pytest.raises(ValueError, match="PAYER_MODE must be key or mpc"):
        config(monkeypatch, PAYER_MODE="mcp", PAYER_PRIVATE_KEY="0x" + "11" * 32)
