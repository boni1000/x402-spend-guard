"""spend_guard.mpc against real answers of Alcor's MPC committee (tests/fixtures/alcor_mpc_signer.json):
the payer key agentgov registers with setpayer, and the signature form USDC accepts, must be what
mpc.signer derives and what its committee signs. No network needed."""
import json
from pathlib import Path

import pytest
from eth_account import Account

from spend_guard import mpc

VECTORS = json.loads((Path(__file__).parent / "fixtures" / "alcor_mpc_signer.json").read_text())
ROOT = bytes.fromhex(VECTORS["domain0_root_pubkey"])
REQUESTS = VECTORS["requests"]


@pytest.mark.parametrize("q", REQUESTS, ids=lambda q: f"request{q['request_id']}")
def test_tweak_and_derived_key_match_mpc_signer(q):
    tweak = mpc.epsilon_tweak(VECTORS["chain_id"], q["caller"], q["path"])
    assert tweak.hex() == q["tweak"]
    assert mpc.compress(mpc.derive_point(ROOT, tweak)).hex() == q["derived_pubkey"]


@pytest.mark.parametrize("q", REQUESTS, ids=lambda q: f"request{q['request_id']}")
def test_committee_signature_recovers_to_the_payer_address_in_evm_form(q):
    point = mpc.derive_point(ROOT, bytes.fromhex(q["tweak"]))
    sig = bytes.fromhex(q["signature"])
    assert mpc.verify(point, bytes.fromhex(q["payload_hash"]), sig)
    address = mpc.payer_address(VECTORS["chain_id"], ROOT, q["caller"], q["path"])
    assert address == mpc.eth_address(point)
    evm_sig = bytes.fromhex(mpc.compact_to_eth(sig)[2:])
    recovered = Account._recover_hash(bytes.fromhex(q["payload_hash"]), signature=evm_sig)
    assert recovered.lower() == address


def test_the_address_depends_on_chain_caller_and_path():
    q = REQUESTS[0]
    base = mpc.payer_address(VECTORS["chain_id"], ROOT, q["caller"], q["path"])
    assert mpc.payer_address(VECTORS["chain_id"], ROOT, "agentgov", q["path"]) != base
    assert mpc.payer_address(VECTORS["chain_id"], ROOT, q["caller"], q["path"] + "x") != base
    assert mpc.payer_address("00" * 31 + "01", ROOT, q["caller"], q["path"]) != base   # a relaunched chain


def test_compact_to_eth_maps_the_k1_recover_header_to_v():
    rs = "11" * 32 + "22" * 32
    assert mpc.compact_to_eth("1f" + rs) == "0x" + rs + "1b"   # 31: compressed, recid 0
    assert mpc.compact_to_eth("20" + rs) == "0x" + rs + "1c"   # 32: compressed, recid 1
    assert mpc.compact_to_eth("1c" + rs) == "0x" + rs + "1c"   # 28: uncompressed, recid 1
    with pytest.raises(ValueError):
        mpc.compact_to_eth("23" + rs)                          # 35: not a k1_recover header
    with pytest.raises(ValueError):
        mpc.compact_to_eth("1f" + rs[:-2])


def test_compact_to_eth_turns_a_high_s_signature_into_its_low_s_twin():
    q = VECTORS["requests"][0]
    low = bytes.fromhex(q["signature"])
    s = int.from_bytes(low[33:65], "big")
    assert s <= mpc.N // 2                                # the committee's answers are low-S
    hdr = low[0] - 27                                     # bit 2: compressed key; bits 0-1: recovery id
    high = bytes([27 + (hdr & 4) + ((hdr & 3) ^ 1)]) + low[1:33] + (mpc.N - s).to_bytes(32, "big")
    assert mpc.compact_to_eth(high) == mpc.compact_to_eth(low)
    evm = bytes.fromhex(mpc.compact_to_eth(high)[2:])
    assert int.from_bytes(evm[32:64], "big") <= mpc.N // 2 and evm[64] in (27, 28)


def test_a_signature_by_another_key_does_not_verify():
    q = REQUESTS[0]
    other = mpc.derive_point(ROOT, mpc.epsilon_tweak(VECTORS["chain_id"], q["caller"], "other/0"))
    assert not mpc.verify(other, bytes.fromhex(q["payload_hash"]), bytes.fromhex(q["signature"]))
