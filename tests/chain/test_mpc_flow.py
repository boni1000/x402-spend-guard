"""agentgov's MPC signing flow on a live dev chain (tests/chain/devchain.sh).

Skipped unless AGENTGOV_CLEOS is set, e.g.
    AGENTGOV_SSH=myhost AGENTGOV_CLEOS="~/spring/bin/cleos -u http://127.0.0.1:18888 --wallet-url http://127.0.0.1:18900"
The requestsig digest is compared with eth_account's EIP-712 hash, so a digest that differs from
what an EVM wallet signs fails here, not on Base.
"""
import hashlib
import json
import random
import time

import pytest
from eth_account import Account
from eth_account.messages import encode_typed_data
from eth_utils import keccak

from devclient import CLEOS, ChainError, cleos
from spend_guard.gateway import ID_CLASH
from spend_guard.spring import Spring, name_to_u64

pytestmark = pytest.mark.skipif(not CLEOS, reason="set AGENTGOV_CLEOS to run against a dev chain")

CONTRACT, ADMIN, APPROVER, ATTESTER = "agentgov", "admin1", "approver1", "attester1"
NETWORK, USDC, TOKEN_NAME = "eip155:84532", "0x036CbD53842c5426634e7929541eC2318f3dCF7e", "USDC"
VENDOR = "0x1111111111111111111111111111111111111111"
PAYER = Account.from_key(keccak(b"agentgov devchain payer"))   # stands in for the MPC-derived key
SIG_TTL = 10
RELEASE_MARGIN = 120   # agentgov's release_margin_sec
# requestsig needs an MPC contract. An account without code takes the inline sign() and does
# nothing with it, which is all these tests need: they check what agentgov builds and records.
SINK = "mpcnode1"
DEV_KEY = "EOS6MRyAjQq8ud7hVNYcfnVPJqcVpscN5So8BhtHuGYqET5GDW5CV"   # devchain.sh's well-known key
AUTHORIZED, PENDING, APPROVED, SETTLED, FAILED, SIGNED = 1, 2, 3, 5, 6, 8


def push(action, data, actor):
    # -f: the same action twice within a second would otherwise be refused as a duplicate transaction,
    # before the contract sees it. It puts a nonce action first, so pick ours by name.
    out = json.loads(cleos("push", "action", CONTRACT, action, json.dumps(data), "-p", f"{actor}@active", "-j", "-f"))
    return next(t for t in out["processed"]["action_traces"] if t["act"]["name"] == action).get("return_value_data")


def refused(action, data, actor):
    with pytest.raises(ChainError) as e:
        push(action, data, actor)
    return str(e.value)


def rows(table, scope=CONTRACT, lower=None):
    args = ["get", "table", CONTRACT, scope, table, "-l", "1000"]
    if lower is not None:
        args += ["-L", lower, "-U", lower]
    return json.loads(cleos(*args))["rows"]


def payreq(i):
    return rows("payreqs", lower=i)[0]


def committed(agent):
    days = rows("spend", scope=agent)
    return max(days, key=lambda d: d["day"])["committed"] if days else 0


def authorize(agent, amount, vendor_id):
    res = push("authorize", [agent, vendor_id, amount, "00" * 32, random.getrandbits(63)], agent)
    return int(res["id"]), res["status"]   # ids above 2**32 come back as JSON strings


def vendor_id(network, pay_to):
    return next(v["id"] for v in rows("vendors") if v["network"] == network and v["pay_to"] == pay_to.lower())


@pytest.fixture(scope="module")
def chain():
    push("init", [ADMIN, 86400, 300, 300], CONTRACT)
    for agent in ("agent1", "agent2"):
        push("regagent", [agent, ADMIN, "00" * 32, agent], ADMIN)
        push("setpolicy", [agent, 1_000_000, 50_000_000, 500_000, APPROVER], ADMIN)
    for network in (NETWORK, "eip155:1"):
        try:
            push("addvendor", [network, VENDOR, "test vendor"], ADMIN)
        except ChainError as e:
            assert "already registered" in str(e)
    push("setevmnet", [NETWORK, USDC, TOKEN_NAME, "2"], ADMIN)
    push("setmpc", [SINK, 0, SIG_TTL, ATTESTER], ADMIN)
    push("setpayer", ["agent1", PAYER.address], ADMIN)
    return {"vendor": vendor_id(NETWORK, VENDOR), "mainnet_vendor": vendor_id("eip155:1", VENDOR)}


@pytest.fixture
def fresh_agent():
    """A new agent account with a policy but no payer address, so each run starts clean."""
    agent = "t" + "".join(random.choice("abcdefghijklmnopqrstuvwxyz12345") for _ in range(11))
    cleos("create", "account", "eosio", agent, DEV_KEY, DEV_KEY)
    push("regagent", [agent, ADMIN, "00" * 32, agent], ADMIN)
    push("setpolicy", [agent, 1_000_000, 50_000_000, 500_000, APPROVER], ADMIN)
    return agent


def expected_digest(value, valid_before, nonce):
    msg = encode_typed_data(full_message={
        "types": {
            "EIP712Domain": [{"name": "name", "type": "string"}, {"name": "version", "type": "string"},
                             {"name": "chainId", "type": "uint256"},
                             {"name": "verifyingContract", "type": "address"}],
            "TransferWithAuthorization": [
                {"name": "from", "type": "address"}, {"name": "to", "type": "address"},
                {"name": "value", "type": "uint256"}, {"name": "validAfter", "type": "uint256"},
                {"name": "validBefore", "type": "uint256"}, {"name": "nonce", "type": "bytes32"}],
        },
        "primaryType": "TransferWithAuthorization",
        "domain": {"name": TOKEN_NAME, "version": "2", "chainId": 84532, "verifyingContract": USDC},
        "message": {"from": PAYER.address, "to": VENDOR, "value": value, "validAfter": 0,
                    "validBefore": valid_before, "nonce": nonce},
    })
    return msg, keccak(b"\x19" + msg.version + msg.header + msg.body)


def test_request_ids_follow_blocks(chain):
    """Request ids are (block << 32) | the first 4 bytes of sha256(agent, nonce), with no read of the
    table's last row: two authorizations in one block get their own ids, and a later block always
    gives larger ones (so audit ranges keep their order)."""
    agents, nonces = ("agent1", "agent2"), [random.getrandbits(63) for _ in range(2)]
    acts = [{"account": CONTRACT, "name": "authorize", "authorization": [{"actor": a, "permission": "active"}],
             "data": {"agent": a, "vendor_id": chain["vendor"], "amount": 1_000, "params_hash": "00" * 32,
                      "nonce": n}} for a, n in zip(agents, nonces, strict=True)]
    out = json.loads(cleos("push", "transaction", json.dumps({"actions": acts}), "-j"))["processed"]
    block = out["block_num"]
    ids = [int(t["return_value_data"]["id"]) for t in out["action_traces"]]
    for agent, nonce, i in zip(agents, nonces, ids, strict=True):
        h = hashlib.sha256(name_to_u64(agent).to_bytes(8, "little") + nonce.to_bytes(8, "little")).digest()
        assert i == (block << 32) | int.from_bytes(h[:4], "big")
        assert int(payreq(i)["id"]) == i
    assert ids[0] != ids[1]
    time.sleep(1.5)   # 0.5 s blocks: the next authorization lands in a later block
    later, _ = authorize("agent1", 1_000, chain["vendor"])
    assert later >> 32 > block and later > max(ids)


def clashing_nonces(agent):
    """Two nonces whose sha256(agent, nonce) start with the same 4 bytes (about 80,000 tries)."""
    prefix, seen = name_to_u64(agent).to_bytes(8, "little"), {}
    while True:
        nonce = random.getrandbits(63)
        other = seen.setdefault(hashlib.sha256(prefix + nonce.to_bytes(8, "little")).digest()[:4], nonce)
        if other != nonce:
            return other, nonce


def test_clashing_request_ids_are_refused_only_within_one_block(chain):
    first, second = clashing_nonces("agent1")
    before = committed("agent1")
    acts = [{"account": CONTRACT, "name": "authorize", "authorization": [{"actor": "agent1", "permission": "active"}],
             "data": {"agent": "agent1", "vendor_id": chain["vendor"], "amount": 1_000, "params_hash": "00" * 32,
                      "nonce": n}} for n in (first, second)]
    # cleos push transaction exits 0 for a refused transaction too; the gateway reads the same field.
    out = json.loads(cleos("push", "transaction", json.dumps({"actions": acts}), "-j"))
    assert Spring._error_text(out, "").startswith(ID_CLASH)
    assert committed("agent1") == before        # refused as a whole: no budget reserved
    ids = []
    for nonce in (first, second):               # in two blocks the same nonces get two ids
        ids.append(int(push("authorize", ["agent1", chain["vendor"], 1_000, "00" * 32, nonce], "agent1")["id"]))
        time.sleep(1.5)
    assert ids[0] & 0xFFFFFFFF == ids[1] & 0xFFFFFFFF and ids[0] >> 32 < ids[1] >> 32


def test_requestsig_builds_what_an_evm_wallet_signs(chain):
    req_id, status = authorize("agent1", 10_000, chain["vendor"])
    assert status == AUTHORIZED
    res = push("requestsig", ["agent1", req_id], "agent1")
    nonce = keccak(b"x402-spend-guard/eip3009-nonce/v1" + name_to_u64(CONTRACT).to_bytes(8, "big") +
                   req_id.to_bytes(8, "big"))
    assert res["nonce"] == nonce.hex()
    msg, digest = expected_digest(10_000, res["valid_before"], nonce)
    assert res["digest"] == digest.hex()
    # A signature by the payer's key over this digest is what USDC accepts.
    assert Account.recover_message(msg, signature=Account.sign_message(msg, PAYER.key).signature) == PAYER.address
    s = rows("sigreqs", lower=req_id)[0]
    assert (s["network"], s["payer"], s["pay_to"], s["value"]) == (NETWORK, PAYER.address.lower(), VENDOR, 10_000)
    assert (s["digest"], s["valid_before"]) == (res["digest"], res["valid_before"])
    # Room for the MPC answer is paid now (by the agent), so the callback changes no RAM.
    assert (s["mpc_status"], s["signature"]) == (0, "00" * 65)
    assert payreq(req_id)["status"] == SIGNED


def test_signed_request_keeps_its_budget_until_the_attester_reports_it_unused(chain):
    before = committed("agent1")
    req_id, _ = authorize("agent1", 20_000, chain["vendor"])
    res = push("requestsig", ["agent1", req_id], "agent1")
    assert committed("agent1") == before + 20_000
    assert "cannot be failed" in refused("fail", ["agent1", req_id, "gave up"], "agent1")
    assert "cannot expire" in refused("expire", [req_id], "agent1")
    assert "not authorized for payment" in refused("requestsig", ["agent1", req_id], "agent1")
    assert "not the attester" in refused("sigunused", ["agent1", req_id], "agent1")
    assert "may still be executed" in refused("sigunused", [ATTESTER, req_id], ATTESTER)
    time.sleep(max(0, res["valid_before"] - time.time()) + 2)
    # Past validBefore, but within the margin for Base's clock: still refused.
    assert "may still be executed" in refused("sigunused", [ATTESTER, req_id], ATTESTER)
    time.sleep(max(0, res["valid_before"] + RELEASE_MARGIN - time.time()) + 2)
    push("sigunused", [ATTESTER, req_id], ATTESTER)
    assert payreq(req_id)["status"] == FAILED
    assert committed("agent1") == before


def test_signed_request_can_be_settled(chain):
    req_id, _ = authorize("agent1", 30_000, chain["vendor"])
    push("requestsig", ["agent1", req_id], "agent1")
    push("settle", ["agent1", req_id, NETWORK, "0x" + random.randbytes(32).hex()], "agent1")
    assert payreq(req_id)["status"] == SETTLED
    assert "not signed" in refused("sigunused", [ATTESTER, req_id], ATTESTER)


def test_pending_request_is_signed_only_after_approval(chain):
    req_id, status = authorize("agent1", 600_000, chain["vendor"])
    assert status == PENDING
    assert "not authorized for payment" in refused("requestsig", ["agent1", req_id], "agent1")
    push("approve", [APPROVER, req_id], APPROVER)
    push("requestsig", ["agent1", req_id], "agent1")
    assert payreq(req_id)["status"] == SIGNED


def test_requestsig_refusals(chain, fresh_agent):
    agent = fresh_agent
    req_id, _ = authorize(agent, 1_000, chain["vendor"])
    assert "not your request" in refused("requestsig", ["agent1", req_id], "agent1")
    assert "no payer address" in refused("requestsig", [agent, req_id], agent)
    push("setpayer", [agent, PAYER.address], ADMIN)
    push("revoke", [agent, "test"], ADMIN)
    try:
        assert "revoked" in refused("requestsig", [agent, req_id], agent)
    finally:
        push("reinstate", [agent], ADMIN)
    push("rmvendor", [chain["vendor"]], ADMIN)
    try:
        assert "not whitelisted" in refused("requestsig", [agent, req_id], agent)
    finally:
        push("addvendor", [NETWORK, VENDOR, "test vendor"], ADMIN)
    other, _ = authorize(agent, 1_000, chain["mainnet_vendor"])
    assert "network not configured" in refused("requestsig", [agent, other], agent)
    push("requestsig", [agent, req_id], agent)
    count = [r for r in rows("sigcount") if r["agent"] == agent]
    assert len(count) == 1 and count[0]["count"] == 1   # refused requests are not counted


def test_requestsig_needs_an_mpc_contract(chain):
    req_id, _ = authorize("agent1", 2_000, chain["vendor"])
    push("setmpc", ["", 0, SIG_TTL, ATTESTER], ADMIN)
    try:
        assert "MPC signing is not connected" in refused("requestsig", ["agent1", req_id], "agent1")
    finally:
        push("setmpc", [SINK, 0, SIG_TTL, ATTESTER], ADMIN)
    assert payreq(req_id)["status"] == AUTHORIZED   # nothing changed: it can still fail or expire
    push("fail", ["agent1", req_id, "test"], "agent1")


def test_configuration_checks(chain):
    assert "agent cannot be the attester" in refused("setmpc", ["", 0, SIG_TTL, "agent1"], ADMIN)
    assert "attester cannot be an agent" in refused("regagent", [ATTESTER, ADMIN, "00" * 32, "x"], ADMIN)
    assert "not an EVM network" in refused("setevmnet", ["base-sepolia", USDC, "USDC", "2"], ADMIN)
    assert "invalid EVM address" in refused("setpayer", ["agent1", "0x1234"], ADMIN)
    assert "authority" in refused("setpayer", ["agent1", PAYER.address], "agent1").lower()


def test_without_mpc_the_old_flow_is_unchanged(chain):
    before = committed("agent1")
    req_id, _ = authorize("agent1", 5_000, chain["vendor"])
    push("fail", ["agent1", req_id, "vendor down"], "agent1")
    assert payreq(req_id)["status"] == FAILED
    assert committed("agent1") == before
