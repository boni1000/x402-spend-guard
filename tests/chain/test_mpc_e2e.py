"""The whole keyless path on the dev chain, through the real mpc.signer contract (the wasm that runs
on the Alcor testnet, deployed by devchain.sh from fetch_mpc_signer.py):

agentgov::requestsig -> inline mpc.signer::sign -> the stand-in committee signs once the block is
irreversible -> mpc.signer::respond checks it against root + tweak*G -> inline agentgov::mpcsigned
keeps it -> the gateway's MpcPayer reads it with AgentgovSignatures and builds the x402 payment.

Skipped unless AGENTGOV_CLEOS is set (see devclient.py). With AGENTGOV_FACILITATOR=1 the payment is
also checked by the x402.org facilitator (no money moves; the stand-in payer holds no USDC).
"""
import asyncio
import contextlib
import json
import os
import random
import threading
import time

import pytest
from x402.schemas import PaymentRequired, PaymentRequirements, ResourceInfo

from committee_node import MPC, StandInCommittee
from devclient import CLEOS, DevClient, cleos
from spend_guard.mpc import MPC_REQUESTED, MPC_SIGNED, MPC_WRONG_KEY, AgentgovSignatures
from spend_guard.payments import MpcPayer

pytestmark = pytest.mark.skipif(not CLEOS, reason="set AGENTGOV_CLEOS to run against a dev chain")

ADMIN, ATTESTER, APPROVER = "admin1", "attester1", "approver1"
NET, USDC = "eip155:84532", "0x036CbD53842c5426634e7929541eC2318f3dCF7e"
VENDOR = "0x2222222222222222222222222222222222222222"
DEV_KEY = "EOS6MRyAjQq8ud7hVNYcfnVPJqcVpscN5So8BhtHuGYqET5GDW5CV"


@pytest.fixture(scope="module")
def setup():
    node = StandInCommittee()
    node.setup()
    gov = DevClient("agentgov")
    assert gov.push("init", [ADMIN, 86400, 300, 300], "agentgov")["ok"]   # as test_mpc_flow: init only sets the config
    assert gov.push("setmpc", [MPC, 0, 120, ATTESTER], ADMIN)["ok"]
    assert gov.push("setevmnet", [NET, USDC, "USDC", "2"], ADMIN)["ok"]
    res = gov.push("addvendor", [NET, VENDOR, "e2e vendor"], ADMIN)
    assert res["ok"] or "already registered" in res["error"]
    vendor = next(v["id"] for v in gov.table("vendors", limit=1000) if v["pay_to"] == VENDOR.lower())
    return {"gov": gov, "node": node, "vendor": vendor}


@contextlib.contextmanager
def committee_answering(node):
    stop = threading.Event()
    thread = threading.Thread(target=node.run, args=(stop,), daemon=True)
    thread.start()
    try:
        yield
    finally:
        stop.set()
        thread.join(timeout=5)


def new_agent(setup, payer=None):
    """A fresh agent; its payer address is the one mpc.signer derives for (agentgov, agent) unless given."""
    agent = "e" + "".join(random.choice("abcdefghijklmnopqrstuvwxyz12345") for _ in range(11))
    cleos("create", "account", "eosio", agent, DEV_KEY, DEV_KEY)
    gov = setup["gov"]
    assert gov.push("regagent", [agent, ADMIN, "00" * 32, agent], ADMIN)["ok"]
    assert gov.push("setpolicy", [agent, 1_000_000, 50_000_000, 500_000, APPROVER], ADMIN)["ok"]
    address = payer or setup["node"].address("agentgov", agent)
    assert gov.push("setpayer", [agent, address], ADMIN)["ok"]
    return agent, address


def authorized(setup, agent, amount=10_000):
    res = setup["gov"].push("authorize", [agent, setup["vendor"], amount, "00" * 32, random.getrandbits(63)], agent)
    assert res["ok"], res
    return int(res["return"]["id"])   # ids above 2**32 come back as JSON strings


def requirement(amount):
    acc = PaymentRequirements(scheme="exact", network=NET, asset=USDC, amount=str(amount), pay_to=VENDOR,
                              max_timeout_seconds=300, extra={"name": "USDC", "version": "2"})
    return PaymentRequired(x402_version=2, accepts=[acc], resource=ResourceInfo(url="https://example.com/x")), acc


def ram(account):
    return json.loads(cleos("get", "account", account, "-j"))["ram_usage"]


def sigreq(setup, req_id):
    return setup["gov"].table("sigreqs", lower=req_id, upper=req_id)[0]


def answer_until(node, pred, timeout=20):
    deadline = time.monotonic() + timeout
    while not pred():
        assert time.monotonic() < deadline, "the committee did not answer in time"
        node.step()
        time.sleep(0.3)


def test_keyless_payment_signed_through_mpc_signer(setup):
    agent, address = new_agent(setup)
    gov = setup["gov"]
    req_id = authorized(setup, agent)
    payer = MpcPayer(gov, agent, "active", NET, AgentgovSignatures(gov), timeout=30)
    assert payer.address.lower() == address
    pr, acc = requirement(10_000)
    agentgov_ram = ram("agentgov")
    t0 = time.monotonic()
    with committee_answering(setup["node"]):
        payload = asyncio.run(payer._signed_payload(pr, acc, req_id))   # checks the signature against the payer
    took = time.monotonic() - t0
    auth = payload.payload["authorization"]
    assert (auth["from"].lower(), auth["to"], auth["value"]) == (address, VENDOR, "10000")

    s = sigreq(setup, req_id)
    assert s["mpc_status"] == MPC_SIGNED and int(s["mpc_id"]) > 0
    # mpcsigned kept the signature and freed mpc.signer's request row (cancelreq), so agentgov paid
    # nothing for this signature: the agent pays its sigreqs and sigcount rows.
    assert DevClient(MPC).table("requests", lower=s["mpc_id"], upper=s["mpc_id"], limit=1) == []
    assert ram("agentgov") == agentgov_ram
    print(f"\nrequestsig -> mpc.signer -> committee -> respond -> mpcsigned -> payload: {took:.1f} s")

    if os.environ.get("AGENTGOV_FACILITATOR"):
        from x402.http import FacilitatorConfig, HTTPFacilitatorClient
        facilitator = HTTPFacilitatorClient(FacilitatorConfig(url="https://x402.org/facilitator"))
        v = asyncio.run(facilitator.verify(payload, acc))
        assert v.invalid_reason == "invalid_exact_evm_insufficient_balance", v


def test_a_wrong_payer_address_is_recorded_not_used(setup):
    """setpayer with an address that is not the derived one: mpc.signer still delivers (its check is
    against the derived key), agentgov marks it MPC_WRONG_KEY and the gateway refuses to send it."""
    other, other_address = new_agent(setup)
    agent, _ = new_agent(setup, payer=other_address)
    gov = setup["gov"]
    req_id = authorized(setup, agent)
    payer = MpcPayer(gov, agent, "active", NET, AgentgovSignatures(gov), timeout=30)
    with committee_answering(setup["node"]), pytest.raises(RuntimeError, match="not from the payer address"):
        asyncio.run(payer._signed_payload(*requirement(10_000), req_id))
    assert sigreq(setup, req_id)["mpc_status"] == MPC_WRONG_KEY


def test_a_foreign_request_with_our_digest_cannot_spoil_ours(setup):
    """Anyone can open an mpc.signer request naming agentgov as callback, with one of agentgov's
    public digests. Its answer comes from the attacker's key; agentgov must ignore it."""
    agent, _ = new_agent(setup)
    attacker, _ = new_agent(setup)   # any account will do; this one exists already
    gov, node = setup["gov"], setup["node"]
    req_id = authorized(setup, agent)
    assert gov.push("requestsig", [agent, req_id], agent)["ok"]
    digest = sigreq(setup, req_id)["digest"]
    res = DevClient(MPC).push("sign", [attacker, 0, "x", digest, "agentgov", "mpcsigned"], attacker)
    assert res["ok"], res
    foreign = int(res["return"]["request_id"])
    answer_until(node, lambda: sigreq(setup, req_id)["mpc_status"] != MPC_REQUESTED
                 and any(int(q["status"]) == 1
                         for q in DevClient(MPC).table("requests", lower=foreign, upper=foreign, limit=1)))
    s = sigreq(setup, req_id)
    assert s["mpc_status"] == MPC_SIGNED and int(s["mpc_id"]) != foreign


def test_a_changed_mpc_setting_does_not_block_the_committee(setup):
    """setmpc to another contract while a request is pending: mpc.signer's respond() must still go
    through (agentgov ignores the callback instead of failing it), and the request stays unanswered."""
    agent, _ = new_agent(setup)
    gov, node = setup["gov"], setup["node"]
    req_id = authorized(setup, agent)
    res = gov.push("requestsig", [agent, req_id], agent)
    assert res["ok"], res
    sign = next(t for t in res["traces"] if t["act"]["account"] == MPC and t["act"]["name"] == "sign")
    mpc_req = int(sign["return_value_data"]["request_id"])
    assert gov.push("setmpc", ["mpcnode1", 0, 120, ATTESTER], ADMIN)["ok"]
    try:
        answer_until(node, lambda: int(DevClient(MPC).table("requests", lower=mpc_req, upper=mpc_req,
                                                             limit=1)[0]["status"]) == 1)
        assert sigreq(setup, req_id)["mpc_status"] == MPC_REQUESTED
    finally:
        assert gov.push("setmpc", [MPC, 0, 120, ATTESTER], ADMIN)["ok"]


def test_only_mpc_signer_can_deliver(setup):
    agent, _ = new_agent(setup)
    res = setup["gov"].push("mpcsigned", [1, "agentgov", "ab" * 32, "02" + "11" * 32, "1f" + "22" * 64], agent)
    assert not res["ok"] and "only the MPC contract delivers signatures" in res["error"]


def test_only_the_caller_can_open_its_requests(setup):
    agent, _ = new_agent(setup)
    res = DevClient(MPC).push("sign", ["agentgov", 0, agent, "cd" * 32, "agentgov", "mpcsigned"], agent)
    assert not res["ok"] and "missing authority of agentgov" in res["error"]


def test_agentgov_account_key_can_also_request_signatures(setup):
    """Documents the point made to Alcor: require_auth(caller) is met by agentgov's own account key
    as well as by its code, so on a mainnet agentgov@active must be eosio.code plus a multisig."""
    agent, _ = new_agent(setup)
    assert DevClient(MPC).push("sign", ["agentgov", 0, agent, "ef" * 32, "", ""], "agentgov")["ok"]
