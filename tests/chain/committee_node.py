"""Stand-in for Alcor's MPC committee on the dev chain, answering through the real mpc.signer contract
(the same wasm as on the Alcor testnet, see fetch_mpc_signer.py).

The real committee holds shares of the root key and signs once the request's block is final; this
stand-in holds the whole root key (derived from a fixed test secret) and does the same: for every
pending request whose block is irreversible it derives the child key root + tweak, signs the payload
hash and calls mpc.signer::respond, which checks the signature on chain and calls back the requester.

    python tests/chain/committee_node.py setup                  # init mpc.signer, domain 0, member
    python tests/chain/committee_node.py address agentgov agent1   # payer address of (caller, path)
    python tests/chain/committee_node.py                        # answer requests until stopped
(uses AGENTGOV_CLEOS / AGENTGOV_SSH, see devclient.py)
"""
import sys
import threading
import time

from eth_keys import keys
from eth_utils import keccak

from devclient import DevClient
from spend_guard import mpc as kdf

MPC = "mpcsigner"      # mpc.signer on Alcor; any name works, the contract uses its own
MEMBER = "mpcnode1"
DOMAIN = 0
SECRET = b"stand-in-mpc-committee/v1/not-a-secret"


class StandInCommittee:
    def __init__(self, contract=MPC, member=MEMBER, secret=SECRET):
        self.chain = DevClient(contract)
        self._low = 0   # every request below this id is answered (or not ours to answer)
        self.contract, self.member = contract, member
        self.root_priv = int.from_bytes(keccak(secret), "big") % kdf.N
        self.root_pub = kdf.compress(kdf._mul(self.root_priv, kdf.G))

    def setup(self, min_timeout_blocks=20):
        """init (needs the contract account), adddomain 0 and one active member (its admin)."""
        chain_id = self.chain.info()["chain_id"]
        res = self.chain.push("init", [self.contract, chain_id, min_timeout_blocks], self.contract)
        assert res["ok"] or "already initialized" in res["error"], res
        domains = {d["domain_id"] for d in self.chain.table("domains", limit=100)}
        if DOMAIN not in domains:
            res = self.chain.push("adddomain", [DOMAIN, 0, 0, 1, self.root_pub.hex()], self.contract)
            assert res["ok"], res
        res = self.chain.push("setmember", [self.member, "00" * 32, True], self.contract)
        assert res["ok"], res

    def chain_id(self):
        return self.chain.table("config", limit=1)[0]["chain_id"]

    def address(self, caller, path):
        """The payer address of (caller, path), from the contract's own config and domain."""
        root = bytes.fromhex(next(d for d in self.chain.table("domains", limit=100)
                                  if d["domain_id"] == DOMAIN)["root_pubkey"])
        return kdf.payer_address(self.chain_id(), root, caller, path)

    def child_key(self, tweak_hex, priv=None):
        return ((priv or self.root_priv) + int(tweak_hex, 16) % kdf.N) % kdf.N

    @staticmethod
    def sign(child_priv, digest_hex):
        """Low-S ECDSA (RFC 6979) in mpc.signer's compact form: header 31 + recid, r, s."""
        sig = keys.PrivateKey(child_priv.to_bytes(32, "big")).sign_msg_hash(bytes.fromhex(digest_hex))
        return bytes([31 + sig.v]) + sig.r.to_bytes(32, "big") + sig.s.to_bytes(32, "big")

    def answer(self, q, priv=None):
        child = self.child_key(q["tweak"], priv)
        derived = kdf.compress(kdf._mul(child, kdf.G))
        return self.chain.push("respond", [self.member, q["request_id"], derived.hex(),
                                           self.sign(child, q["payload_hash"]).hex()], self.member)

    def _pending(self, page=500):
        """Pending requests (status 0), paging through the requests table from the lowest id that
        may still be pending, so that a long-lived chain with thousands of answered rows still works."""
        rows, lower = [], self._low
        while True:
            got = self.chain.table("requests", lower=lower, limit=page)
            rows += got
            if len(got) < page:
                break
            lower = int(got[-1]["request_id"]) + 1
        pending = [q for q in rows if int(q["status"]) == 0]
        if pending:
            self._low = int(pending[0]["request_id"])
        elif rows:
            self._low = int(rows[-1]["request_id"]) + 1
        return pending

    def step(self):
        """Answers every pending request whose block is irreversible, once. Returns the ids answered."""
        lib = self.chain.info()["last_irreversible_block_num"]
        answered = []
        for q in self._pending():
            if int(q["created_block"]) > lib:
                continue
            if self.answer(q)["ok"]:
                answered.append(int(q["request_id"]))
        return answered

    def run(self, stop: threading.Event, poll=0.3):
        while not stop.is_set():
            self.step()
            time.sleep(poll)


if __name__ == "__main__":
    node = StandInCommittee()
    if sys.argv[1:2] == ["setup"]:
        node.setup()
        print("root", node.root_pub.hex())
    elif sys.argv[1:2] == ["address"]:
        print(node.address(sys.argv[2], sys.argv[3]))
    else:
        node.run(threading.Event())
