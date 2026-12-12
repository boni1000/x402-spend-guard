"""Prints the EVM payer address Alcor's mpc.signer derives for (caller, path): the address to give
agentgov::setpayer for an agent (caller = the agentgov account, path = the agent's name).

    python -m spend_guard.mpc_address --url https://api.acc.alcor.exchange agentgov agent1

It reads chain_id and the domain's root key from the mpc.signer tables, so it needs no key and no
trust beyond the chain API it reads.
"""
import argparse

from .mpc import payer_address
from .spring import Spring


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("caller", help="the account that calls mpc.signer::sign (the agentgov contract)")
    ap.add_argument("path", help="the derivation path (agentgov uses the agent's account name)")
    ap.add_argument("--url", default="https://api.acc.alcor.exchange", help="chain API")
    ap.add_argument("--mpc", default="mpc.signer", help="the MPC contract account")
    ap.add_argument("--domain", type=int, default=0, help="secp256k1 signing domain")
    a = ap.parse_args()
    chain = Spring(a.url, a.mpc)
    cfg = chain.table("config", limit=1)[0]
    dom = next((d for d in chain.table("domains", limit=100) if int(d["domain_id"]) == a.domain), None)
    if dom is None or int(dom["curve"]) != 0 or int(dom["purpose"]) != 0:
        raise SystemExit(f"{a.mpc} has no secp256k1 signing domain {a.domain}")
    print(payer_address(cfg["chain_id"], bytes.fromhex(dom["root_pubkey"]), a.caller, a.path))


if __name__ == "__main__":
    main()
