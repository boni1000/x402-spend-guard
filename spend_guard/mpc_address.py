"""Prints the EVM payer address Alcor's mpc.signer derives for (caller, path): the address to give
agentgov::setpayer for an agent (caller = the agentgov account, path = the agent's name).

    python -m spend_guard.mpc_address --url https://api.acc.alcor.exchange agentgov agent1

It reads chain_id and the domain's root key from the mpc.signer tables, so it needs no key and no
trust beyond the chain API it reads. The MPC contract and domain are the caller's own (its mpccfg
table) unless --mpc/--domain are given; for a caller without mpccfg they default to mpc.signer, 0.
"""
import argparse
import sys

from .mpc import payer_address
from .spring import Spring


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("caller", help="the account that calls mpc.signer::sign (the agentgov contract)")
    ap.add_argument("path", help="the derivation path (agentgov uses the agent's account name)")
    ap.add_argument("--url", default="https://api.acc.alcor.exchange", help="chain API")
    ap.add_argument("--mpc", help="the MPC contract account (default: the caller's mpccfg, else mpc.signer)")
    ap.add_argument("--domain", type=int, help="secp256k1 signing domain (default: the caller's mpccfg, else 0)")
    a = ap.parse_args()
    mpc, domain = a.mpc, a.domain
    if mpc is None or domain is None:
        try:
            mc = Spring(a.url, a.caller).table("mpccfg", limit=1)
        except Exception:  # noqa: BLE001 - no agentgov (yet) on the caller: use the defaults
            mc = []
        if mc and mc[0]["mpc"]:
            mpc = mpc or mc[0]["mpc"]
            domain = int(mc[0]["domain_id"]) if domain is None else domain
        else:
            print(f"note: {a.caller} has no MPC settings (setmpc); assuming mpc.signer, domain 0", file=sys.stderr)
    mpc, domain = mpc or "mpc.signer", 0 if domain is None else domain
    chain = Spring(a.url, mpc)
    cfg = chain.table("config", limit=1)[0]
    dom = next((d for d in chain.table("domains", limit=100) if int(d["domain_id"]) == domain), None)
    if dom is None or int(dom["curve"]) != 0 or int(dom["purpose"]) != 0:
        raise SystemExit(f"{mpc} has no secp256k1 signing domain {domain}")
    print(payer_address(cfg["chain_id"], bytes.fromhex(dom["root_pubkey"]), a.caller, a.path))


if __name__ == "__main__":
    main()
