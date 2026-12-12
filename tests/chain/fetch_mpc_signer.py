"""Copies Alcor's mpc.signer (wasm + JSON ABI) from a chain API into CONTRACT_DIR, so the dev chain
runs the exact contract the Alcor testnet runs. It refuses code with another hash than KNOWN (the
build these tests were written for) unless --expect names another hash or --any is given.

    python tests/chain/fetch_mpc_signer.py ~/agentgov-build --url https://api.acc.alcor.exchange

Writes mpcsigner.wasm and mpcsigner.abi, which devchain.sh deploys on account mpcsigner.
"""
import argparse
import base64
import hashlib
import json
import urllib.request
from pathlib import Path

# The build on the Alcor testnet when this was written (eosrio antelope-rust contracts/mpc-signer).
KNOWN = "0c37998a0d03208ddea30921b5c5e85b5d21ca0291dcea6882ed215f1b053e7a"


def post(url, path, body):
    req = urllib.request.Request(url.rstrip("/") + path, data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("contract_dir")
    ap.add_argument("--url", default="https://api.acc.alcor.exchange")
    ap.add_argument("--account", default="mpc.signer")
    ap.add_argument("--expect", default=KNOWN, help="the sha256 the wasm must have (default %s)" % KNOWN)
    ap.add_argument("--any", action="store_true", help="accept whatever code the account runs now")
    a = ap.parse_args()
    raw = post(a.url, "/v1/chain/get_raw_code_and_abi", {"account_name": a.account})
    wasm = base64.b64decode(raw["wasm"])
    digest = hashlib.sha256(wasm).hexdigest()
    if not a.any and digest != a.expect.lower():
        raise SystemExit(f"{a.account} code is {digest}, expected {a.expect} (use --any to take it anyway)")
    abi = post(a.url, "/v1/chain/get_abi", {"account_name": a.account})["abi"]
    out = Path(a.contract_dir).expanduser()
    out.mkdir(parents=True, exist_ok=True)
    (out / "mpcsigner.wasm").write_bytes(wasm)
    (out / "mpcsigner.abi").write_text(json.dumps(abi, indent=1))
    print(f"{a.account} from {a.url}: wasm {len(wasm)} bytes, sha256 {digest}"
          + ("" if digest == KNOWN else f" (differs from the build these tests were written for, {KNOWN[:16]}…)"))


if __name__ == "__main__":
    main()
