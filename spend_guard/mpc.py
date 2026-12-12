"""MPC signing through Alcor's `mpc.signer` (eosrio antelope-rust, contracts/mpc-signer, v0.1.0).

The flow, all on chain:

1. agentgov::requestsig builds the EIP-3009 authorization and sends, inline,
   `mpc.signer::sign(agentgov, domain_id, path=<agent>, digest, agentgov, "mpcsigned")`.
2. The MPC committee signs once that block is final and calls `mpc.signer::respond`. mpc.signer
   checks the signature on chain against `root_pubkey + tweak*G` and calls `agentgov::mpcsigned`
   inline (Mode 1 callback).
3. agentgov::mpcsigned keeps the signature in its own `sigreqs` row and records whether it recovers
   to the agent's payer address. The gateway reads it there (`AgentgovSignatures`).

The payer address of (contract, path) is public and computable by anyone:

    tweak   = SHA3-256("antelope-mpc v0.1.0 epsilon derivation:" || hex(chain_id) || ":" || contract || ":" || path)
    derived = root_pubkey + (tweak mod n) * G
    address = keccak256(uncompressed(derived)[1:])[-20:]

with `chain_id` from mpc.signer's `config` table (the chain mpc.signer was initialised for) and
`root_pubkey` from its `domains` table. Note that a new prefix version or a new chain id (a testnet
relaunch) gives a new address: funds held at the old one are then out of reach.
"""
import asyncio
import hashlib
import time

EPSILON_PREFIX = b"antelope-mpc v0.1.0 epsilon derivation:"

# secp256k1
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def _add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0] and (a[1] + b[1]) % P == 0:
        return None
    if a == b:
        lam = 3 * a[0] * a[0] * pow(2 * a[1], -1, P) % P
    else:
        lam = (b[1] - a[1]) * pow(b[0] - a[0], -1, P) % P
    x = (lam * lam - a[0] - b[0]) % P
    return x, (lam * (a[0] - x) - a[1]) % P


def _mul(k, point):
    result = None
    while k:
        if k & 1:
            result = _add(result, point)
        point = _add(point, point)
        k >>= 1
    return result


def decompress(pub: bytes):
    """A 33-byte compressed SEC1 key as an (x, y) point."""
    if len(pub) != 33 or pub[0] not in (2, 3):
        raise ValueError("expected a 33-byte compressed secp256k1 key")
    x = int.from_bytes(pub[1:], "big")
    if not 0 < x < P:
        raise ValueError("x out of range")
    y = pow((x * x * x + 7) % P, (P + 1) // 4, P)
    if (y * y - (x * x * x + 7)) % P:
        raise ValueError("not a point on secp256k1")
    if y & 1 != pub[0] & 1:
        y = P - y
    return x, y


def compress(point) -> bytes:
    return bytes([2 + (point[1] & 1)]) + point[0].to_bytes(32, "big")


def uncompressed(point) -> bytes:
    return b"\x04" + point[0].to_bytes(32, "big") + point[1].to_bytes(32, "big")


def epsilon_tweak(chain_id: str, caller: str, path: str) -> bytes:
    """mpc.signer's tweak for (caller, path) on the chain it was initialised for (hex chain id)."""
    return hashlib.sha3_256(EPSILON_PREFIX + chain_id.lower().encode() + b":" + caller.encode()
                            + b":" + path.encode()).digest()


def derive_point(root_pubkey: bytes, tweak: bytes):
    """root + (tweak mod n) * G, as mpc.signer checks it in respond()."""
    point = _add(decompress(root_pubkey), _mul(int.from_bytes(tweak, "big") % N, G))
    if point is None:
        raise ValueError("derived key is the point at infinity")
    return point


def eth_address(point) -> str:
    from eth_utils import keccak
    return "0x" + keccak(uncompressed(point)[1:])[-20:].hex()


def payer_address(chain_id: str, root_pubkey: bytes, caller: str, path: str) -> str:
    """The EVM address the MPC committee signs for, for (caller, path)."""
    return eth_address(derive_point(root_pubkey, epsilon_tweak(chain_id, caller, path)))


def compact_to_eth(sig) -> str:
    """mpc.signer's 65-byte compact signature (header 27..34, r, s) as an EVM signature r || s || v.

    The header is what Antelope's k1_recover reads: recid = (header - 27) & 3 (31..34 marks a
    compressed key). EVM wants v = 27 + recid after r and s."""
    sig = bytes.fromhex(sig.removeprefix("0x")) if isinstance(sig, str) else bytes(sig)
    if len(sig) != 65 or not 27 <= sig[0] < 35:
        raise ValueError("expected a 65-byte compact secp256k1 signature")
    recid, s = (sig[0] - 27) & 3, int.from_bytes(sig[33:65], "big")
    # USDC (FiatToken's ECRecover) refuses s > n/2. mpc.signer v0.1.0 only accepts low-S answers,
    # but (r, n - s) with the other recovery id is the same signature, so normalize rather than rely on it.
    if s > N // 2:
        s, recid = N - s, recid ^ 1
    return "0x" + sig[1:33].hex() + s.to_bytes(32, "big").hex() + f"{27 + recid:02x}"


def verify(point, digest: bytes, sig: bytes) -> bool:
    """ECDSA check of a compact signature against a public key point, including its recovery id."""
    r, s = int.from_bytes(sig[1:33], "big"), int.from_bytes(sig[33:65], "big")
    if not (0 < r < N and 0 < s < N):
        return False
    z, w = int.from_bytes(digest, "big"), pow(s, -1, N)
    R = _add(_mul(z * w % N, G), _mul(r * w % N, point))
    return R is not None and R[0] % N == r and (R[1] & 1) == ((sig[0] - 27) & 1)


# Delivery states of a sigreqs row (agentgov::mpcsigned sets them).
MPC_REQUESTED, MPC_SIGNED, MPC_WRONG_KEY = 0, 1, 2


class AgentgovSignatures:
    """Where PAYER_MODE=mpc gets its signatures: agentgov's own `sigreqs` row, which
    agentgov::mpcsigned fills when mpc.signer delivers the committee's signature."""

    def __init__(self, chain, poll=0.5):
        """chain: a table reader on the agentgov contract (spend_guard.spring.Spring or alike)."""
        self.chain, self.poll = chain, poll

    def _row(self, request_id):
        rows = self.chain.table("sigreqs", lower=str(request_id), upper=str(request_id), limit=1)
        return rows[0] if rows and int(rows[0]["id"]) == int(request_id) else None

    async def wait(self, request_id, digest, timeout):
        deadline = time.monotonic() + timeout
        while True:
            row = await asyncio.to_thread(self._row, request_id)
            if row and row["digest"] != digest:
                raise RuntimeError(f"sigreqs row {request_id} is for another digest")
            if row and int(row["mpc_status"]) == MPC_SIGNED:
                return compact_to_eth(row["signature"])
            if row and int(row["mpc_status"]) == MPC_WRONG_KEY:
                raise RuntimeError(f"request {request_id}: the MPC signature is not from the payer address; "
                                   "check setpayer against mpc.signer's derived address")
            if time.monotonic() > deadline:
                raise TimeoutError(f"no MPC signature for request {request_id} after {timeout:.0f} s")
            await asyncio.sleep(self.poll)
