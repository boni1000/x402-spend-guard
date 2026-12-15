# Changelog

## Unreleased

### Changed
- **Payment request ids no longer come from `available_primary_key()`.** `authorize` now makes the
  id as `(block number << 32) | the first 4 bytes of sha256(agent, nonce)`. Taking the next id read
  the last row of the one global `payreqs` table, so any two authorizations in the same block
  depended on each other; with the new id they share no row, which matters for chains that execute
  transactions in parallel. Requests of a later block still get larger ids, so audit ranges and
  incremental audits work as before, also across the upgrade (old sequential ids stay below every
  new one). Two requests can clash only within one block (about n²/2³³ for n requests in it);
  `authorize` refuses that with "request id clash in this block: retry with another nonce", and the
  gateway then tries again with a new nonce, up to 3 times (no other refusal is retried). Needs
  the `GET_BLOCK_NUM` protocol feature (active on Alcor). The ABI is unchanged. Ids are now above
  2³², which Spring's JSON API returns as strings: the gateway's row helpers convert them to ints,
  and the auditor keeps hashing rows exactly as the chain returns them.

### Added
- **MPC mode (experimental): no payer key on the gateway.** With `PAYER_MODE=mpc`, agentgov's new
  `requestsig` builds the EIP-3009 authorization of an authorized request from its own tables
  (payer, whitelisted vendor, amount, validity, a nonce per request) and asks an MPC signing
  contract to sign it; the gateway only checks the result and sends it to the vendor. A signed
  request keeps its budget: only a separate attester can release it, after its `validBefore`.
  The auditor's new check C compares every signed authorization with USDC's `authorizationState`.
  Existing deployments are unaffected: the new settings live in new tables. See SECURITY.md
  before using it.
- **The MPC contract is Alcor's `mpc.signer`** (eosrio antelope-rust `contracts/mpc-signer`,
  v0.1.0), live on the Alcor testnet, instead of the mock of its announced interface.
  `requestsig` calls `sign(agentgov, domain, path = agent, digest, agentgov, mpcsigned)` inline;
  once the block is final the committee answers, `mpc.signer` checks the signature against
  `root + tweak*G` and calls agentgov's new `mpcsigned`, which keeps it in `sigreqs` only for
  agentgov's own requests and only if it recovers to the agent's payer address (otherwise it is
  marked `MPC_WRONG_KEY` and never used). The gateway reads it there and converts it to the EVM
  form. `setmpc` takes the domain id. `python -m spend_guard.mpc_address` prints the payer
  address to register with `setpayer`. Cost per signature on a dev chain: 538 bytes of RAM for
  the agent (its `sigreqs` row, with room for the answer, so the answer adds none). The
  `mpc.signer` request (about 350 bytes, billed to agentgov) is freed again by `mpcsigned` with
  `cancelreq` once the answer is kept, so agentgov pays nothing per signature.
  Tested against three real answers of Alcor's committee (`tests/test_mpc_kdf.py`) and end to end
  on a throwaway Spring dev chain running the exact `mpc.signer` code of the Alcor testnet
  (fetched and hash-checked by `tests/chain/fetch_mpc_signer.py`) with a stand-in committee
  (`tests/chain/committee_node.py`; `tests/chain` is skipped in CI). `devchain.sh` takes other
  ports, to run a second dev chain.

### Added
- **The example vendor can run its own facilitator** (`FACILITATOR_KEY_FILE`, in-process, with the x402
  package's `x402Facilitator` and `FacilitatorWeb3Signer`), or use another one (`FACILITATOR_URL`). On
  12 Dec 2026 the public x402.org testnet facilitator's gas wallet ran dry, so a correctly signed
  payment was refused with `invalid_exact_evm_transaction_failed`. The facilitator's own `verify`
  accepted it, and its `settle` failed with "gas required exceeds allowance".

### Fixed (independent code review of the MPC mode, before any release)
- **A signed request could keep its budget for good.** `requestsig` turned a request SIGNED even
  with no MPC contract set, so nothing was signed and nothing could release it. It now refuses
  until `setmpc` has set an MPC contract.
- **The attester could release a budget that could still be spent.** USDC checks `validBefore`
  against Base's block time, which can trail Alcor's clock. `sigunused` now waits until
  `validBefore` + 120 s.
- **An agent could become the attester.** `setmpc` refused an agent as attester, but `regagent`
  did not refuse the attester as an agent. Both directions are checked now.
- **Agents could use up agentgov's RAM.** Every signature request leaves a row of about 350 bytes
  in `mpc.signer`, billed to agentgov, and agentgov never freed it; only amounts were limited.
  `mpcsigned` now frees each answered request with `mpc.signer`'s `cancelreq` right after keeping
  the signature, so the RAM comes back. `requestsig` also allows at most 100 signature requests
  per agent and budget day (new table `sigcount`, one row per agent, paid by the agent), which
  bounds the rows still waiting for an answer.
- **`mpcsigned` could block the committee.** When the MPC settings changed while a request was
  pending, the callback failed and with it the committee's `respond`. It now ignores callbacks of a
  contract that is not (or no longer) the MPC contract. A top-level call is still refused.
- **Auditor:**
  - In incremental mode, check C now looks again at signed requests of earlier audits that are
    still SIGNED or changed since, so a false release by the attester is no longer missed.
  - Check B scans every payer address that was ever signed for, not only the current ones.
  - An executed authorization is reported as unrecorded only 10 minutes after its `validBefore`,
    when the gateway has had time to settle it.
- **Gateway:**
  - `PAYER_MODE` must be `key` or `mpc`, and key mode refuses to start without
    `PAYER_PRIVATE_KEY`.
  - The reconciler no longer records an executed authorization as unused when its receipt check
    fails; it marks it `payment_unknown`. It starts its log scan near the request instead of at
    block 0, and asks `authorizationState` before calling an authorization unused.
  - A `requestsig` push without an answer from the node (a timeout) is treated as outcome
    unknown, not as "not sent".
- **Signatures and tools:**
  - High-S signatures are normalized to low-S for USDC. `mpc.signer` only accepts low-S, so this is
    a safety net.
  - `mpc_address` uses the caller's own MPC settings (`mpccfg`) unless `--mpc`/`--domain` are given.
  - `fetch_mpc_signer.py` checks the code hash by default (`--any` to skip).
- **Dev chain:**
  - `devchain.sh` gives a second chain its own directory, so it never deletes the first.
  - The stand-in committee pages through `mpc.signer`'s requests past 1000 rows.
- **Upgrading:** only from the `mpc-signing` branch's earlier test layout. There the MPC tables
  (`mpccfg`, `sigreqs`) changed, so wipe them first. `sigcount` is a new table; no other table
  changed.

## 0.1.2 — 2026-12-10

### Fixed
- **`scripts/setup_agent.sh` failed on public API endpoints.** It sent each step right after the
  previous one, and a load-balanced endpoint could check the next step on a node that had not yet
  applied the last transaction ("Permission Query Exception" when linking the `gw` permission). Each
  step now waits until the previous one is visible. Found while deploying on Jungle4.
- **A paid purchase could be reported to the agent as an error.** After paying, the gateway waits
  to see its `settle` transaction in a block. One failed read during that wait (a timeout, a rate
  limit, or a node that did not have the block yet) raised an exception: the agent got "Error
  executing tool" although it had paid, and the journal stayed at `paying`. Failed reads are now
  retried until the deadline, and a settlement counts as recorded only once it is seen in a block;
  otherwise the request is left as `paid_not_recorded` and the reconciler finishes it. Found during
  a demo rehearsal on Jungle4; three regression tests cover it.

### Added
- **Demo video** (`docs/demo.mp4`, linked from the README): three minutes on the Jungle4 deployment.
- **Live demo on the public Jungle4 testnet** (contract `spendguard11`), with notes on deploying
  there: accounts and CPU through PowerUp, and the RAM the contract needs.

## 0.1.1 — 2026-10-13

### Fixed
- **Watcher crash after paying an approved request.** A watcher that had not served a direct
  purchase since it started failed right after the payment (timing data was not set up). The
  payment went through, but its settlement was left to the reconciler and the vendor's content was
  lost. Found in a live test; a regression test covers it.
- **Double payment of an approved request.** If two processes handled the same journal (e.g. the
  watcher and an MCP server), both could pay an approved request. A request is now claimed atomically
  in the journal before it is paid, and the MCP server no longer runs approvals and reconciliation by
  default (`SPEND_GUARD_BACKGROUND=1` enables them when no watcher runs).
- **Wallet password on the command line.** `keosd` is now unlocked with the password on standard
  input, so it no longer appears in the process list.
- **Reconciler.**
  - It looks for an interrupted payment by the authorization nonce of each attempt (exact).
    Matching by amount and payee is now only a fallback for older journals.
  - It no longer scans the public chain from block 0 when no payment was started.
  - It stops retrying a settlement that the contract refuses permanently. The request is marked
    `needs_attention` instead, unless the chain shows it was already recorded with the same transaction.
- Explorer links follow the configured network instead of an environment variable read at import.
- Request nonces include a random part, so two processes acting for one agent cannot collide.

### Added
- Tests for the atomic claim, concurrent watchers, and the reconciler. CI (ruff + pytest).
- Package metadata: project URLs, keywords and classifiers. `mcp` is pinned to 2.x.

## 0.1.0 — 2026-10-09

First release: `agentgov` contract, gateway, MCP server, watcher, keyless auditor with on-chain
attestations, example vendor and agent.
