# Security

**This is a research prototype intended for testnets.** Do not use it with real funds.

## Reporting a vulnerability

Please report security issues privately to the maintainers through GitHub's
"Report a vulnerability" (Security tab) rather than in a public issue.

## What the design protects against, and what it does not

- **A misled, faulty or compromised agent** cannot exceed its limits, pay a vendor that is not
  whitelisted, bypass approval or keep paying after revocation: these are enforced by the contract.
- **The gateway's chain key** can only call `authorize`, `requestsig`, `settle`, `fail` and `expire`
  (protocol-level `linkauth`); it cannot move tokens, approve payments or change rules.
- **A compromised gateway machine** depends on who signs payments (`PAYER_MODE`):
  - `key` (default): the machine holds the payer wallet and can pay *around* the contract. The
    auditor's reverse check detects such payments afterwards; it does not prevent them. Keep only a
    small float in the payer wallet.
  - `mpc` (experimental): the machine holds no payer key. agentgov builds every authorization from
    its own tables, and the MPC network signs only what agentgov asks for, so the gateway can get a
    signature only for an authorized request, for the whitelisted vendor and amount. It cannot free
    the budget of a signed request either: `fail` and `expire` refuse it.
- **Contract upgrades**: put the contract account under a multi-signature authority whose keys are held
  by different people on different devices.

### MPC mode moves the trust

With `PAYER_MODE=mpc` the payer addresses belong to the MPC network's keys for (agentgov, agent).
Whatever can make that network sign for agentgov controls everything those addresses hold:

- **The agentgov account.** The MPC contract accepts a request with agentgov's authority, and that
  authority is met by agentgov's *account keys* as well as by its code. Whoever holds those keys can
  have anything signed for any agent, bypassing every limit. Set agentgov's `active` permission to
  `agentgov@eosio.code` plus a multi-signature authority, never a single key, and keep `owner` under a
  multi-signature authority too. Upgrading the contract code is the same power, so the same multi-signature applies.
- **The MPC network.** A threshold of its operators acting together can sign anything for any payer
  address. Their independence is what protects the funds. On Alcor's testnet (12 Dec 2026)
  `mpc.signer` lists four committee members, `mpc.alcor`, `mpc.eosrio1`, `mpc.eosrio2` and
  `mpc.eosusa`, and domain 0 has threshold 3. Keep only a float in the payer addresses.
- **The payer addresses can move.** Each is derived from `mpc.signer`'s chain id, the domain's root
  key, a versioned prefix ("antelope-mpc v0.1.0 …"), the agentgov account and the agent's name. eosrio
  keeps the prefix and the contract interface stable for v0.1.0, but a testnet relaunch brings a new
  chain id and a new committee root key, and so a new address for every agent. Move the funds first,
  then run `spend_guard.mpc_address` (it reads both from the chain) and `setpayer` again.
- **The callback.** `mpcsigned` has no authorization: `mpc.signer` sends it inline. agentgov accepts it
  only when the sender is the configured MPC contract (a callback from another contract, e.g. the
  previous one after `setmpc`, is ignored, so that contract's `respond` is never blocked) and the request was made by agentgov itself,
  because anyone can open an `mpc.signer` request that names agentgov as callback with one of its
  public digests. A delivered signature is used only if it recovers to the agent's payer address.
- **The attester** (`setmpc`) is the only account that can release the budget of a signed request,
  and only 120 s after its `validBefore` (USDC checks it against Base's block time, which can trail
  Alcor's clock). It can never be an agent: `setmpc` and `regagent` both refuse that. One that lies about an executed authorization lets the
  agent spend that amount again on the same day. Use an account that is not an agent and not run on
  the gateway machine. The auditor (check C) compares every release with USDC's
  `authorizationState` and reports such a lie; it detects it, it does not prevent it.
- **RAM.** Each signature request holds a row of about 350 bytes in `mpc.signer`, billed to
  agentgov, until the answer arrives; `mpcsigned` then frees it with `cancelreq`. A request that is
  never answered keeps its row until it is cancelled: agentgov's own key can call
  `mpc.signer::cancelreq(agentgov, id)` once `min_timeout_blocks` have passed. `requestsig` allows
  100 signature requests per agent and budget day, which bounds those rows. Watch agentgov's RAM
  if the MPC network stops answering.
- **Signatures are public** once the MPC network answers. Anyone can submit one to USDC before its
  `validBefore`, but it pays only the whitelisted vendor and only the authorized amount. The budget
  already counts it as spent. Keep `sig_ttl_sec` short (about 120 s; the facilitator needs at least
  6 s left, and signing takes a few seconds).

MPC mode is tested against three real answers of Alcor's committee and on a dev chain running the
exact `mpc.signer` code of the Alcor testnet with a stand-in committee, not yet through Alcor's
committee. `mpc.signer` is v0.1.0 and may still change.

See [docs/threat-model.md](docs/threat-model.md) for the full analysis.

## Handling keys

- Never commit `keys.env`, wallet files or password files (they are in `.gitignore`).
- The gateway signs through `keosd`; Antelope private keys never enter the Python process.
- The `keosd` wallet password is passed to `cleos` on standard input, never as an argument. Keep the
  password file readable only by the gateway's user (`chmod 600`).
- Generate keys on the machine that uses them; do not copy them between machines.
- In MPC mode there is no payer key: leave `PAYER_PRIVATE_KEY` unset.
