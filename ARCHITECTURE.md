# KosovaTrace: architecture, economics and security

## Run and deploy
- **Demo app:** `kosovatrace.html`. The chain is simulated, but the SHA-256 integrity check is real (Web Crypto, canonical JSON with sorted keys).
- **Contract:** `npm i @openzeppelin/contracts` (v5), compile with solc 0.8.20 or newer, then deploy to Polygon Amoy (or an L2 testnet) with `admin` (a multisig) and the address of an OpenZeppelin `ERC2771Forwarder`. Grant roles with `registerProducer` and `registerCertifier`.
- **Going live with the app:** replace `mk()` and `cosign()` with calls through the relayer (OpenZeppelin Defender, Gelato or Biconomy). Companies sign a request, and the relayer pays the gas.

## 1. Consensus edge cases
- **Finality:** a passport has three states: *pending* (tx seen), *confirmed* (N confirmations) and *finalized* (chain-finalized block; on a rollup, also posted to L1). The QR page shows the state, and customs-grade checks accept only *finalized*.
- **Reorgs:** the indexer stores `txHash`, `blockHash` and `blockNumber`. If a block hash changes or a tx disappears, the job resubmits. This is safe because `createPassport` reverts on duplicates, so retries are idempotent.
- **RPC downtime:** use 2 or more RPC providers with quorum reads, retries with backoff, and a persistent relayer queue. If every RPC fails, the verify page shows "last verified at …" from cache. Anyone can still verify independently with their own RPC, because the contract is public.
- **Off-chain and IPFS sync:** write order is 1) pin to IPFS (two pinning services), 2) anchor the hash, 3) mark active only after finalization. A reconciler flags "anchored but unpinned" and "pinned but never anchored". Verification recomputes the hash from the content behind the CID and fails closed on any mismatch. Records carry a random salt so low-entropy fields cannot be brute-forced from the public hash.

## 2. Networking and Sybil resistance
- **Producers:** KYB onboarding (business registration number and tax ID checked against the registry, plus a signed onboarding contract). The admin multisig then grants `PRODUCER_ROLE`. Without the role, `createPassport` reverts.
- **Certifiers:** only institutions on an accredited list (reviewed against the accreditation body) get `CERTIFIER_ROLE`. Signatures are verified on-chain by recovering the signer, so a spoofed certifier cannot attach a badge.
- **Spam and spoofing:** the relayer pre-checks roles and enforces per-plan quotas and rate limits. Keys are namespaced by issuer, so no one can squat another company's Batch ID. Certifications per passport are capped at 16. Compromised keys are removed with `removeIssuer`, and affected passports are revoked.
- **Key custody:** SMEs use passkey or embedded wallets (account abstraction), so there are no seed phrases to lose.

## 3. Tokenomics: no token
- **Revenue is fiat:** a monthly subscription plus a micro-fee per passport, in EUR. Costs are L2 gas, IPFS pinning and relayer operations.
- **Gas abstraction:** a treasury wallet funds the ERC-2771 relayer or paymaster and is topped up from subscription revenue. Each plan has a gas budget. Hashes can also be batched into one Merkle root per interval to cut gas further.
- **Why no speculative token:** exporters price in EUR and need stable costs. A token adds MiCA and securities exposure, price volatility and speculative incentives, and nothing in a permissioned-issuer model needs it. Trust comes from the role registry and public verifiability.

## 4. Security audit plan
- **Attack surfaces:** admin key compromise (use a multisig plus timelock); forwarder trust (use the audited OpenZeppelin forwarder, and never trust a forwarder you do not control); signature replay (the digest binds chain, contract, passport key and hash); batch-ID squatting (issuer-namespaced keys); DoS (bounded arrays, no loops over user data); relayer abuse (quotas and role pre-checks).
- **Upgradeability vs immutability:** the registry stores only hashes, so we recommend **immutable** contracts. If logic must change, deploy a new version and have the app read both. An upgradeable proxy (UUPS) would need a multisig plus timelock, storage gaps and upgrade tests, and it weakens the "nobody can rewrite history" story.
- **Pre-mainnet checklist:**
  1. Unit tests for every role boundary and revert path (Hardhat or Foundry).
  2. Fuzz and invariant tests, for example "a hash never changes once set" and "a revoked passport can never be certified".
  3. Static analysis (Slither, Aderyn, Mythril) with all findings triaged.
  4. Formal verification of the key invariants (Certora or Halmos).
  5. Testnet soak with real onboarding flows.
  6. An independent third-party audit, with a published report and fixes re-reviewed.
  7. Multisig deployment, monitoring and alerts (Defender or Forta), a bug bounty, and an incident runbook.
- **Until step 6 is complete, the contract is for testnet demonstration only.**
