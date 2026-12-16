# AGENTS.md — How to Verify and Run BellVault

This file gives judges and automated reviewers exact, zero-secret commands to verify BellVault.

## Quick Verification (No Secrets, No Local Rust Required)

```bash
npm install
npm test
npm run verify:live
```

Expected outputs:
- `npm test`: All unit tests pass (ML-DSA-65 keygen/sign/verify, 1-bit tamper rejection, wrong-context rejection, deterministic 113-byte envelope & argument hashing, Protocol 30 `W...` muxed contract address encoding, and deployment evidence integrity).
- `npm run verify:live`: Queries live Stellar Testnet RPC (`https://soroban-testnet.stellar.org`) against contract `CCBVUK5UANPG43MPMI3YMKQIMFTEYAWF4MXBSN2MX6VPFZCR3S7GONYU` and prints `Protocol Version : 30`, `ML-DSA-65 PK Len : 1952 bytes`, `PQ Nonce : 3`, `Frozen (KillSw.) : true`, `Sub #101 Balance : 16 XLM`, `Sub #202 Balance : 10 XLM`.

## Local Dashboard

```bash
npm run web
```
Serves `web/` on `http://127.0.0.1:4173` (override port with `PORT=8080 npm run web`).

## Soroban Rust Contract Build & Tests

Requires Rust with `wasm32v1-none` target and Stellar CLI `30.0.1`:
```bash
cargo test
stellar contract build
```

## Full End-to-End Live Testnet Replay

To deploy a fresh BellVault instance and execute all 7 on-chain transactions + 4 guardrail rejections:
```bash
stellar keys generate my-deployer --network testnet --fund
CID=$(stellar contract deploy --wasm target/wasm32v1-none/release/bellvault.wasm --source my-deployer --network testnet)
BELLVAULT_CONTRACT_ID=$CID npm run demo:testnet
```
Environment variables:
- `BELLVAULT_CONTRACT_ID` (required for `demo:testnet`): Freshly deployed contract address (`C...`).
- `STELLAR_RPC_URL` (optional): Defaults to `https://soroban-testnet.stellar.org`.
