import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Address, Keypair, Networks, StrKey } from "@stellar/stellar-sdk";
import {
  ACTION,
  buildEnvelope,
  buildMuxedContractScVal,
  encodeMuxedContractAddress,
  formatXlm,
  generatePqKeypair,
  hashAllowlistArgs,
  hashFrozenArgs,
  hashPolicyArgs,
  hashRotateArgs,
  hashWithdrawArgs,
  i128Be,
  signPqMessage,
  verifyPqMessage,
} from "../src/pq.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const TEST_CONTRACT = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4";

test("ML-DSA-65 keygen, sign, verify, and 1-bit tamper rejection", () => {
  const kp = generatePqKeypair(new Uint8Array(32).fill(42));
  assert.equal(kp.publicKey.length, 1952);
  assert.equal(kp.secretKey.length, 4032);

  const msg = buildEnvelope({
    action: ACTION.SET_FROZEN,
    networkPassphrase: Networks.TESTNET,
    contractId: TEST_CONTRACT,
    nonce: 0,
    deadline: 1799999999,
    argsHash: hashFrozenArgs(true),
  });
  assert.equal(msg.length, 113);

  const sig = signPqMessage(msg, kp.secretKey);
  assert.equal(sig.length, 3309);
  assert.equal(verifyPqMessage(sig, msg, kp.publicKey), true);

  // Flip 1 bit -> must fail
  const bad = new Uint8Array(sig);
  bad[17] ^= 0x01;
  assert.equal(verifyPqMessage(bad, msg, kp.publicKey), false);

  // Wrong context -> must fail
  assert.equal(verifyPqMessage(sig, msg, kp.publicKey, new TextEncoder().encode("WRONG")), false);
});

test("Deterministic argument hashes differ across payloads and encode i128 big-endian", () => {
  const m1 = Keypair.random().publicKey();
  const m2 = Keypair.random().publicKey();
  assert.notDeepEqual(hashAllowlistArgs(m1, true), hashAllowlistArgs(m1, false));
  assert.notDeepEqual(hashAllowlistArgs(m1, true), hashAllowlistArgs(m2, true));
  assert.notDeepEqual(hashPolicyArgs(50_000_000n, 120_000_000n, m1), hashPolicyArgs(60_000_000n, 120_000_000n, m1));
  assert.notDeepEqual(hashWithdrawArgs(m1, 10_000_000n, 101n), hashWithdrawArgs(m1, 10_000_000n, 202n));
  const kp = generatePqKeypair(new Uint8Array(32).fill(7));
  assert.equal(hashRotateArgs(kp.publicKey).length, 32);
  assert.equal(Buffer.from(i128Be(256n)).toString("hex"), "00000000000000000000000000000100");
});

test("formatXlm formats stroops accurately", () => {
  assert.equal(formatXlm(50_000_000), "5 XLM");
  assert.equal(formatXlm(12_345_000), "1.2345 XLM");
  assert.equal(formatXlm(0), "0 XLM");
});

test("Protocol 30 MuxedAddress W-strkey encoding & ScVal roundtrip", () => {
  const w101 = encodeMuxedContractAddress(TEST_CONTRACT, 101n);
  const w202 = encodeMuxedContractAddress(TEST_CONTRACT, 202n);
  assert.equal(w101.startsWith("W"), true);
  assert.equal(StrKey.isValidMuxedContract(w101), true);
  assert.notEqual(w101, w202);
  const sc = buildMuxedContractScVal(TEST_CONTRACT, 101n);
  const decoded = Address.fromScVal(sc);
  assert.equal(decoded.type, "muxedContract");
  assert.equal(decoded.toString(), w101);
});

test("Live deployment evidence JSON and web dashboard assets are intact", () => {
  const live = JSON.parse(fs.readFileSync(path.join(ROOT, "web", "live-deployment.json"), "utf8"));
  assert.equal(live.protocolVersion, 30);
  assert.equal(StrKey.isValidContract(live.contractId), true);
  assert.equal(live.pqPublicKeyBytes, 1952);
  assert.equal(live.transactions.length, 7);
  assert.equal(live.guardrailRejections.length, 4);
  for (const s of live.muxedSubaccounts) {
    assert.equal(StrKey.isValidMuxedContract(s.muxedAddress), true);
  }
  const html = fs.readFileSync(path.join(ROOT, "web", "index.html"), "utf8");
  assert.match(html, /BellVault/);
  assert.match(html, /id="sim-output"/);
});
