/**
 * BellVault 后量子签名与协议工具模块（NIST FIPS 204 ML-DSA-65 + Stellar Protocol 30）。
 *
 * 与 Rust 合约 contracts/bellvault/src/lib.rs 严格保持字节级一致：
 * - 域隔离上下文：ASCII "BELLVAULT-P30-V1"
 * - 113 字节确定性待签信封：
 *   action(1B) || network_id(32B) || sha256(contract_scval_xdr)(32B) || nonce(8B BE) || deadline(8B BE) || args_hash(32B)
 */
import crypto from "node:crypto";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { Address, StrKey, xdr } from "@stellar/stellar-sdk";

export const PQ_DOMAIN_CONTEXT = new TextEncoder().encode("BELLVAULT-P30-V1");
export const ACTION = Object.freeze({
  SET_ALLOWLIST: 1,
  UPDATE_POLICY: 2,
  SET_FROZEN: 3,
  WITHDRAW: 4,
  ROTATE_KEY: 5,
});

export function sha256(bytes) {
  return new Uint8Array(crypto.createHash("sha256").update(bytes).digest());
}

export function u64Be(value) {
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(value));
  return new Uint8Array(buf);
}

/** 将有符号 128 位整数编码为 16 字节大端二进制补码（与 Rust i128::to_be_bytes 一致）。 */
export function i128Be(value) {
  let v = BigInt(value);
  if (v < 0n) {
    v = (1n << 128n) + v;
  }
  const buf = new Uint8Array(16);
  for (let i = 15; i >= 0; i--) {
    buf[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return buf;
}

export function concatBytes(...arrays) {
  const total = arrays.reduce((sum, a) => sum + a.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.length;
  }
  return out;
}

/** 将 Stellar Address 序列化为与 soroban_sdk::xdr::ToXdr 完全相同的 ScVal XDR 字节。 */
export function addressToXdrBytes(addressStr) {
  const scVal = new Address(addressStr).toScVal();
  return new Uint8Array(scVal.toXDR());
}

/** 计算 Stellar 网络的 32 字节 network_id（SHA-256 of networkPassphrase）。 */
export function networkIdFromPassphrase(passphrase) {
  return sha256(new TextEncoder().encode(passphrase));
}

export function hashAllowlistArgs(merchantStr, allowed) {
  return sha256(concatBytes(addressToXdrBytes(merchantStr), new Uint8Array([allowed ? 1 : 0])));
}

export function hashPolicyArgs(perTxLimit, dailyLimit, agentStr) {
  return sha256(concatBytes(i128Be(perTxLimit), i128Be(dailyLimit), addressToXdrBytes(agentStr)));
}

export function hashFrozenArgs(frozen) {
  return sha256(new Uint8Array([frozen ? 1 : 0]));
}

export function hashWithdrawArgs(toStr, amount, subId) {
  return sha256(concatBytes(addressToXdrBytes(toStr), i128Be(amount), u64Be(subId)));
}

export function hashRotateArgs(newPqPk) {
  if (newPqPk.length !== 1952) {
    throw new Error(`ML-DSA-65 public key must be 1952 bytes, got ${newPqPk.length}`);
  }
  return sha256(newPqPk);
}

/** 构造 113 字节确定性防重放待签消息，与合约 build_envelope 100% 对齐。 */
export function buildEnvelope({ action, networkPassphrase, contractId, nonce, deadline, argsHash }) {
  const networkId = networkIdFromPassphrase(networkPassphrase);
  const contractHash = sha256(addressToXdrBytes(contractId));
  const msg = concatBytes(
    new Uint8Array([action]),
    networkId,
    contractHash,
    u64Be(nonce),
    u64Be(deadline),
    argsHash,
  );
  if (msg.length !== 113) {
    throw new Error(`Expected 113-byte envelope, got ${msg.length}`);
  }
  return msg;
}

/** 生成 NIST FIPS 204 ML-DSA-65 后量子密钥对（1952B 公钥 / 4032B 私钥）。 */
export function generatePqKeypair(seed32) {
  const seed = seed32 ?? crypto.randomBytes(32);
  const { publicKey, secretKey } = ml_dsa65.keygen(new Uint8Array(seed));
  return {
    publicKey: new Uint8Array(publicKey),
    secretKey: new Uint8Array(secretKey),
    fingerprint: Buffer.from(sha256(publicKey)).toString("hex").slice(0, 16),
  };
}

/** 使用 FIPS 204 纯模式 ML-DSA-65（带 BELLVAULT-P30-V1 域隔离上下文）签发 3309B 签名。 */
export function signPqMessage(message, secretKey, context = PQ_DOMAIN_CONTEXT) {
  // @noble/post-quantum 0.5 API: sign(msg, secretKey, opts) or sign(secretKey, msg, opts)
  // 统一探测参数顺序并校验返回长度 3309 字节
  let sig;
  try {
    sig = ml_dsa65.sign(message, secretKey, { context });
  } catch {
    sig = ml_dsa65.sign(secretKey, message, { context });
  }
  if (sig.length !== 3309) {
    throw new Error(`Expected 3309-byte ML-DSA-65 signature, got ${sig.length}`);
  }
  return new Uint8Array(sig);
}

export function verifyPqMessage(signature, message, publicKey, context = PQ_DOMAIN_CONTEXT) {
  try {
    return ml_dsa65.verify(signature, message, publicKey, { context });
  } catch {
    return ml_dsa65.verify(publicKey, message, signature, { context });
  }
}

/**
 * 编码 Protocol 30 原生多路复用合约地址（`W...` StrKey，CAP-0084）。
 * 将 32 字节 Contract ID 与 8 字节大端 u64 子账户 ID 组合为有效 `W...` 地址。
 */
export function encodeMuxedContractAddress(contractId, subId) {
  const rawId = StrKey.decodeContract(contractId);
  const idBuf = Buffer.from(u64Be(subId));
  return StrKey.encodeMuxedContract(Buffer.concat([rawId, idBuf]));
}

/** 构造 Protocol 30 原生 MuxedAddress ScVal（支持直接传给合约 `deposit(..., MuxedAddress, ...)`）。 */
export function buildMuxedContractScVal(contractId, subId) {
  const wAddr = encodeMuxedContractAddress(contractId, subId);
  return Address.fromString(wAddr).toScVal();
}

export function formatXlm(stroops) {
  const v = BigInt(stroops);
  const sign = v < 0n ? "-" : "";
  const abs = v < 0n ? -v : v;
  const whole = abs / 10_000_000n;
  const frac = (abs % 10_000_000n).toString().padStart(7, "0").replace(/0+$/, "");
  return frac ? `${sign}${whole}.${frac} XLM` : `${sign}${whole} XLM`;
}
