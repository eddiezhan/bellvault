#![no_std]
//! BellVault — Stellar Protocol 30 ("Bell") 后量子安全金库与 AI Agent 支出护栏合约。
//!
//! 核心能力（紧扣 2026 年 11 月上线的 Protocol 30 "Bell" 特性）：
//! 1. 原生后量子主控权：使用 Protocol 30 `ml_dsa_65_verify`（NIST FIPS 204，1952B 公钥 / 3309B 签名）
//!    与域隔离上下文 `BELLVAULT-P30-V1` 保护策略修改、白名单、紧急熔断、资金回收与密钥轮换；
//! 2. 单合约多路复用子账户：使用 Protocol 30 `MuxedAddress`（支持 `W...` 合约多路地址），
//!    通过 `u64` 子账户 ID 在单一合约内隔离不同 Agent 任务/客户的预算池；
//! 3. 链上硬性支出护栏：Agent 仅能在「未冻结 + 白名单商户 + 单笔上限 + 24h 滚动日限额 + 子账户余额充足」
//!    全部满足时触发真实 Token 转账，任何越权均在合约层硬拒绝。

use soroban_sdk::{
    contract, contracterror, contractevent, contractimpl, contracttype, token, xdr::ToXdr, Address,
    Bytes, BytesN, Env, MuxedAddress,
};

/// 24 小时滚动预算窗口（秒）
const WINDOW_SECONDS: u64 = 86_400;
/// FIPS 204 域隔离上下文（防止跨合约/跨协议重放）
const PQ_DOMAIN_CONTEXT: &[u8] = b"BELLVAULT-P30-V1";

/// 后量子管理动作编码（用于构造确定性待签消息）
const ACTION_SET_ALLOWLIST: u8 = 1;
const ACTION_UPDATE_POLICY: u8 = 2;
const ACTION_SET_FROZEN: u8 = 3;
const ACTION_WITHDRAW: u8 = 4;
const ACTION_ROTATE_KEY: u8 = 5;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum VaultError {
    AlreadyInitialized = 1,
    NotInitialized = 2,
    VaultFrozen = 3,
    MerchantNotAllowed = 4,
    ExceedsPerTxLimit = 5,
    ExceedsDailyLimit = 6,
    InsufficientSubaccountBalance = 7,
    InvalidAmount = 8,
    InvalidLimits = 9,
    InvalidNonce = 10,
    SignatureExpired = 11,
    WrongMuxedDestination = 12,
    AuditNotFound = 13,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DataKey {
    Config,
    Allowlist(Address),
    Subaccount(u64),
    Audit(u64),
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultConfig {
    /// NIST FIPS 204 ML-DSA-65 后量子主控公钥（1952 字节）
    pub owner_pq_pk: BytesN<1952>,
    /// 金库托管资产的 SAC / Token 合约地址（Testnet 默认原生 XLM SAC）
    pub token: Address,
    /// 受护栏约束的日常执行 Agent 地址
    pub agent: Address,
    /// 单笔最高支出（stroops）
    pub per_tx_limit: i128,
    /// 24 小时滚动窗口最高支出（stroops）
    pub daily_limit: i128,
    /// 当前 24 小时滚动窗口起始时间戳（秒）
    pub window_start: u64,
    /// 当前滚动窗口内已支出总额（stroops）
    pub window_spent: i128,
    /// 后量子管理指令单调递增防重放 nonce
    pub pq_nonce: u64,
    /// 紧急熔断开关（由后量子签名控制）
    pub frozen: bool,
    /// 已记录的链上审计事件总数
    pub audit_count: u64,
    /// 初始化时所处的 Stellar 协议版本（Protocol 30）
    pub init_protocol: u32,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SubaccountState {
    pub sub_id: u64,
    pub balance: i128,
    pub total_deposited: i128,
    pub total_spent: i128,
    pub deposit_count: u32,
    pub spend_count: u32,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuditRecord {
    pub seq: u64,
    pub kind: u32, // 1=deposit, 2=agent_pay, 3=pq_allowlist, 4=pq_policy, 5=pq_freeze, 6=pq_withdraw, 7=pq_rotate
    pub sub_id: u64,
    pub counterparty: Address,
    pub amount: i128,
    pub timestamp: u64,
    pub memo_hash: BytesN<32>,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DepositEvent {
    #[topic]
    pub sub_id: u64,
    pub from: Address,
    pub amount: i128,
    pub new_sub_balance: i128,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentPayEvent {
    #[topic]
    pub sub_id: u64,
    pub merchant: Address,
    pub amount: i128,
    pub window_spent: i128,
    pub memo_hash: BytesN<32>,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PqActionEvent {
    #[topic]
    pub action_code: u32,
    pub pq_nonce: u64,
    pub timestamp: u64,
}

#[contract]
pub struct BellVaultContract;

impl BellVaultContract {
    fn load_config(env: &Env) -> Result<VaultConfig, VaultError> {
        env.storage()
            .instance()
            .get(&DataKey::Config)
            .ok_or(VaultError::NotInitialized)
    }

    fn save_config(env: &Env, cfg: &VaultConfig) {
        env.storage().instance().set(&DataKey::Config, cfg);
    }

    fn load_sub(env: &Env, sub_id: u64) -> SubaccountState {
        env.storage()
            .persistent()
            .get(&DataKey::Subaccount(sub_id))
            .unwrap_or(SubaccountState {
                sub_id,
                balance: 0,
                total_deposited: 0,
                total_spent: 0,
                deposit_count: 0,
                spend_count: 0,
            })
    }

    fn save_sub(env: &Env, sub: &SubaccountState) {
        env.storage()
            .persistent()
            .set(&DataKey::Subaccount(sub.sub_id), sub);
    }

    fn append_audit(
        env: &Env,
        cfg: &mut VaultConfig,
        kind: u32,
        sub_id: u64,
        counterparty: Address,
        amount: i128,
        memo_hash: BytesN<32>,
    ) {
        let seq = cfg.audit_count;
        let rec = AuditRecord {
            seq,
            kind,
            sub_id,
            counterparty,
            amount,
            timestamp: env.ledger().timestamp(),
            memo_hash,
        };
        env.storage().persistent().set(&DataKey::Audit(seq), &rec);
        cfg.audit_count = seq + 1;
    }

    /// 构造确定性防重放待签消息：
    /// `action(1B) || network_id(32B) || contract_xdr_sha256(32B) || nonce(8B BE) || deadline(8B BE) || args_hash(32B)`
    /// 总长恒定 113 字节，客户端（TS/Rust）与链上 100% 字节一致。
    fn build_envelope(
        env: &Env,
        action: u8,
        nonce: u64,
        deadline: u64,
        args_hash: &BytesN<32>,
    ) -> Bytes {
        let mut msg = Bytes::new(env);
        msg.push_back(action);
        msg.append(&env.ledger().network_id().into());
        let contract_xdr = env.current_contract_address().to_xdr(env);
        let contract_hash: BytesN<32> = env.crypto().sha256(&contract_xdr).into();
        msg.append(&contract_hash.into());
        msg.extend_from_array(&nonce.to_be_bytes());
        msg.extend_from_array(&deadline.to_be_bytes());
        msg.append(&args_hash.clone().into());
        msg
    }

    /// 校验后量子管理指令：检查过期时间、nonce 匹配，并调用 Protocol 30 原生 `ml_dsa_65_verify`。
    fn verify_pq_owner(
        env: &Env,
        cfg: &mut VaultConfig,
        action: u8,
        nonce: u64,
        deadline: u64,
        args_hash: &BytesN<32>,
        signature: &BytesN<3309>,
    ) -> Result<(), VaultError> {
        if env.ledger().timestamp() > deadline {
            return Err(VaultError::SignatureExpired);
        }
        if nonce != cfg.pq_nonce {
            return Err(VaultError::InvalidNonce);
        }
        let msg = Self::build_envelope(env, action, nonce, deadline, args_hash);
        let ctx = Bytes::from_slice(env, PQ_DOMAIN_CONTEXT);
        // Protocol 30 原生 FIPS 204 ML-DSA-65 验签（失败时宿主直接 trap 拒绝）
        env.crypto()
            .ml_dsa_65_verify(&cfg.owner_pq_pk, &msg, signature, &ctx);
        cfg.pq_nonce = nonce + 1;
        PqActionEvent {
            action_code: action as u32,
            pq_nonce: nonce,
            timestamp: env.ledger().timestamp(),
        }
        .publish(env);
        Ok(())
    }

    fn hash_allowlist_args(env: &Env, merchant: &Address, allowed: bool) -> BytesN<32> {
        let mut buf = merchant.to_xdr(env);
        buf.push_back(if allowed { 1 } else { 0 });
        env.crypto().sha256(&buf).into()
    }

    fn hash_policy_args(
        env: &Env,
        per_tx_limit: i128,
        daily_limit: i128,
        agent: &Address,
    ) -> BytesN<32> {
        let mut buf = Bytes::new(env);
        buf.extend_from_array(&per_tx_limit.to_be_bytes());
        buf.extend_from_array(&daily_limit.to_be_bytes());
        buf.append(&agent.to_xdr(env));
        env.crypto().sha256(&buf).into()
    }

    fn hash_frozen_args(env: &Env, frozen: bool) -> BytesN<32> {
        let mut buf = Bytes::new(env);
        buf.push_back(if frozen { 1 } else { 0 });
        env.crypto().sha256(&buf).into()
    }

    fn hash_withdraw_args(env: &Env, to: &Address, amount: i128, sub_id: u64) -> BytesN<32> {
        let mut buf = to.to_xdr(env);
        buf.extend_from_array(&amount.to_be_bytes());
        buf.extend_from_array(&sub_id.to_be_bytes());
        env.crypto().sha256(&buf).into()
    }

    fn hash_rotate_args(env: &Env, new_pq_pk: &BytesN<1952>) -> BytesN<32> {
        let buf: Bytes = new_pq_pk.clone().into();
        env.crypto().sha256(&buf).into()
    }
}

#[contractimpl]
impl BellVaultContract {
    /// 初始化后量子安全金库。
    pub fn init(
        env: Env,
        owner_pq_pk: BytesN<1952>,
        token: Address,
        agent: Address,
        per_tx_limit: i128,
        daily_limit: i128,
    ) -> Result<(), VaultError> {
        if env.storage().instance().has(&DataKey::Config) {
            return Err(VaultError::AlreadyInitialized);
        }
        if per_tx_limit <= 0 || daily_limit <= 0 || per_tx_limit > daily_limit {
            return Err(VaultError::InvalidLimits);
        }
        let cfg = VaultConfig {
            owner_pq_pk,
            token,
            agent,
            per_tx_limit,
            daily_limit,
            window_start: env.ledger().timestamp(),
            window_spent: 0,
            pq_nonce: 0,
            frozen: false,
            audit_count: 0,
            init_protocol: env.ledger().protocol_version(),
        };
        Self::save_config(&env, &cfg);
        Ok(())
    }

    /// Protocol 30 多路复用地址入账：单合约接受任意 `W...`（带 u64 sub_id）或 `C...`（默认 sub_id=0）充值。
    pub fn deposit(
        env: Env,
        from: Address,
        destination: MuxedAddress,
        amount: i128,
    ) -> Result<SubaccountState, VaultError> {
        let mut cfg = Self::load_config(&env)?;
        if amount <= 0 {
            return Err(VaultError::InvalidAmount);
        }
        if destination.address() != env.current_contract_address() {
            return Err(VaultError::WrongMuxedDestination);
        }
        from.require_auth();

        let sub_id = destination.id().unwrap_or(0);
        let token_client = token::Client::new(&env, &cfg.token);
        token_client.transfer(&from, &env.current_contract_address(), &amount);

        let mut sub = Self::load_sub(&env, sub_id);
        sub.balance += amount;
        sub.total_deposited += amount;
        sub.deposit_count += 1;
        Self::save_sub(&env, &sub);

        let zero_hash = BytesN::from_array(&env, &[0u8; 32]);
        Self::append_audit(&env, &mut cfg, 1, sub_id, from.clone(), amount, zero_hash);
        Self::save_config(&env, &cfg);

        DepositEvent {
            sub_id,
            from,
            amount,
            new_sub_balance: sub.balance,
        }
        .publish(&env);
        Ok(sub)
    }

    /// AI Agent 在链上支出护栏内向白名单商户付款。
    pub fn agent_pay(
        env: Env,
        merchant: Address,
        amount: i128,
        sub_id: u64,
        memo_hash: BytesN<32>,
    ) -> Result<SubaccountState, VaultError> {
        let mut cfg = Self::load_config(&env)?;
        cfg.agent.require_auth();

        if cfg.frozen {
            return Err(VaultError::VaultFrozen);
        }
        if amount <= 0 {
            return Err(VaultError::InvalidAmount);
        }
        if amount > cfg.per_tx_limit {
            return Err(VaultError::ExceedsPerTxLimit);
        }
        let allowed: bool = env
            .storage()
            .persistent()
            .get(&DataKey::Allowlist(merchant.clone()))
            .unwrap_or(false);
        if !allowed {
            return Err(VaultError::MerchantNotAllowed);
        }

        // 24 小时滚动预算窗口自动重置
        let now = env.ledger().timestamp();
        if now >= cfg.window_start.saturating_add(WINDOW_SECONDS) {
            cfg.window_start = now;
            cfg.window_spent = 0;
        }
        if cfg.window_spent + amount > cfg.daily_limit {
            return Err(VaultError::ExceedsDailyLimit);
        }

        let mut sub = Self::load_sub(&env, sub_id);
        if sub.balance < amount {
            return Err(VaultError::InsufficientSubaccountBalance);
        }

        // 真实链上 Token 转账
        let token_client = token::Client::new(&env, &cfg.token);
        token_client.transfer(&env.current_contract_address(), &merchant, &amount);

        sub.balance -= amount;
        sub.total_spent += amount;
        sub.spend_count += 1;
        Self::save_sub(&env, &sub);

        cfg.window_spent += amount;
        Self::append_audit(
            &env,
            &mut cfg,
            2,
            sub_id,
            merchant.clone(),
            amount,
            memo_hash.clone(),
        );
        Self::save_config(&env, &cfg);

        AgentPayEvent {
            sub_id,
            merchant,
            amount,
            window_spent: cfg.window_spent,
            memo_hash,
        }
        .publish(&env);
        Ok(sub)
    }

    /// 后量子主控：增删允许 Agent 付款的商户白名单。
    pub fn pq_set_allowlist(
        env: Env,
        merchant: Address,
        allowed: bool,
        nonce: u64,
        deadline: u64,
        signature: BytesN<3309>,
    ) -> Result<(), VaultError> {
        let mut cfg = Self::load_config(&env)?;
        let args_hash = Self::hash_allowlist_args(&env, &merchant, allowed);
        Self::verify_pq_owner(
            &env,
            &mut cfg,
            ACTION_SET_ALLOWLIST,
            nonce,
            deadline,
            &args_hash,
            &signature,
        )?;
        env.storage()
            .persistent()
            .set(&DataKey::Allowlist(merchant.clone()), &allowed);
        Self::append_audit(
            &env,
            &mut cfg,
            3,
            0,
            merchant,
            if allowed { 1 } else { 0 },
            args_hash,
        );
        Self::save_config(&env, &cfg);
        Ok(())
    }

    /// 后量子主控：修改单笔/每日限额或更换 Agent 地址。
    pub fn pq_update_policy(
        env: Env,
        per_tx_limit: i128,
        daily_limit: i128,
        agent: Address,
        nonce: u64,
        deadline: u64,
        signature: BytesN<3309>,
    ) -> Result<(), VaultError> {
        let mut cfg = Self::load_config(&env)?;
        if per_tx_limit <= 0 || daily_limit <= 0 || per_tx_limit > daily_limit {
            return Err(VaultError::InvalidLimits);
        }
        let args_hash = Self::hash_policy_args(&env, per_tx_limit, daily_limit, &agent);
        Self::verify_pq_owner(
            &env,
            &mut cfg,
            ACTION_UPDATE_POLICY,
            nonce,
            deadline,
            &args_hash,
            &signature,
        )?;
        cfg.per_tx_limit = per_tx_limit;
        cfg.daily_limit = daily_limit;
        cfg.agent = agent.clone();
        Self::append_audit(&env, &mut cfg, 4, 0, agent, daily_limit, args_hash);
        Self::save_config(&env, &cfg);
        Ok(())
    }

    /// 后量子主控：一键紧急熔断或解冻（Kill-Switch）。
    pub fn pq_set_frozen(
        env: Env,
        frozen: bool,
        nonce: u64,
        deadline: u64,
        signature: BytesN<3309>,
    ) -> Result<(), VaultError> {
        let mut cfg = Self::load_config(&env)?;
        let args_hash = Self::hash_frozen_args(&env, frozen);
        Self::verify_pq_owner(
            &env,
            &mut cfg,
            ACTION_SET_FROZEN,
            nonce,
            deadline,
            &args_hash,
            &signature,
        )?;
        cfg.frozen = frozen;
        let self_addr = env.current_contract_address();
        Self::append_audit(
            &env,
            &mut cfg,
            5,
            0,
            self_addr,
            if frozen { 1 } else { 0 },
            args_hash,
        );
        Self::save_config(&env, &cfg);
        Ok(())
    }

    /// 后量子主控：从指定子账户向安全地址回收资金（即便金库已熔断也允许 Owner 撤资）。
    pub fn pq_withdraw(
        env: Env,
        to: Address,
        amount: i128,
        sub_id: u64,
        nonce: u64,
        deadline: u64,
        signature: BytesN<3309>,
    ) -> Result<SubaccountState, VaultError> {
        let mut cfg = Self::load_config(&env)?;
        if amount <= 0 {
            return Err(VaultError::InvalidAmount);
        }
        let args_hash = Self::hash_withdraw_args(&env, &to, amount, sub_id);
        Self::verify_pq_owner(
            &env,
            &mut cfg,
            ACTION_WITHDRAW,
            nonce,
            deadline,
            &args_hash,
            &signature,
        )?;
        let mut sub = Self::load_sub(&env, sub_id);
        if sub.balance < amount {
            return Err(VaultError::InsufficientSubaccountBalance);
        }
        let token_client = token::Client::new(&env, &cfg.token);
        token_client.transfer(&env.current_contract_address(), &to, &amount);

        sub.balance -= amount;
        Self::save_sub(&env, &sub);
        Self::append_audit(&env, &mut cfg, 6, sub_id, to, amount, args_hash);
        Self::save_config(&env, &cfg);
        Ok(sub)
    }

    /// 后量子主控：将 ML-DSA-65 主公钥轮换为新密钥。
    pub fn pq_rotate_key(
        env: Env,
        new_pq_pk: BytesN<1952>,
        nonce: u64,
        deadline: u64,
        signature: BytesN<3309>,
    ) -> Result<(), VaultError> {
        let mut cfg = Self::load_config(&env)?;
        let args_hash = Self::hash_rotate_args(&env, &new_pq_pk);
        Self::verify_pq_owner(
            &env,
            &mut cfg,
            ACTION_ROTATE_KEY,
            nonce,
            deadline,
            &args_hash,
            &signature,
        )?;
        cfg.owner_pq_pk = new_pq_pk;
        let self_addr = env.current_contract_address();
        Self::append_audit(&env, &mut cfg, 7, 0, self_addr, 0, args_hash);
        Self::save_config(&env, &cfg);
        Ok(())
    }

    // ==================== 只读视图与确定性待签消息构造器 ====================

    pub fn get_config(env: Env) -> Result<VaultConfig, VaultError> {
        Self::load_config(&env)
    }

    pub fn get_subaccount(env: Env, sub_id: u64) -> SubaccountState {
        Self::load_sub(&env, sub_id)
    }

    pub fn is_allowed(env: Env, merchant: Address) -> bool {
        env.storage()
            .persistent()
            .get(&DataKey::Allowlist(merchant))
            .unwrap_or(false)
    }

    pub fn get_audit(env: Env, seq: u64) -> Result<AuditRecord, VaultError> {
        env.storage()
            .persistent()
            .get(&DataKey::Audit(seq))
            .ok_or(VaultError::AuditNotFound)
    }

    /// 辅助只读接口：返回某条后量子管理指令的 113 字节待签原文（客户端可直接模拟核对）。
    pub fn preview_allowlist_msg(
        env: Env,
        merchant: Address,
        allowed: bool,
        nonce: u64,
        deadline: u64,
    ) -> Bytes {
        let h = Self::hash_allowlist_args(&env, &merchant, allowed);
        Self::build_envelope(&env, ACTION_SET_ALLOWLIST, nonce, deadline, &h)
    }

    pub fn preview_policy_msg(
        env: Env,
        per_tx_limit: i128,
        daily_limit: i128,
        agent: Address,
        nonce: u64,
        deadline: u64,
    ) -> Bytes {
        let h = Self::hash_policy_args(&env, per_tx_limit, daily_limit, &agent);
        Self::build_envelope(&env, ACTION_UPDATE_POLICY, nonce, deadline, &h)
    }

    pub fn preview_frozen_msg(env: Env, frozen: bool, nonce: u64, deadline: u64) -> Bytes {
        let h = Self::hash_frozen_args(&env, frozen);
        Self::build_envelope(&env, ACTION_SET_FROZEN, nonce, deadline, &h)
    }

    pub fn preview_withdraw_msg(
        env: Env,
        to: Address,
        amount: i128,
        sub_id: u64,
        nonce: u64,
        deadline: u64,
    ) -> Bytes {
        let h = Self::hash_withdraw_args(&env, &to, amount, sub_id);
        Self::build_envelope(&env, ACTION_WITHDRAW, nonce, deadline, &h)
    }

    pub fn preview_rotate_msg(
        env: Env,
        new_pq_pk: BytesN<1952>,
        nonce: u64,
        deadline: u64,
    ) -> Bytes {
        let h = Self::hash_rotate_args(&env, &new_pq_pk);
        Self::build_envelope(&env, ACTION_ROTATE_KEY, nonce, deadline, &h)
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use fips204::ml_dsa_65;
    use fips204::traits::{KeyGen, SerDes, Signer};
    use soroban_sdk::testutils::{Address as _, Ledger, MuxedAddress as _};

    fn gen_pq_keypair(env: &Env, seed: [u8; 32]) -> (BytesN<1952>, ml_dsa_65::PrivateKey) {
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&seed);
        let pk_bytes = pk.into_bytes();
        (BytesN::from_array(env, &pk_bytes), sk)
    }

    fn sign_pq(env: &Env, sk: &ml_dsa_65::PrivateKey, msg: &Bytes) -> BytesN<3309> {
        let mut raw = [0u8; 113];
        assert_eq!(msg.len(), 113);
        msg.copy_into_slice(&mut raw);
        let sig = sk
            .try_sign_with_seed(&[7u8; 32], &raw, PQ_DOMAIN_CONTEXT)
            .expect("ml-dsa-65 sign failed");
        BytesN::from_array(env, &sig)
    }

    struct Harness<'a> {
        env: Env,
        client: BellVaultContractClient<'a>,
        contract_id: Address,
        token_admin: token::StellarAssetClient<'a>,
        token_client: token::Client<'a>,
        pq_sk: ml_dsa_65::PrivateKey,
        agent: Address,
        depositor: Address,
        merchant: Address,
        stranger: Address,
    }

    fn setup() -> Harness<'static> {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().with_mut(|li| {
            li.protocol_version = 30;
            li.timestamp = 1_765_900_000;
        });

        let issuer = Address::generate(&env);
        let sac = env.register_stellar_asset_contract_v2(issuer);
        let token_id = sac.address();
        let token_admin = token::StellarAssetClient::new(&env, &token_id);
        let token_client = token::Client::new(&env, &token_id);

        let contract_id = env.register(BellVaultContract, ());
        let client = BellVaultContractClient::new(&env, &contract_id);

        let (pq_pk, pq_sk) = gen_pq_keypair(&env, [42u8; 32]);
        let agent = Address::generate(&env);
        let depositor = Address::generate(&env);
        let merchant = Address::generate(&env);
        let stranger = Address::generate(&env);

        // Mint 1000 XLM (in stroops, 1 XLM = 10_000_000)
        token_admin.mint(&depositor, &10_000_000_000);
        client.init(&pq_pk, &token_id, &agent, &50_000_000, &120_000_000);

        // Leak Box to satisfy 'static lifetime only in unit test harness
        let client: BellVaultContractClient<'static> = unsafe { core::mem::transmute(client) };
        let token_admin: token::StellarAssetClient<'static> =
            unsafe { core::mem::transmute(token_admin) };
        let token_client: token::Client<'static> = unsafe { core::mem::transmute(token_client) };

        Harness {
            env,
            client,
            contract_id,
            token_admin,
            token_client,
            pq_sk,
            agent,
            depositor,
            merchant,
            stranger,
        }
    }

    #[test]
    fn test_init_and_muxed_deposits_isolate_subaccounts() {
        let h = setup();
        let cfg = h.client.get_config();
        assert_eq!(cfg.init_protocol, 30);
        assert_eq!(cfg.per_tx_limit, 50_000_000);
        assert_eq!(cfg.daily_limit, 120_000_000);
        assert!(!cfg.frozen);

        // Protocol 30 MuxedAddress: 同一合约，两个不同 sub_id 独立入账
        let mux101 = MuxedAddress::new(h.contract_id.clone(), 101);
        let mux202 = MuxedAddress::new(h.contract_id.clone(), 202);
        let s1 = h.client.deposit(&h.depositor, &mux101, &200_000_000);
        let s2 = h.client.deposit(&h.depositor, &mux202, &50_000_000);

        assert_eq!(s1.sub_id, 101);
        assert_eq!(s1.balance, 200_000_000);
        assert_eq!(s2.sub_id, 202);
        assert_eq!(s2.balance, 50_000_000);
        assert_eq!(h.token_client.balance(&h.contract_id), 250_000_000);
    }

    #[test]
    fn test_pq_allowlist_and_agent_pay_happy_path_plus_guardrails() {
        let h = setup();
        let mux101 = MuxedAddress::new(h.contract_id.clone(), 101);
        h.client.deposit(&h.depositor, &mux101, &300_000_000);

        // 1. 未入白名单商户应被硬拒绝
        let memo = BytesN::from_array(&h.env, &[9u8; 32]);
        let r_unallowed = h
            .client
            .try_agent_pay(&h.merchant, &30_000_000, &101, &memo);
        assert_eq!(r_unallowed, Err(Ok(VaultError::MerchantNotAllowed)));

        // 2. Owner 用真实 FIPS 204 ML-DSA-65 签名将 merchant 加入白名单
        let deadline = h.env.ledger().timestamp() + 600;
        let msg = h
            .client
            .preview_allowlist_msg(&h.merchant, &true, &0, &deadline);
        let sig = sign_pq(&h.env, &h.pq_sk, &msg);
        h.client
            .pq_set_allowlist(&h.merchant, &true, &0, &deadline, &sig);
        assert!(h.client.is_allowed(&h.merchant));

        // 3. 重放相同 nonce 必须被拦截
        let replay = h
            .client
            .try_pq_set_allowlist(&h.merchant, &true, &0, &deadline, &sig);
        assert_eq!(replay, Err(Ok(VaultError::InvalidNonce)));

        // 4. 超过单笔限额（50 XLM）应被拒绝
        let r_tx = h
            .client
            .try_agent_pay(&h.merchant, &60_000_000, &101, &memo);
        assert_eq!(r_tx, Err(Ok(VaultError::ExceedsPerTxLimit)));

        // 5. 连续合规支付直到触碰 24h 日限额（120 XLM）
        h.client.agent_pay(&h.merchant, &50_000_000, &101, &memo);
        h.client.agent_pay(&h.merchant, &50_000_000, &101, &memo);
        let r_day = h
            .client
            .try_agent_pay(&h.merchant, &30_000_000, &101, &memo);
        assert_eq!(r_day, Err(Ok(VaultError::ExceedsDailyLimit)));
        assert_eq!(h.token_client.balance(&h.merchant), 100_000_000);

        // 6. 跨过 24 小时后滚动窗口自动清零，可再次付款
        h.env.ledger().with_mut(|li| li.timestamp += WINDOW_SECONDS + 1);
        let sub_after = h.client.agent_pay(&h.merchant, &30_000_000, &101, &memo);
        assert_eq!(sub_after.balance, 170_000_000);
        assert_eq!(h.token_client.balance(&h.merchant), 130_000_000);
    }

    #[test]
    fn test_pq_freeze_and_withdraw_plus_key_rotation() {
        let h = setup();
        let mux = MuxedAddress::new(h.contract_id.clone(), 7);
        h.client.deposit(&h.depositor, &mux, &200_000_000);

        // 加入白名单 (nonce 0)
        let deadline = h.env.ledger().timestamp() + 600;
        let msg0 = h
            .client
            .preview_allowlist_msg(&h.merchant, &true, &0, &deadline);
        h.client.pq_set_allowlist(
            &h.merchant,
            &true,
            &0,
            &deadline,
            &sign_pq(&h.env, &h.pq_sk, &msg0),
        );

        // 后量子紧急熔断 (nonce 1)
        let msg1 = h.client.preview_frozen_msg(&true, &1, &deadline);
        h.client
            .pq_set_frozen(&true, &1, &deadline, &sign_pq(&h.env, &h.pq_sk, &msg1));
        assert!(h.client.get_config().frozen);

        // 熔断后 Agent 合规请求也必须被拦截
        let memo = BytesN::from_array(&h.env, &[1u8; 32]);
        assert_eq!(
            h.client.try_agent_pay(&h.merchant, &10_000_000, &7, &memo),
            Err(Ok(VaultError::VaultFrozen))
        );

        // 熔断后 Owner 仍可用后量子签名安全撤回资金 (nonce 2)
        let msg2 = h
            .client
            .preview_withdraw_msg(&h.stranger, &150_000_000, &7, &2, &deadline);
        let sub = h.client.pq_withdraw(
            &h.stranger,
            &150_000_000,
            &7,
            &2,
            &deadline,
            &sign_pq(&h.env, &h.pq_sk, &msg2),
        );
        assert_eq!(sub.balance, 50_000_000);
        assert_eq!(h.token_client.balance(&h.stranger), 150_000_000);

        // 后量子主公钥轮换 (nonce 3) -> 用新密钥解冻 (nonce 4)
        let (new_pk, new_sk) = gen_pq_keypair(&h.env, [99u8; 32]);
        let msg3 = h.client.preview_rotate_msg(&new_pk, &3, &deadline);
        h.client
            .pq_rotate_key(&new_pk, &3, &deadline, &sign_pq(&h.env, &h.pq_sk, &msg3));

        let msg4 = h.client.preview_frozen_msg(&false, &4, &deadline);
        h.client
            .pq_set_frozen(&false, &4, &deadline, &sign_pq(&h.env, &new_sk, &msg4));
        assert!(!h.client.get_config().frozen);
    }

    #[test]
    #[should_panic]
    fn test_tampered_pq_signature_is_rejected_by_protocol_30_host() {
        let h = setup();
        let deadline = h.env.ledger().timestamp() + 600;
        let msg = h.client.preview_frozen_msg(&true, &0, &deadline);
        let mut bad_bytes = sign_pq(&h.env, &h.pq_sk, &msg).to_array();
        // 翻转签名中 1 个比特，验证 Protocol 30 原生 ml_dsa_65_verify 严格拦截
        bad_bytes[17] ^= 0x01;
        let bad_sig = BytesN::from_array(&h.env, &bad_bytes);
        h.client.pq_set_frozen(&true, &0, &deadline, &bad_sig);
    }

    #[test]
    fn test_expired_pq_signature_rejected() {
        let h = setup();
        let past_deadline = h.env.ledger().timestamp() - 1;
        let msg = h.client.preview_frozen_msg(&true, &0, &past_deadline);
        let sig = sign_pq(&h.env, &h.pq_sk, &msg);
        assert_eq!(
            h.client.try_pq_set_frozen(&true, &0, &past_deadline, &sig),
            Err(Ok(VaultError::SignatureExpired))
        );
    }

    #[test]
    fn test_wrong_muxed_destination_rejected() {
        let h = setup();
        let wrong_mux = MuxedAddress::new(h.stranger.clone(), 42);
        assert_eq!(
            h.client.try_deposit(&h.depositor, &wrong_mux, &10_000_000),
            Err(Ok(VaultError::WrongMuxedDestination))
        );
    }
}
