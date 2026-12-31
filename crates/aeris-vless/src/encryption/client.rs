//! Client instance and the synchronous pre-IO hello assembly.
//!
//! Parity targets (reference `client.go`):
//! - `ClientInstance.Init` (reference `Init`): typed relay keys, the
//!   `Hash32s` chain pre-computation (`BLAKE3-Sum256` of each configured
//!   key), the relay slot length accounting and the padding spec parse.
//!   The reference "already initialized" guard is structurally impossible
//!   here: initialization happens once, in the constructor (typestate).
//! - `Handshake` pre-IO half (`prepare_hello`): the IV, the relay chain
//!   (ephemeral X25519 / ML-KEM-768 encapsulation, config-key obfuscation,
//!   the irreplaceable-hash XOR chain), the PFS key welding material and
//!   the sealed padding sections + fragment plan. The IO half (fragment
//!   writes, response reads, ticket recording) lands in 12-49B; the pure
//!   crypto continuation ([`ClientHelloPrep::complete_pfs`]) is here so
//!   the welding is unit-testable against the Go oracle vectors.
//!
//! Relay chain semantics (reference client.go:92-121), per relay j:
//! 1. payload: ephemeral X25519 public key (32) or ML-KEM-768 ciphertext
//!    (1088) written into the relay slot; `nfsKey` = the agreement /
//!    encapsulation shared secret with the configured relay key;
//! 2. `XorMode > 0`: the payload is XOR-obfuscated with
//!    `CTR(configKey_j, iv)` so public keys / ciphertexts are
//!    indistinguishable from random on the wire;
//! 3. the first 32 payload bytes are XORed with the PREVIOUS relay's
//!    CTR stream (`CTR(nfsKey_{j-1}, iv)`, continued from its hash-slot
//!    write — stream position 32..64), making the relay irreplaceable;
//! 4. between relays: a 32-byte hash slot = `Hash32s[j+1]` XORed with
//!    `CTR(nfsKey_j, iv)` keystream bytes 0..32 — the SAME stream object
//!    continues into step 3 of relay j+1.
//!
//! Sealing semantics: the reference Go `AEAD.Seal(dst, ...)` APPENDS to
//! `dst` (crypto/cipher contract); this port seals into fresh buffers and
//! copies them into the hello at the reference offsets. Auto nonces start
//! at zero and increment per seal (reference `AEAD.Nonce`); the server's
//! PFS response is opened under the explicit `MaxNonce` without touching
//! the counter state.
//!
//! The reference `Open(dst[:0], ...)` calls discard the returned slice but
//! rely on Go's in-place array overwrite: the decoded length / ticket
//! bytes are read back from the aliased buffer. This port uses the
//! returned plaintext explicitly — same values, no aliasing subtleties.
//!
//! Secret hygiene: `nfsKey`, `UnitedKey`, tickets and the ephemeral PFS
//! keys are never logged and never appear in error messages; every type
//! carrying them has a hand-written redacting `Debug` (AGENTS §2).

use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use aws_lc_rs::agreement::{self, PrivateKey, UnparsedPublicKey, X25519};
use ctr::cipher::StreamCipher as _;
use ml_kem::{
    B32, Ciphertext, Decapsulate as _, DecapsulationKey768, EncapsulationKey768, Key as KemKey,
    KeyExport as _, MlKem768, Seed,
};

use crate::encryption::aead::StreamAead;
use crate::encryption::codec;
use crate::encryption::config::{ClientEncryptionSettings, ClientKeyMaterial, XorMode};
use crate::encryption::padding::{self, PaddingSpec};
use crate::encryption::xor::{Aes256Ctr, new_ctr};
use crate::encryption::{
    Error, IV_LEN, MLKEM768_CIPHERTEXT_LENGTH, MLKEM768_CLIENT_LENGTH, MLKEM768_SEED_LENGTH,
    PFS_KEY_EXCHANGE_LENGTH, RELAY_HASH_LEN, Result, SEALED_LENGTH_PREFIX, TAG_LEN,
    X25519_KEY_SIZE, has_aes_gcm_hardware_support,
};

/// The sealed ticket section size on the wire: sealed 16-byte ticket
/// plaintext (`EncodeLength(32)` prefix + 32-byte sealed ticket,
/// reference client.go:129-130). pub(crate): the async handshake
/// (`handshake.rs`) reads both sections.
pub(crate) const SEALED_TICKET_LENGTH: usize = TAG_LEN + 16;

/// Server PFS response section on the wire: sealed server public material
/// `ct(1088) ‖ x25519pub(32) ‖ tag(16)` (reference client.go:166).
pub(crate) const ENCRYPTED_PFS_LENGTH: usize =
    MLKEM768_CIPHERTEXT_LENGTH + X25519_KEY_SIZE + TAG_LEN;

/// One configured relay key, parsed at init (reference `Init`).
enum RelayKey {
    /// X25519 public key (reference `ecdh.PublicKey`; the reference only
    /// length-checks at construction — curve validation happens inside
    /// the agreement).
    X25519([u8; X25519_KEY_SIZE]),
    /// ML-KEM-768 encapsulation key (reference
    /// `mlkem.EncapsulationKey768`, fully validated at construction).
    /// Boxed: the encoded key is bulky (large-enum-variant discipline).
    MlKem768(Box<EncapsulationKey768>),
}

/// Stored 0-RTT ticket state (reference `ClientInstance` RWLock-guarded
/// `Expire` / `PfsKey` / `Ticket` fields).
#[derive(Clone)]
pub struct ZeroRttState {
    /// Wall-clock expiry (reference: `time.Now().Add(seconds)` — the Xray
    /// comment documents wall-clock vs monotonic: the server drops
    /// tickets by wall clock; `SystemTime` is the wall clock).
    expire: SystemTime,
    /// Secret: 64-byte PFS key from the previous handshake.
    pfs_key: Vec<u8>,
    /// Secret: 16-byte ticket plaintext (`EncodeLength(seconds) ‖ rand`).
    ticket: Vec<u8>,
}

impl std::fmt::Debug for ZeroRttState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ZeroRttState")
            .field("expire", &self.expire)
            .field("pfs_key", &"«redacted»")
            .field("ticket", &"«redacted»")
            .finish()
    }
}

/// Ephemeral PFS key material for one 1-RTT hello (reference
/// `mlkem768DKey` / `x25519SKey`, client.go:144-145). Secret: never
/// formatted.
pub struct EphemeralPfs {
    mlkem_dk: DecapsulationKey768,
    x25519_sk: PrivateKey,
}

impl std::fmt::Debug for EphemeralPfs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EphemeralPfs")
            .field("mlkem_dk", &"«redacted»")
            .field("x25519_sk", &"«redacted»")
            .finish()
    }
}

/// The assembled client hello and its continuation state.
pub struct ClientHelloPrep {
    /// Random 16-byte hello IV (reference `iv`).
    pub iv: [u8; IV_LEN],
    /// AEAD selection for this connection (reference `UseAES`).
    pub use_aes: bool,
    /// Relay obfuscation mode of the owning instance.
    pub xor_mode: XorMode,
    /// Secret: the current (last) relay shared key, 32 bytes.
    nfs_key: Vec<u8>,
    /// The hello AEAD in its post-seal state (reference `nfsAEAD`):
    /// nonces 1..=4 consumed by the 1-RTT seals (1..=2 by 0-RTT). The
    /// server PFS response is opened under the explicit `MaxNonce`
    /// through this object without mutating the counter.
    pub nfs_aead: StreamAead,
    pub mode: HelloMode,
}

/// Which hello shape [`ClientHelloPrep`] assembled.
pub enum HelloMode {
    /// Full 1-RTT hello: write [`Full::buffer`] in the fragment plan,
    /// then run the read phase (PFS response, ticket, length section).
    Full {
        /// The complete sealed client hello
        /// (`iv ‖ relays ‖ pfs ‖ padding`).
        buffer: Vec<u8>,
        /// Fragment write plan (reference client.go:153-164):
        /// `fragments[0]` carries the `iv+relays+pfs` base; write
        /// `buffer[..l]` then reslice per fragment, sleeping
        /// `gaps_ms[i]` after fragment i (when present).
        fragments: Vec<usize>,
        /// Per-fragment inter-write gaps (ms).
        gaps_ms: Vec<u64>,
        /// The client's ephemeral PFS public material (1216 bytes:
        /// ML-KEM-768 ek ‖ X25519 pub) — the data-phase AEAD context.
        pfs_public_key: Vec<u8>,
        /// Ephemeral PFS private material (secret; boxed: the decapsulation
        /// key is bulky).
        ephemeral: Box<EphemeralPfs>,
    },
    /// 0-RTT ticket reuse: [`ZeroRtt::pre_write`] is prepended to the
    /// first data write (reference `CommonConn.Write` PreWrite path);
    /// the hello is NOT sent as a standalone flush.
    ZeroRtt {
        /// `iv ‖ relays ‖ sealed_length(18) ‖ sealed_ticket(32)`.
        pre_write: Vec<u8>,
        /// The 32-byte sealed ticket buffer — the data-phase AEAD
        /// context (reference client.go:133).
        ticket_ctx: Vec<u8>,
        /// Secret: `stored_pfs_key ‖ nfs_key` (96 bytes).
        united_key: Vec<u8>,
    },
}

impl std::fmt::Debug for HelloMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Full {
                buffer,
                fragments,
                gaps_ms,
                pfs_public_key,
                ephemeral,
            } => f
                .debug_struct("Full")
                .field("buffer_len", &buffer.len())
                .field("fragments", &fragments)
                .field("gaps_ms", &gaps_ms)
                .field("pfs_public_key_len", &pfs_public_key.len())
                .field("ephemeral", &ephemeral)
                .finish(),
            Self::ZeroRtt {
                pre_write,
                ticket_ctx,
                united_key,
            } => f
                .debug_struct("ZeroRtt")
                .field("pre_write_len", &pre_write.len())
                .field("ticket_ctx_len", &ticket_ctx.len())
                .field("united_key", &"«redacted»")
                .field("united_key_len", &united_key.len())
                .finish(),
        }
    }
}

/// PFS welding result of the 1-RTT read phase part 1 (reference
/// client.go:166-188, crypto half).
pub struct PfsCompletion {
    /// Secret: `pfs_key ‖ nfs_key` (96 bytes) — the data-phase key.
    pub united_key: Vec<u8>,
    /// Secret: 64-byte PFS key (ML-KEM shared ‖ X25519 shared) — stored
    /// with the ticket for 0-RTT reuse.
    pub pfs_key: Vec<u8>,
    /// Data-phase AEAD (reference `c.AEAD`): context = the client's own
    /// PFS public material (1216 bytes), key = `UnitedKey`. Seals
    /// client→server frames.
    pub data_aead: StreamAead,
    /// Data-phase AEAD (reference `c.PeerAEAD`): context = the OPENED
    /// server PFS public plaintext (1120 bytes — the reference in-place
    /// `Open` overwrite makes the aliasing read back the plaintext, not
    /// the wire ciphertext), key = `UnitedKey`. Opens server→client
    /// frames; ALSO opens the ticket section (auto nonce 1) and the
    /// length section (auto nonce 2) in that order (12-49B).
    pub peer_aead: StreamAead,
}

impl std::fmt::Debug for PfsCompletion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PfsCompletion")
            .field("united_key", &"«redacted»")
            .field("pfs_key", &"«redacted»")
            .field("data_aead", &self.data_aead)
            .field("peer_aead", &self.peer_aead)
            .finish()
    }
}

/// Client instance state (reference `ClientInstance`).
pub struct ClientInstance {
    /// Raw configured key bytes (reference `NfsPKeysBytes`) — the XorMode
    /// obfuscation CTR keys.
    config_keys: Vec<Vec<u8>>,
    /// Typed relay keys (reference `NfsPKeys`).
    relay_keys: Vec<RelayKey>,
    /// `Hash32s[j] = BLAKE3-Sum256(configKey_j)` (reference `Init`).
    hash32s: Vec<[u8; RELAY_HASH_LEN]>,
    /// Σ(payload + 32) − 32 over the relays (reference `RelaysLength`).
    relays_length: usize,
    xor_mode: XorMode,
    /// 0 = `1rtt`, 1 = `0rtt` (reference `Seconds`).
    seconds: u32,
    /// Parsed padding spec (reference `PaddingLens` / `PaddingGaps`).
    padding: PaddingSpec,
    /// 0-RTT ticket state (reference RWLock-guarded fields).
    zero_rtt: Mutex<Option<ZeroRttState>>,
}

impl std::fmt::Debug for ClientInstance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Configured keys are public material, but keep the summary tight.
        f.debug_struct("ClientInstance")
            .field("relays", &self.relay_keys.len())
            .field("relays_length", &self.relays_length)
            .field("xor_mode", &self.xor_mode.as_u32())
            .field("seconds", &self.seconds)
            .field(
                "zero_rtt_stored",
                &self.zero_rtt.try_lock().is_ok_and(|g| g.is_some()),
            )
            .finish()
    }
}

impl ClientInstance {
    /// Parse and validate the client encryption settings (reference
    /// `Init`). Consumes the settings: the reference's "already
    /// initialized" error is structurally impossible here.
    ///
    /// # Errors
    /// [`Error::Config`] for an empty key list or an invalid ML-KEM-768
    /// encapsulation key (the reference `mlkem.NewEncapsulationKey768`
    /// failure path); [`Error::Config`] for a malformed padding spec.
    pub fn new(settings: ClientEncryptionSettings) -> Result<Self> {
        // Reference: "empty nfsPKeysBytes".
        if settings.keys.is_empty() {
            return Err(Error::config("empty nfsPKeysBytes"));
        }
        let mut config_keys = Vec::with_capacity(settings.keys.len());
        let mut relay_keys = Vec::with_capacity(settings.keys.len());
        let mut hash32s = Vec::with_capacity(settings.keys.len());
        let mut relays_length = 0usize;
        for key in &settings.keys {
            let raw: &[u8] = match key {
                ClientKeyMaterial::X25519(k) => {
                    // Reference: ecdh.X25519().NewPublicKey — length only.
                    relay_keys.push(RelayKey::X25519(*k));
                    relays_length += X25519_KEY_SIZE + RELAY_HASH_LEN;
                    &k[..]
                }
                ClientKeyMaterial::MlKem768(b) => {
                    // Reference: mlkem.NewEncapsulationKey768 — full
                    // validation of the encoded key.
                    let ek_arr = <KemKey<EncapsulationKey768> as TryFrom<&[u8]>>::try_from(&b[..])
                        .map_err(|_| Error::config("invalid ML-KEM-768 key length"))?;
                    let ek = EncapsulationKey768::new(&ek_arr)
                        .map_err(|_| Error::config("invalid ML-KEM-768 encapsulation key"))?;
                    relay_keys.push(RelayKey::MlKem768(Box::new(ek)));
                    relays_length += MLKEM768_CIPHERTEXT_LENGTH + RELAY_HASH_LEN;
                    b.as_slice()
                }
            };
            config_keys.push(raw.to_vec());
            // Reference: blake3.Sum256(k) — standard BLAKE3 of the raw key.
            hash32s.push(blake3::hash(raw).into());
        }
        // The last relay carries no hash slot.
        relays_length -= RELAY_HASH_LEN;
        let padding = padding::parse_padding(&settings.padding)?;
        Ok(Self {
            config_keys,
            relay_keys,
            hash32s,
            relays_length,
            xor_mode: settings.xor_mode,
            seconds: settings.seconds,
            padding,
            zero_rtt: Mutex::new(None),
        })
    }

    /// Record the ticket from a completed 1-RTT handshake (reference
    /// client.go:199-205). Gated exactly like the reference: stored only
    /// when the instance is configured for 0-RTT (`Seconds > 0`) and the
    /// server granted `seconds > 0`.
    ///
    /// `pfs_key` is the 64-byte PFS key, `ticket` the 16-byte ticket
    /// plaintext (`EncodeLength(seconds) ‖ rand`), both secret.
    pub fn record_ticket(&self, pfs_key: &[u8], ticket: &[u8], seconds: u16) {
        if self.seconds == 0 || seconds == 0 {
            return;
        }
        // Wall clock (reference: time.Now().Add — see ZeroRttState docs).
        let expire = SystemTime::now() + Duration::from_secs(u64::from(seconds));
        let state = ZeroRttState {
            expire,
            pfs_key: pfs_key.to_vec(),
            ticket: ticket.to_vec(),
        };
        // Mutex poisoning cannot occur in practice (the critical
        // sections never panic); recover the guard regardless — a stale
        // ticket only costs a 0-RTT reuse opportunity.
        let mut guard = self.zero_rtt.lock().unwrap_or_else(|e| e.into_inner());
        *guard = Some(state);
    }

    /// Expire the stored 0-RTT ticket — reference `CommonConn.Read`
    /// invalid-header path (client.go:107-113): on a 0-RTT connection a
    /// frame header that fails validation means the server rejected the
    /// ticket (expired/replayed) and answered with noise.
    ///
    /// The expiry applies ONLY while the stored ticket still belongs to
    /// the calling connection: another connection may have replaced the
    /// ticket with a fresher one in the meantime (reference guard
    /// `bytes.HasPrefix(c.UnitedKey, c.Client.PfsKey)` — `UnitedKey`
    /// starts with the connection's 64-byte PFS key, so the prefix test
    /// is equality of the stored key with the connection's key).
    pub fn invalidate_ticket(&self, pfs_key: &[u8]) {
        let mut guard = self.zero_rtt.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(state) = guard.as_mut()
            && state.pfs_key == pfs_key
        {
            // Expire = now: the next `prepare_hello` gate
            // (`now < expire`) fails and the full 1-RTT runs.
            state.expire = SystemTime::now();
        }
    }

    /// Assemble the client hello up to (but excluding) the first IO
    /// operation (reference `Handshake` client.go:80-164 minus the write
    /// loop's IO). Returns the sealed buffer / fragment plan (1-RTT) or
    /// the reusable `PreWrite` prefix (0-RTT ticket hit).
    ///
    /// # Errors
    /// [`Error::Crypto`] on CSPRNG failure or an X25519 agreement
    /// failure with a configured relay key (the reference aborts on
    /// `rand.Read` / ECDH errors).
    pub fn prepare_hello(&self) -> Result<ClientHelloPrep> {
        let use_aes = has_aes_gcm_hardware_support();
        let iv_and_relays = IV_LEN + self.relays_length;

        // Reference order: padding plan first (buffer sizing), then the
        // IV + relay chain, then the 0-RTT branch check.
        let plan = padding::create_padding(&self.padding)?;
        let padding_length = plan.length;
        let mut buffer = vec![0u8; iv_and_relays + PFS_KEY_EXCHANGE_LENGTH + padding_length];

        // IV (reference: rand.Read(iv)).
        aws_lc_rs::rand::fill(&mut buffer[..IV_LEN])
            .map_err(|_| Error::crypto("hello IV CSPRNG failure"))?;
        let mut iv = [0u8; IV_LEN];
        iv.copy_from_slice(&buffer[..IV_LEN]);

        // Relay chain (reference client.go:90-121).
        let mut nfs_key: Vec<u8> = Vec::with_capacity(X25519_KEY_SIZE);
        // The hash-slot CTR stream of the previous relay; its keystream
        // position carries over into the next payload's first 32 bytes.
        let mut last_ctr: Option<Aes256Ctr> = None;
        let mut off = 0usize;
        let last = self.relay_keys.len() - 1;
        for (j, key) in self.relay_keys.iter().enumerate() {
            let index = match key {
                RelayKey::X25519(peer) => {
                    // Reference: ecdh.X25519().GenerateKey + ECDH.
                    let private = PrivateKey::generate(&X25519)
                        .map_err(|_| Error::crypto("x25519 relay keygen"))?;
                    let public = private
                        .compute_public_key()
                        .map_err(|_| Error::crypto("x25519 relay public key"))?;
                    buffer[IV_LEN + off..IV_LEN + off + X25519_KEY_SIZE]
                        .copy_from_slice(public.as_ref());
                    nfs_key = x25519_agree(&private, peer)?;
                    X25519_KEY_SIZE
                }
                RelayKey::MlKem768(ek) => {
                    // Reference: k.Encapsulate() — random randomness via
                    // the aws-lc-rs CSPRNG (byte-equivalent distribution
                    // to the crate's encapsulate_with_rng path).
                    let mut m = [0u8; 32];
                    aws_lc_rs::rand::fill(&mut m)
                        .map_err(|_| Error::crypto("ML-KEM randomness CSPRNG failure"))?;
                    let m_arr: B32 = B32::try_from(&m[..])
                        .map_err(|_| Error::crypto("ML-KEM randomness length"))?;
                    let (ct, shared) = ek.encapsulate_deterministic(&m_arr);
                    buffer[IV_LEN + off..IV_LEN + off + MLKEM768_CIPHERTEXT_LENGTH]
                        .copy_from_slice(ct.as_slice());
                    nfs_key = shared.to_vec();
                    MLKEM768_CIPHERTEXT_LENGTH
                }
            };
            // XorMode > 0: config-key obfuscation of the payload.
            if self.xor_mode.as_u32() > 0 {
                let mut ctr = new_ctr(&self.config_keys[j], &iv)?;
                ctr.apply_keystream(&mut buffer[IV_LEN + off..IV_LEN + off + index]);
            }
            // "Irreplaceable" chain: continue the previous relay's stream.
            if let Some(ctr) = last_ctr.as_mut() {
                ctr.apply_keystream(&mut buffer[IV_LEN + off..IV_LEN + off + RELAY_HASH_LEN]);
            }
            if j == last {
                break;
            }
            // Hash slot for the next relay; the stream continues into the
            // next payload (reference client.go:118-120).
            let mut ctr = new_ctr(&nfs_key, &iv)?;
            let mut slot = self.hash32s[j + 1];
            ctr.apply_keystream(&mut slot);
            buffer[IV_LEN + off + index..IV_LEN + off + index + RELAY_HASH_LEN]
                .copy_from_slice(&slot);
            last_ctr = Some(ctr);
            off += index + RELAY_HASH_LEN;
        }

        let mut nfs_aead = StreamAead::new(&iv, &nfs_key, use_aes)?;

        // 0-RTT ticket reuse branch (reference client.go:124-140).
        if self.seconds > 0 {
            let stored = self.zero_rtt.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(state) = stored.as_ref() {
                // Reference gate: time.Now().Before(i.Expire).
                if SystemTime::now() < state.expire {
                    let base = iv_and_relays;
                    // Sealed length prefix: plaintext EncodeLength(32) —
                    // the sealed ticket section size.
                    let sealed_len = nfs_aead.seal(
                        None,
                        &codec::encode_length(SEALED_TICKET_LENGTH)[..],
                        &[],
                    )?;
                    buffer[base..base + SEALED_LENGTH_PREFIX].copy_from_slice(&sealed_len);
                    // Sealed ticket (16-byte plaintext → 32 bytes).
                    let sealed_ticket = nfs_aead.seal(None, &state.ticket, &[])?;
                    buffer[base + SEALED_LENGTH_PREFIX
                        ..base + SEALED_TICKET_LENGTH + SEALED_LENGTH_PREFIX]
                        .copy_from_slice(&sealed_ticket);
                    let pre_write =
                        buffer[..base + SEALED_TICKET_LENGTH + SEALED_LENGTH_PREFIX].to_vec();
                    let ticket_ctx = buffer[base + SEALED_LENGTH_PREFIX
                        ..base + SEALED_TICKET_LENGTH + SEALED_LENGTH_PREFIX]
                        .to_vec();
                    let mut united_key = state.pfs_key.clone();
                    united_key.extend_from_slice(&nfs_key);
                    return Ok(ClientHelloPrep {
                        iv,
                        use_aes,
                        xor_mode: self.xor_mode,
                        nfs_key,
                        nfs_aead,
                        mode: HelloMode::ZeroRtt {
                            pre_write,
                            ticket_ctx,
                            united_key,
                        },
                    });
                }
            }
        }

        // 1-RTT: PFS welding material (reference client.go:144-147).
        let mut seed = [0u8; MLKEM768_SEED_LENGTH];
        aws_lc_rs::rand::fill(&mut seed)
            .map_err(|_| Error::crypto("ML-KEM seed CSPRNG failure"))?;
        let seed_arr: Seed =
            Seed::try_from(&seed[..]).map_err(|_| Error::crypto("ML-KEM seed length"))?;
        let mlkem_dk = DecapsulationKey768::from_seed(seed_arr);
        let x25519_sk =
            PrivateKey::generate(&X25519).map_err(|_| Error::crypto("x25519 PFS keygen"))?;
        let mut pfs_public_key = Vec::with_capacity(MLKEM768_CLIENT_LENGTH + X25519_KEY_SIZE);
        pfs_public_key.extend_from_slice(mlkem_dk.encapsulation_key().to_bytes().as_slice());
        pfs_public_key.extend_from_slice(
            x25519_sk
                .compute_public_key()
                .map_err(|_| Error::crypto("x25519 PFS public key"))?
                .as_ref(),
        );

        // Sealed sections (reference client.go:142-151). Go's Seal
        // appends to dst; the port copies the sealed buffers in place.
        let base = iv_and_relays;
        let sealed_len = nfs_aead.seal(
            None,
            &codec::encode_length(PFS_KEY_EXCHANGE_LENGTH - SEALED_LENGTH_PREFIX)[..],
            &[],
        )?;
        buffer[base..base + SEALED_LENGTH_PREFIX].copy_from_slice(&sealed_len);
        let sealed_pfs = nfs_aead.seal(None, &pfs_public_key, &[])?;
        buffer[base + SEALED_LENGTH_PREFIX..base + PFS_KEY_EXCHANGE_LENGTH]
            .copy_from_slice(&sealed_pfs);

        let pfs_end = base + PFS_KEY_EXCHANGE_LENGTH;
        let sealed_plen = nfs_aead.seal(
            None,
            &codec::encode_length(padding_length - SEALED_LENGTH_PREFIX)[..],
            &[],
        )?;
        buffer[pfs_end..pfs_end + SEALED_LENGTH_PREFIX].copy_from_slice(&sealed_plen);
        let sealed_pbody = nfs_aead.seal(
            None,
            &buffer[pfs_end + SEALED_LENGTH_PREFIX..pfs_end + padding_length - TAG_LEN],
            &[],
        )?;
        buffer[pfs_end + SEALED_LENGTH_PREFIX..pfs_end + padding_length]
            .copy_from_slice(&sealed_pbody);

        // Fragment plan (reference client.go:153-154).
        let mut fragments = plan.lens.clone();
        fragments[0] += base + PFS_KEY_EXCHANGE_LENGTH;

        Ok(ClientHelloPrep {
            iv,
            use_aes,
            xor_mode: self.xor_mode,
            nfs_key,
            nfs_aead,
            mode: HelloMode::Full {
                buffer,
                fragments,
                gaps_ms: plan.gaps_ms,
                pfs_public_key,
                ephemeral: Box::new(EphemeralPfs {
                    mlkem_dk,
                    x25519_sk,
                }),
            },
        })
    }
}

impl ClientHelloPrep {
    /// Secret accessor for the last relay shared key (test/12-49B use).
    #[must_use]
    pub fn nfs_key(&self) -> &[u8] {
        &self.nfs_key
    }

    /// Complete the PFS welding of the 1-RTT read phase (reference
    /// client.go:159-188, crypto half — no IO): open the server PFS
    /// response under the explicit `MaxNonce`, decapsulate the ML-KEM
    /// part, agree the X25519 part, and build the data-phase AEAD pair.
    ///
    /// `encrypted_pfs_public_key` is the 1136-byte wire section
    /// (`ct(1088) ‖ x25519pub(32) ‖ tag(16)`).
    ///
    /// After this call the 12-49B layer opens, through
    /// [`PfsCompletion::peer_aead`] in order: the 32-byte ticket section
    /// (auto nonce 1 → 16-byte plaintext; `seconds` = the first 2
    /// plaintext bytes; ticket recording via
    /// [`ClientInstance::record_ticket`]), then the 18-byte length
    /// section (auto nonce 2 → 2-byte plaintext; the decoded length is
    /// the XorConn `inSkip` and the peer-padding drain size).
    ///
    /// # Errors
    /// [`Error::Crypto`] on a wrong-length response, AEAD authentication
    /// failure or an X25519 agreement failure with the server key.
    pub fn complete_pfs(&mut self, encrypted_pfs_public_key: &[u8]) -> Result<PfsCompletion> {
        let (pfs_public_key, ephemeral) = match &self.mode {
            HelloMode::Full {
                pfs_public_key,
                ephemeral,
                ..
            } => (pfs_public_key, ephemeral),
            HelloMode::ZeroRtt { .. } => {
                return Err(Error::crypto("complete_pfs on a 0-RTT hello"));
            }
        };
        if encrypted_pfs_public_key.len() != ENCRYPTED_PFS_LENGTH {
            return Err(Error::crypto("server PFS response length"));
        }
        // Reference client.go:170: explicit MaxNonce, state untouched.
        let server_pfs_public = self.nfs_aead.open(
            Some(&crate::encryption::MAX_NONCE),
            encrypted_pfs_public_key,
            &[],
        )?;
        // Opened plaintext: 1120 bytes = server mlkem ciphertext(1088) ‖
        // server x25519 public key(32).
        let ct = Ciphertext::<MlKem768>::try_from(&server_pfs_public[..MLKEM768_CIPHERTEXT_LENGTH])
            .map_err(|_| Error::crypto("server PFS ciphertext length"))?;
        // FIPS 203 implicit rejection: decapsulation never fails on key
        // mismatch (the reference metacubex Decapsulate error path only
        // covers length, handled by try_from above).
        let mlkem_shared = ephemeral.mlkem_dk.decapsulate(&ct);
        let x25519_shared = x25519_agree(
            &ephemeral.x25519_sk,
            &server_pfs_public[MLKEM768_CIPHERTEXT_LENGTH..],
        )?;
        let mut pfs_key = Vec::with_capacity(2 * X25519_KEY_SIZE);
        pfs_key.extend_from_slice(mlkem_shared.as_slice());
        pfs_key.extend_from_slice(&x25519_shared);
        let mut united_key = pfs_key.clone();
        united_key.extend_from_slice(&self.nfs_key);
        // Context wiring (the subtle part): the data AEAD context is the
        // client's OWN public material (1216 bytes); the peer AEAD
        // context is the server's material PLAINTEXT (1120 bytes — the
        // reference reads it back from the in-place-opened buffer, NOT
        // the wire ciphertext). Different lengths per direction prevent
        // cross-direction confusion (reference server.go comment).
        let data_aead = StreamAead::new(pfs_public_key, &united_key, self.use_aes)?;
        let peer_aead = StreamAead::new(&server_pfs_public, &united_key, self.use_aes)?;
        Ok(PfsCompletion {
            united_key,
            pfs_key,
            data_aead,
            peer_aead,
        })
    }
}

/// X25519 agreement with a configured relay key (reference
/// `privateKey.ECDH(k)`). Verified against the Go oracle (probe
/// oracle-p5, E6): the all-zero remote public key is rejected by both
/// stacks (Go: "low order point"; aws-lc-rs: agreement failure — both
/// fail closed, same accept/reject decision), and the all-0xff key is
/// accepted by both with byte-identical shared secrets. Configured
/// relay keys are operator-trusted material, and the fail-closed AEAD
/// layers downstream bound any remaining divergence.
fn x25519_agree(private_key: &PrivateKey, peer_public_key: &[u8]) -> Result<Vec<u8>> {
    let peer = UnparsedPublicKey::new(&X25519, peer_public_key.to_vec());
    agreement::agree(
        private_key,
        &peer,
        Error::crypto("x25519 agreement"),
        |secret| Ok(secret.to_vec()),
    )
    .map_err(|_| Error::crypto("x25519 agreement"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encryption::MAX_NONCE;

    // -- oracle helpers (Go probe oracle-p5/main.go; vectors.txt) ---------

    /// The probe's `inc(n)`: bytes 0..n.
    fn inc(n: usize) -> Vec<u8> {
        (0..n).map(|i| i as u8).collect()
    }

    /// The probe's `pattern(n)`: `(i*37 + 101) mod 251`.
    fn pattern(n: usize) -> Vec<u8> {
        (0..n)
            .map(|i| ((i as u32 * 37 + 101) % 251) as u8)
            .collect()
    }

    /// Oracle D1: ML-KEM-768 encapsulation key from seed pattern(64)
    /// (metacubex == Go stdlib bytes; probe oracle-p5/main.go).
    const D1_EK: &str = "ea07ccae46a7333686ced1cdd68cb6ab4170dd999939877a0e3a891e5a0b6fc8bdc259aea50c1a959596cb5531d94905b792220ac8280c37 \
c95396691ce330e33435ad75748626b74c311118eb25f8ea967fa84d5f613d750a0adad907783a47c36c6925522b3f10140c906d07519fa8 \
775f3e62143b95ba2ed200b9972d161548a1d23e728a83dce85db8037f171047233508c5fbac6f04a0f52a3a28d9912d471661a61844568c \
da9cac46ca0040d0c0a1985d43089d52f82cc47c1b6881c41a9110c5ac7d763998591c5e02c5cb4e766115b3a0a0a20f7bd2a9a7250bafe6 \
b10fb98bf5a03a5b37afa4784c0e2a40cbfcaf3f55c187518461100fa0ab9a39e09679b80d02787c95d12ffad16495017c5d38241221cb3a \
24903a15ad8727ca9dba2e655c88689c25fc143226e16cdcfc2186a7483632be2893407101362d396b3388ad9760063cb3362fd0257bea4c \
7bf47b86a44bd893cf049b3010b84d38a12091302809b27cb6d738c07b9c1114a3cf7a117c6b77c702072001280a0a864875c798f7a641e0 \
bab9c9754c369cf50a747065c851698a60764cc5156a8a702e3e18123a78625beb27a4c5cb65bbcb0bc23a40e5515b89971c144e5f204d90 \
e43b38281acfc919bc60cf369409d2d21de5ab21b2635add160d85425bbe3bb046f1292553cdadf7c434ca0384a53eee3b06bb4a6884582d \
5ea45b5a0c51f5b35329955bcff056596701f9a251d2a51d6382c6fd1a19860773f2ba35f9d44817b9cd245a43fb127132ea97842476db17 \
8be6aa27e4fc98d78b6edc4534a0975b87e979cd4a03e4305046d1c681fc5959ab9be413a10535146716283f280f64179b4d249cea3a5ed5 \
308175e65a55499fff772f4a35a4070ba816a9986da54a696188f69b515a19bda5babebda006deb3489095559d592704e8be1b79927aa455 \
e2450ae1f2aa455477108988b2d36282417d7469067436983ad6b3daa367f63938ab7b7d1b3967c981adac48a294bcb86a0bc8aa7784ac92 \
4a23f31e21743ffb34bf2b978f566a3f2e53a280257630acbe4e869af90361e60541323921c913bc5d9653fb101ebdb634ab1289560a3600 \
c3cd5b3a7c6f77ca3aeb93b86242d1fa13165c9852f8535e23c64a2cb1762abd4363a5bcf7259a757f2487421b4895a00131d0d3c85d9300 \
27037a0d2ab6694608e4b18cd1a5a7dd7285cfec5ee8c3cf0c44b0eae19b7b57bf9b961ef421b85515182f060ae477779c983ad7db6658b1 \
a9a2fb3c56c87b289870b6bbb9865c0e713306dd354f0ea587dff8c33190c73df2708dc95fd16b0900e9c9c81045579b6d4f4778cd3575dc \
12329ce7b103fa3d82e8c488fbab72826084aa946c4a6acf7821c2cabc13bcc040f90379c0345bcbadf51c255d6745fe1192b0805ca2652c \
0f19c1c0712d21f29d5f1b656745123bfcb0ea33a99b43871ed680de1ac5f95b02519169685676663bc6eab045b8a3c50988b593a461f445 \
8db622308f08108d62248462abaee8c560eba763986a7476761b887352a3a7b344a3cb75b706e40bfefb4c65a66135a26baac73c4ad484e4 \
047b31330dec27bc13856671b54264e32e6a9385d20549ecb28010a0c4c5b5583508a87390611a20722b1481a3e18988070ccb513fea3ec5 \
f85e69e6254f3946";

    fn hex_decode(s: &str) -> Vec<u8> {
        let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        assert_eq!(s.len() % 2, 0);
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    /// Oracle E0 priv1: inc(32) with RFC 7748 clamping applied.
    fn oracle_priv1() -> Vec<u8> {
        let mut k = inc(32);
        k[0] &= 248;
        k[31] &= 127;
        k[31] |= 64;
        k
    }

    /// Settings builder for tests.
    fn settings(
        keys: Vec<ClientKeyMaterial>,
        xor_mode: XorMode,
        seconds: u32,
        padding: &str,
    ) -> ClientEncryptionSettings {
        ClientEncryptionSettings {
            keys,
            xor_mode,
            seconds,
            padding: padding.to_string(),
        }
    }

    fn x25519_key(b: &[u8]) -> ClientKeyMaterial {
        let mut k = [0u8; X25519_KEY_SIZE];
        k.copy_from_slice(b);
        ClientKeyMaterial::X25519(k)
    }

    /// Oracle E1 public1 (from oracle E0 priv1).
    fn oracle_public1() -> Vec<u8> {
        hex_decode("8f40c5adb68f25624ae5b214ea767a6ec94d829d3d7b5e1ad1ba6f3e2138285f")
    }

    // -- oracle crypto vectors --------------------------------------------

    #[test]
    fn oracle_sum256_relay_hashes() {
        // A7: Sum256(inc(32)); A8: Sum256(pattern(1184)).
        let expected_a7: [u8; 32] =
            hex_decode("e528e95798037df410543d9f31e396ecdd458d71b157d6014398bae32fb56c65")
                .try_into()
                .unwrap();
        assert_eq!(blake3::hash(&inc(32)).as_bytes(), &expected_a7);
        let expected_a8: [u8; 32] =
            hex_decode("5bc0b79e4a9c409e108475cbd4e70eb3b0d4b043ba2656ef438ac2b860afcb9e")
                .try_into()
                .unwrap();
        assert_eq!(blake3::hash(&pattern(1184)).as_bytes(), &expected_a8);
    }

    #[test]
    fn oracle_x25519_vectors() {
        // E1/E2 public keys and E3 shared secret from the fixed clamped
        // private keys (oracle E0).
        let priv1 = PrivateKey::from_private_key(&X25519, &oracle_priv1())
            .map_err(|e| format!("{e:?}"))
            .unwrap();
        let priv2 = PrivateKey::from_private_key(&X25519, &pattern_clamped())
            .map_err(|e| format!("{e:?}"))
            .unwrap();
        assert_eq!(
            priv1.compute_public_key().unwrap().as_ref(),
            &oracle_public1()[..]
        );
        assert_eq!(
            priv2.compute_public_key().unwrap().as_ref(),
            &hex_decode("eb8dc62f74f0564dcb2f977468e6bdcb6a369c18a122925d5f5767b0b199c063")[..]
        );
        // E3: shared(1,2) — agreement in both directions.
        let shared = x25519_agree(&priv1, &oracle_public1_peer()).unwrap();
        assert_eq!(
            shared,
            hex_decode("f57983c23c3e977335d91326ab8a77dce84ea8ffd3902361abf91d4d6da2c31f")
        );
    }

    #[test]
    fn oracle_x25519_edge_public_keys_e6() {
        // E6 edge remote public keys (oracle probe oracle-p5, E6):
        // - all-zero: the reference Go rejects at ECDH time ("low order
        //   point"); aws-lc-rs fails the agreement as well — both fail
        //   closed (same accept/reject decision, internal reason
        //   differs);
        // - all-0xff: both stacks accept; the shared secret matches
        //   byte-for-byte.
        let priv1 = PrivateKey::from_private_key(&X25519, &oracle_priv1()).unwrap();
        assert!(x25519_agree(&priv1, &[0u8; 32]).is_err());
        let ff_shared = x25519_agree(&priv1, &[0xffu8; 32]).unwrap();
        assert_eq!(
            ff_shared,
            hex_decode("b7c00165f547d5da679dda0bda98e41ef283d0eb8959e8b7fbec591f1a0db64c")
        );
    }

    /// Oracle E0 priv2: pattern(32) clamped.
    fn pattern_clamped() -> Vec<u8> {
        let mut k = pattern(32);
        k[0] &= 248;
        k[31] &= 127;
        k[31] |= 64;
        k
    }

    /// The peer of priv1 for the E3 agreement test is public2.
    fn oracle_public1_peer() -> Vec<u8> {
        // E3 = shared(priv1, priv2); agree with priv2's PUBLIC key.
        hex_decode("eb8dc62f74f0564dcb2f977468e6bdcb6a369c18a122925d5f5767b0b199c063")
    }

    #[test]
    fn oracle_mlkem_vectors() {
        // D0 seed → D1 encapsulation key (metacubex == stdlib bytes).
        let seed_arr: Seed = Seed::try_from(&pattern(64)[..]).unwrap();
        let dk = DecapsulationKey768::from_seed(seed_arr);
        let ek_bytes = dk.encapsulation_key().to_bytes();
        assert_eq!(
            ek_bytes.as_slice(),
            &hex_decode(D1_EK)[..],
            "D1: ek from seed pattern(64)"
        );

        // D3: deterministic encapsulation with m = pattern(32).
        // NOTE: Go returns (shared, ciphertext); the Rust hazmat API
        // returns (ciphertext, shared).
        let mut m = [0u8; 32];
        m.copy_from_slice(&pattern(32));
        let m_arr: B32 = B32::try_from(&m[..]).unwrap();
        let (ct, shared) = dk.encapsulation_key().encapsulate_deterministic(&m_arr);
        assert_eq!(
            shared.as_slice(),
            &hex_decode("23eed7ccdd35466d845cb87878d190b862d608b0e6b02d33993568983c06e5c7")[..],
            "D3 shared"
        );
        assert_eq!(
            ct.as_slice(),
            &hex_decode(
                "5ad60de653a9dd312ad10d0e02e5198980c762c8ca878bc8fb165a268dfa7a4f85df4a55eec8e4dc413f5a28ee7ac7117c83639716c1108d \
75f1b382227c5b0bcff319491554d1c60dce163b9ae98e5e2360b674b7565b9ae94d4fa850dd7177d7373b6b78f95499703a192fc72d99fe \
08db69fe33f8f5e89f12e0553d9756b3891f3fc6fa048c3076723592cc6e29fbf4674c8d28ff5adc8d207957afe658fb65a90d8fdc9ae0a4 \
9f2d3b7d1dca5708cab242e5fdfcf2786bac17ed21f6e27849fd4c68601e40081789cb63856036c408ed88ef0a87774886112178e92b2d98 \
c3882f00ae37ad5efc87b021411bd07ffa036c04cee797d1497e0aa34e8f474e63d62e67fef83328750de292a81a50022ea67cb4577ff9d8 \
40d60b93ed697dc025c43e1f68e68b6adc3829a088c6d5cbb2f534c5e29fb6f96a112b82fc016d8d228f823951db0e6d7e57a130bfdf7bbc \
be936b6afc6dca996a8f9fc3ae987db721324c2816e63d9dda66c91a53e40b1cd61af65aae64866280d385e45e54d04f582bc5f9ecffca18 \
af5ca88603d8ce233baf4bc6e3118349355c1096b37572388ba144a96fa54f9a6394a89d4b653bf00e63e95979fbb8871d88e04824f655ff \
366138b6570b8950ee2dc53d941468423ba437beb453c869da30925e2fa50138e79db0699f7f620f76339561b2842186f358b60899357f10 \
1a9cbf26197bd9c4cc91911a3387c1d11e071c6512ccf932098d6ff58a844bffa67f942024571e5fffdf3c71b1d0b1cc0ae76216af4c9905 \
0ab16824c5efb81c8d16b55c2431a795479ceebf1ceafa5c9f85087b3e31d9d533fc645c659e88e00a1ac1bf13c2843cb6e63ee1a54017bc \
3ab7a87d08a8ef9963f21272bb61d0f983cb3ecd24b9843ae3f5350f91175254e2e64b43743413ea9e901001ff566d7e65ff465504a22628 \
c820b708d8a13f701029c50f384e01484e010230f97f794c37978daf19c5b1dff8bbd3800e4b9b065ca755688397423b59fbe8a77588276d \
751ce3a9b10578b1d7a3f5be17b2663bc89fa93380ba3e1e5333493d946386660fd254857aafb4aafbfb96f6cde26d1dc0271ca019f15c90 \
e418cdefbd2fbc7a0e2611b4585c30f1b33dc524387d47aecee6697876c6fb2bbb01a90047b0af856d8b4eddd36afd2d1c0515b53b432dd9 \
bfe1af8b38edba2a81109a9e9ee63377bbe02620b8d0760841d8d19a562ad1972f999918fa4b6c30320f5705006dcafdce376a9986be2905 \
4865921040754861be588993a7e2254418e80c55812000a4b878ca888e0370252b529f164f089817180219f580c15671de716293e0f9cbc4 \
d1f8c7329bbf5a3b4b1c6c89c9620870aa55b2a8e7956430c402c6afda8292d62d257168aeba97589baab76b96f6abe50d75f4a9f517e99c \
ed65190c0ec8bb18c855b8271544652150dc81b262dd39780683e8164136f534bd04b52ec542fd7ab345e697980da70412340c07c6f98e9b \
8add23951d107e0ef6af0c67c2791a491b1fb43fcd20e24b"
            )[..],
            "D3 ciphertext"
        );

        // D4: decapsulation round-trip (FIPS 203 implicit rejection:
        // infallible on key mismatch; length checked by try_from).
        let ct_arr = <Ciphertext<MlKem768> as TryFrom<&[u8]>>::try_from(ct.as_slice()).unwrap();
        assert_eq!(
            dk.decapsulate(&ct_arr).as_slice(),
            shared.as_slice(),
            "D4 round-trip"
        );
    }

    // -- Init parity -------------------------------------------------------

    #[test]
    fn init_parity_relay_layout_and_hashes() {
        // X25519 relay key = inc(32) (hash = A7 vector), ML-KEM relay
        // key = D1 ek bytes. relays_length = (32+32) + (1088+32) - 32.
        let ek_vec = hex_decode(D1_EK);
        let expected_ek_hash: [u8; 32] = blake3::hash(&ek_vec).into();
        let inst = ClientInstance::new(settings(
            vec![x25519_key(&inc(32)), ClientKeyMaterial::MlKem768(ek_vec)],
            XorMode::Native,
            0,
            "",
        ))
        .unwrap();
        assert_eq!(inst.relays_length, (32 + 32) + (1088 + 32) - 32);
        // Hash32s: A7 for the X25519 key; A8-style BLAKE3 for the ek.
        let expected_a7: [u8; 32] =
            hex_decode("e528e95798037df410543d9f31e396ecdd458d71b157d6014398bae32fb56c65")
                .try_into()
                .unwrap();
        assert_eq!(inst.hash32s[0], expected_a7);
        assert_eq!(inst.hash32s[1], expected_ek_hash);
        assert_eq!(inst.config_keys[0], inc(32));
    }

    #[test]
    fn init_rejects_empty_and_invalid_keys() {
        // Reference: "empty nfsPKeysBytes".
        assert!(ClientInstance::new(settings(vec![], XorMode::Native, 0, "")).is_err());
        // Invalid ML-KEM ek: wrong length. The reference
        // mlkem.NewEncapsulationKey768 validates the length only —
        // corrupted but correctly-sized bytes are accepted (FIPS 203
        // implicit rejection handles them at decapsulation time), so
        // the port matches that behaviour exactly.
        let bad = hex_decode(D1_EK);
        assert!(
            ClientInstance::new(settings(
                vec![ClientKeyMaterial::MlKem768(
                    bad[..MLKEM768_CLIENT_LENGTH - 1].to_vec()
                )],
                XorMode::Native,
                0,
                ""
            ))
            .is_err()
        );
    }

    // -- prepare_hello: relay recovery (Native mode) -----------------------

    #[test]
    fn prepare_hello_x25519_relay_recovery() {
        // Configured relay = oracle public1; the server side holds priv1.
        let inst = ClientInstance::new(settings(
            vec![x25519_key(&oracle_public1())],
            XorMode::Native,
            0,
            "",
        ))
        .unwrap();
        let prep = inst.prepare_hello().unwrap();
        assert_eq!(prep.iv.len(), IV_LEN);
        // Single Native relay: slot = raw ephemeral public key at
        // [16..48] (first + last relay: no obfuscation, no chain, no
        // hash slot — the last relay carries no trailing slot).
        let slot = &prep.mode_buffer()[IV_LEN..IV_LEN + X25519_KEY_SIZE];
        let server_priv = PrivateKey::from_private_key(&X25519, &oracle_priv1()).unwrap();
        let recovered = x25519_agree(&server_priv, slot).unwrap();
        assert_eq!(recovered, prep.nfs_key());
        // Buffer layout: iv(16) + relays(32: single x25519 relay, the
        // trailing hash slot is dropped) + pfs(1250) + padding. The
        // default spec's lens[0] (prob 100) always fires: >= 111.
        assert!(
            prep.mode_buffer().len() >= IV_LEN + inst.relays_length + PFS_KEY_EXCHANGE_LENGTH + 111
        );
    }

    #[test]
    fn prepare_hello_mlkem_relay_recovery() {
        // Configured relay = D1 ek (seed pattern(64)); server holds the seed.
        let ek_vec = hex_decode(D1_EK);
        let inst = ClientInstance::new(settings(
            vec![ClientKeyMaterial::MlKem768(ek_vec.clone())],
            XorMode::Native,
            0,
            "",
        ))
        .unwrap();
        let prep = inst.prepare_hello().unwrap();
        // Slot after the 16-byte IV (reference client.go:87-89).
        let slot = &prep.mode_buffer()[IV_LEN..IV_LEN + MLKEM768_CIPHERTEXT_LENGTH];
        let seed_arr: Seed = Seed::try_from(&pattern(64)[..]).unwrap();
        let dk = DecapsulationKey768::from_seed(seed_arr);
        let ct_arr = <Ciphertext<MlKem768> as TryFrom<&[u8]>>::try_from(slot).unwrap();
        assert_eq!(dk.decapsulate(&ct_arr).as_slice(), prep.nfs_key());
    }

    #[test]
    fn prepare_hello_relay_chain_positions() {
        // Two Native relays: X25519 (oracle public1) then ML-KEM (D1 ek).
        // Chain layout (reference client.go:92-121):
        //   [0:32]                 ephemeral pub1 (raw: first relay)
        //   [32:64]                hash slot = Hash32s[1] XOR ks(nfsKey1)[0:32]
        //   [64:64+1088]           ct XOR ks(nfsKey1)[32:64] on first 32 bytes
        let ek_vec = hex_decode(D1_EK);
        let inst = ClientInstance::new(settings(
            vec![
                x25519_key(&oracle_public1()),
                ClientKeyMaterial::MlKem768(ek_vec.clone()),
            ],
            XorMode::Native,
            0,
            "",
        ))
        .unwrap();
        assert_eq!(inst.relays_length, (64) + (1120) - 32);
        let prep = inst.prepare_hello().unwrap();
        let relays = &prep.mode_buffer()[16..16 + inst.relays_length];

        // Recover nfsKey1 from the ephemeral public key.
        let server_priv = PrivateKey::from_private_key(&X25519, &oracle_priv1()).unwrap();
        let nfs_key1 = x25519_agree(&server_priv, &relays[..32]).unwrap();

        // Keystream of CTR(nfsKey1, iv): 64 bytes cover slot + payload head.
        let mut ks = vec![0u8; 64];
        new_ctr(&nfs_key1, &prep.iv)
            .unwrap()
            .apply_keystream(&mut ks);

        // Hash slot decodes to Hash32s[1] = BLAKE3(configKey2).
        let mut slot_plain = relays[32..64].to_vec();
        for i in 0..32 {
            slot_plain[i] ^= ks[i];
        }
        assert_eq!(slot_plain, blake3::hash(&ek_vec).as_bytes());

        // Payload head decodes; the rest of the ct is untouched.
        let mut ct_plain = relays[64..].to_vec();
        for i in 0..32 {
            ct_plain[i] ^= ks[32 + i];
        }
        let seed_arr: Seed = Seed::try_from(&pattern(64)[..]).unwrap();
        let dk = DecapsulationKey768::from_seed(seed_arr);
        let ct_arr = <Ciphertext<MlKem768> as TryFrom<&[u8]>>::try_from(&ct_plain[..]).unwrap();
        // The final nfsKey (relay 2) must match the prep's secret.
        assert_eq!(dk.decapsulate(&ct_arr).as_slice(), prep.nfs_key());
    }

    #[test]
    fn prepare_hello_xorpub_obfuscation() {
        // XorPub mode: the payload is XORed with CTR(configured key, iv)
        // (reference client.go:109-111: NewCTR(i.NfsPKeysBytes[j], iv)) —
        // the obfuscation key IS the configured relay key.
        let config_key = oracle_public1();
        let inst = ClientInstance::new(settings(
            vec![x25519_key(&oracle_public1())],
            XorMode::XorPub,
            0,
            "",
        ))
        .unwrap();
        let prep = inst.prepare_hello().unwrap();
        let slot_obf = &prep.mode_buffer()[16..16 + X25519_KEY_SIZE];
        let mut slot = slot_obf.to_vec();
        new_ctr(&config_key, &prep.iv)
            .unwrap()
            .apply_keystream(&mut slot);
        let server_priv = PrivateKey::from_private_key(&X25519, &oracle_priv1()).unwrap();
        assert_eq!(x25519_agree(&server_priv, &slot).unwrap(), prep.nfs_key());
        // The obfuscated slot must differ from the raw public key.
        assert_ne!(slot_obf, oracle_public1().as_slice());
    }

    // -- prepare_hello: sealed sections + nonce choreography ---------------

    #[test]
    fn prepare_hello_seal_layout_and_nonce_state() {
        let inst = ClientInstance::new(settings(
            vec![x25519_key(&oracle_public1())],
            XorMode::Native,
            0,
            "100-111-1111",
        ))
        .unwrap();
        let prep = inst.prepare_hello().unwrap();
        let buffer = prep.mode_buffer();
        let base = 16 + inst.relays_length;

        // Nonce choreography: 4 auto seals → counter at 4 (reference
        // AEAD.Nonce increments before each use).
        let mut expected = [0u8; 12];
        expected[11] = 4;
        assert_eq!(prep.nfs_aead.nonce(), expected);

        // A fresh AEAD over (iv, nfsKey) verifies each sealed section at
        // its explicit sequence nonce.
        let mut verifier = StreamAead::new(&prep.iv, prep.nfs_key(), prep.use_aes).unwrap();
        // Section 1: sealed length = EncodeLength(1232).
        let len_plain = verifier
            .open(
                Some(&{
                    let mut n = [0u8; 12];
                    n[11] = 1;
                    n
                }),
                &buffer[base..base + SEALED_LENGTH_PREFIX],
                &[],
            )
            .unwrap();
        assert_eq!(
            len_plain,
            codec::encode_length(PFS_KEY_EXCHANGE_LENGTH - 18)
        );
        // Section 2: sealed PFS public key (1216 → 1232).
        let pfs_plain = verifier
            .open(
                Some(&{
                    let mut n = [0u8; 12];
                    n[11] = 2;
                    n
                }),
                &buffer[base + SEALED_LENGTH_PREFIX..base + PFS_KEY_EXCHANGE_LENGTH],
                &[],
            )
            .unwrap();
        assert_eq!(pfs_plain.len(), MLKEM768_CLIENT_LENGTH + X25519_KEY_SIZE);
        // Section 3: sealed padding length = EncodeLength(paddingLength-18).
        let pfs_end = base + PFS_KEY_EXCHANGE_LENGTH;
        let plen_plain = verifier
            .open(
                Some(&{
                    let mut n = [0u8; 12];
                    n[11] = 3;
                    n
                }),
                &buffer[pfs_end..pfs_end + SEALED_LENGTH_PREFIX],
                &[],
            )
            .unwrap();
        let padding_length = buffer.len() - pfs_end;
        assert_eq!(
            plen_plain,
            codec::encode_length(padding_length - SEALED_LENGTH_PREFIX)
        );
        // Section 4: sealed padding body.
        let body_plain = verifier
            .open(
                Some(&{
                    let mut n = [0u8; 12];
                    n[11] = 4;
                    n
                }),
                &buffer[pfs_end + SEALED_LENGTH_PREFIX..buffer.len()],
                &[],
            )
            .unwrap();
        // The reference seals zero-filled padding plaintext
        // (reference client.go:151: padding[18:paddingLength-16]).
        assert!(body_plain.iter().all(|&b| b == 0));
        assert_eq!(
            body_plain.len(),
            padding_length - SEALED_LENGTH_PREFIX - TAG_LEN
        );
    }

    #[test]
    fn prepare_hello_fragment_plan() {
        let inst = ClientInstance::new(settings(
            vec![x25519_key(&oracle_public1())],
            XorMode::Native,
            0,
            "100-111-1111",
        ))
        .unwrap();
        let prep = inst.prepare_hello().unwrap();
        let (fragments, gaps_ms) = match &prep.mode {
            HelloMode::Full {
                fragments, gaps_ms, ..
            } => (fragments.clone(), gaps_ms.clone()),
            _ => panic!("expected Full mode"),
        };
        // prob=100 gate always fires; single lens segment, no gaps.
        assert_eq!(fragments.len(), 1);
        assert!(gaps_ms.is_empty());
        let base = 16 + inst.relays_length + PFS_KEY_EXCHANGE_LENGTH;
        let l = fragments[0] - base;
        assert!((111..1111).contains(&l), "lens[0] = {l}");
        assert_eq!(prep.mode_buffer().len(), base + l);
    }

    // -- 0-RTT reuse path ---------------------------------------------------

    #[test]
    fn zero_rtt_reuse_and_expiry() {
        let inst = ClientInstance::new(settings(
            vec![x25519_key(&oracle_public1())],
            XorMode::Native,
            1, // 0rtt
            "",
        ))
        .unwrap();
        let pfs_key = vec![0xa5u8; 64];
        let ticket = vec![0x5au8; 16];
        inst.record_ticket(&pfs_key, &ticket, 60);

        // Unexpired ticket → PreWrite path.
        let prep = inst.prepare_hello().unwrap();
        let (pre_write, ticket_ctx, united_key) = match &prep.mode {
            HelloMode::ZeroRtt {
                pre_write,
                ticket_ctx,
                united_key,
            } => (pre_write.clone(), ticket_ctx.clone(), united_key.clone()),
            _ => panic!("expected ZeroRtt mode"),
        };
        // Layout (reference client.go:129-132): iv(16) + relays
        // (relays_length = 32: single x25519 relay, no trailing hash
        // slot) + sealed_length(18) + sealed_ticket(32).
        let base = IV_LEN + inst.relays_length;
        assert_eq!(
            pre_write.len(),
            base + SEALED_LENGTH_PREFIX + SEALED_TICKET_LENGTH
        );
        // Nonce choreography: 2 auto seals → counter at 2.
        let mut expected = [0u8; 12];
        expected[11] = 2;
        assert_eq!(prep.nfs_aead.nonce(), expected);
        // Sealed length plaintext = EncodeLength(32).
        let mut verifier = StreamAead::new(&prep.iv, prep.nfs_key(), prep.use_aes).unwrap();
        let len_plain = verifier
            .open(
                Some(&{
                    let mut n = [0u8; 12];
                    n[11] = 1;
                    n
                }),
                &pre_write[base..base + SEALED_LENGTH_PREFIX],
                &[],
            )
            .unwrap();
        assert_eq!(len_plain, codec::encode_length(SEALED_TICKET_LENGTH));
        // Sealed ticket plaintext = the recorded ticket.
        let ticket_plain = verifier
            .open(
                Some(&{
                    let mut n = [0u8; 12];
                    n[11] = 2;
                    n
                }),
                &pre_write[base + SEALED_LENGTH_PREFIX..],
                &[],
            )
            .unwrap();
        assert_eq!(ticket_plain, ticket);
        // ticket_ctx = the sealed ticket buffer (AEAD context,
        // reference client.go:133).
        assert_eq!(ticket_ctx, &pre_write[base + SEALED_LENGTH_PREFIX..]);
        // UnitedKey = stored pfs_key ‖ nfs_key.
        let mut expected_united = pfs_key.clone();
        expected_united.extend_from_slice(prep.nfs_key());
        assert_eq!(united_key, expected_united);

        // Expired ticket → full 1-RTT fallback.
        {
            let mut guard = inst.zero_rtt.lock().unwrap();
            let state = guard.as_mut().unwrap();
            state.expire = SystemTime::now() - Duration::from_secs(1);
        }
        let prep2 = inst.prepare_hello().unwrap();
        assert!(matches!(prep2.mode, HelloMode::Full { .. }));
    }

    #[test]
    fn record_ticket_gating() {
        // 1rtt instance: never stores.
        let inst1 = ClientInstance::new(settings(
            vec![x25519_key(&oracle_public1())],
            XorMode::Native,
            0,
            "",
        ))
        .unwrap();
        inst1.record_ticket(&[0u8; 64], &[0u8; 16], 60);
        assert!(inst1.zero_rtt.lock().unwrap().is_none());
        // 0rtt instance + seconds=0 from the server: never stores.
        let inst2 = ClientInstance::new(settings(
            vec![x25519_key(&oracle_public1())],
            XorMode::Native,
            1,
            "",
        ))
        .unwrap();
        inst2.record_ticket(&[0u8; 64], &[0u8; 16], 0);
        assert!(inst2.zero_rtt.lock().unwrap().is_none());
    }

    // -- complete_pfs: full welding round-trip ------------------------------

    #[test]
    fn complete_pfs_welding_roundtrip() {
        // Simulated server side: holds priv1 (oracle) for the relay and
        // generates its own ephemeral PFS keys.
        let inst = ClientInstance::new(settings(
            vec![x25519_key(&oracle_public1())],
            XorMode::Native,
            0,
            "100-111-1111",
        ))
        .unwrap();
        let mut prep = inst.prepare_hello().unwrap();
        let buffer = prep.mode_buffer().clone();
        let base = 16 + inst.relays_length;

        // Server opens the client's sealed PFS section (explicit nonce 2)
        // to obtain the client's public material.
        let mut server_view = StreamAead::new(&prep.iv, prep.nfs_key(), prep.use_aes).unwrap();
        let client_pfs_pub = server_view
            .open(
                Some(&{
                    let mut n = [0u8; 12];
                    n[11] = 2;
                    n
                }),
                &buffer[base + SEALED_LENGTH_PREFIX..base + PFS_KEY_EXCHANGE_LENGTH],
                &[],
            )
            .unwrap();
        assert_eq!(
            client_pfs_pub.len(),
            MLKEM768_CLIENT_LENGTH + X25519_KEY_SIZE
        );

        // Server PFS: encapsulate against the client's ML-KEM ek + agree
        // with the client's X25519 pub. (The server needs no decapsulation
        // key of its own: the shared secret arrives via the client's ek.)
        let client_ek_arr = <KemKey<EncapsulationKey768> as TryFrom<&[u8]>>::try_from(
            &client_pfs_pub[..MLKEM768_CLIENT_LENGTH],
        )
        .unwrap();
        let client_ek = EncapsulationKey768::new(&client_ek_arr).unwrap();
        let mut m = [0u8; 32];
        m.copy_from_slice(&pattern(32));
        let m_arr: B32 = B32::try_from(&m[..]).unwrap();
        let (server_ct, mlkem_shared) = client_ek.encapsulate_deterministic(&m_arr);

        let server_x25519_sk = PrivateKey::generate(&X25519).unwrap();
        let client_x25519_pub = &client_pfs_pub[MLKEM768_CLIENT_LENGTH..];
        let x25519_shared = x25519_agree(&server_x25519_sk, client_x25519_pub).unwrap();

        let mut server_pfs_pub = Vec::new();
        server_pfs_pub.extend_from_slice(server_ct.as_slice());
        server_pfs_pub.extend_from_slice(server_x25519_sk.compute_public_key().unwrap().as_ref());
        assert_eq!(
            server_pfs_pub.len(),
            MLKEM768_CIPHERTEXT_LENGTH + X25519_KEY_SIZE
        );

        // Server seals the response under the explicit MaxNonce.
        let mut server_nfs = StreamAead::new(&prep.iv, prep.nfs_key(), prep.use_aes).unwrap();
        let sealed_response = server_nfs
            .seal(Some(&MAX_NONCE), &server_pfs_pub, &[])
            .unwrap();
        assert_eq!(sealed_response.len(), ENCRYPTED_PFS_LENGTH);

        // Client completes the welding.
        let mut completion = prep.complete_pfs(&sealed_response).unwrap();

        // pfs_key = mlkem_shared ‖ x25519_shared (server-side order).
        let mut expected_pfs = Vec::new();
        expected_pfs.extend_from_slice(mlkem_shared.as_slice());
        expected_pfs.extend_from_slice(&x25519_shared);
        assert_eq!(completion.pfs_key, expected_pfs);
        // united_key = pfs_key ‖ nfs_key.
        let mut expected_united = expected_pfs.clone();
        expected_united.extend_from_slice(prep.nfs_key());
        assert_eq!(completion.united_key, expected_united);

        // Context wiring: data_aead mirrors over the client's OWN public
        // material (1216 bytes); peer_aead mirrors over the server's
        // material PLAINTEXT (1120 bytes).
        let mut data_mirror =
            StreamAead::new(&client_pfs_pub, &completion.united_key, prep.use_aes).unwrap();
        let ct = completion
            .data_aead
            .seal(None, b"client frame", b"hdr")
            .unwrap();
        assert_eq!(
            data_mirror.open(None, &ct, b"hdr").unwrap(),
            b"client frame"
        );
        let mut peer_mirror =
            StreamAead::new(&server_pfs_pub, &completion.united_key, prep.use_aes).unwrap();
        let ct2 = peer_mirror.seal(None, b"server frame", b"hdr2").unwrap();
        assert_eq!(
            completion.peer_aead.open(None, &ct2, b"hdr2").unwrap(),
            b"server frame"
        );

        // Wrong wire length fails closed.
        assert!(prep.complete_pfs(&sealed_response[..100]).is_err());
        // Tampered response fails closed (AEAD).
        let mut tampered = sealed_response.clone();
        tampered[0] ^= 0x01;
        assert!(prep.complete_pfs(&tampered).is_err());
    }

    // -- helpers shared by tests --------------------------------------------

    impl ClientHelloPrep {
        fn mode_buffer(&self) -> &Vec<u8> {
            match &self.mode {
                HelloMode::Full { buffer, .. } => buffer,
                HelloMode::ZeroRtt { pre_write, .. } => pre_write,
            }
        }
    }
}
