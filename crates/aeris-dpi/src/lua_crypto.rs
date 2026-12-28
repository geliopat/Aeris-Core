//! 10g-5а (D-g6): the residual crypto host family — parity
//! `lua.c:558-775` (reference `nfq2/lua.c` @b2be05b5b98):
//! `bcryptorandom`/`hash`/`aes`/`aes_gcm`/`aes_ctr`/`hkdf`.
//!
//! The six names LEFT the 10c stub list; registration happens in
//! `LuaRuntime::init_scripts` after `register_functions` (the
//! desync/timer family precedent). The family is STATELESS — no
//! holders, no engine wiring.
//!
//! # Decisions (D-g6-разрешение, 10g-5 DESIGN)
//!
//! 1. **HKDF** — RFC 5869 transcription parameterized by the digest
//!    (`hkdf.c` reference: IETF Trust code). NOT reuse of the QUIC
//!    core primitives (`quic.rs::hkdf_extract/hkdf_expand`): they are
//!    private and SHA256-hardened; the Lua surface requires SHA224.
//!    The 10e family stays untouched.
//! 2. **bcryptorandom** — `aws-lc-rs::rand::fill` (the aeris-dns DHCP
//!    CSPRNG precedent, D-30): the Windows OS class is BCryptGenRandom
//!    — the same class as the reference source (Cygwin getrandom →
//!    BCryptGenRandom; `helpers.c::fill_crypto_random_bytes`).
//! 3. **aes_gcm** — manual GCM (NIST SP 800-38D) over `ghash` +
//!    `aes`/`cipher`: the reference validates ANY non-zero IV length
//!    (`lua.c:689`), while `aes-gcm` 0.10.3 pins the nonce at compile
//!    time. Single path for all IV lengths (no dual semantics,
//!    AGENTS §3.3). The reference `gcm.c` (GRC, public domain) is the
//!    same specification; its partial-block trick — XOR only the
//!    `use_len` state bytes — IS the zero-pad XOR (state bytes beyond
//!    the data length are XORed with zero, i.e. unchanged).
//!
//! # Divergences (documented, unreachable in practice)
//!
//! - `gcm.c` truncates the IV-bit-length block to 32 bits (`PUT_UINT32_BE`)
//!   for IVs ≥ 512 MiB; this transcription keeps the full 64-bit form
//!   (the construction itself is proven equivalent: gcm.c ≡ NIST
//!   SP 800-38D ≡ aes-gcm init_ctr — J0 = GHASH(padded IV ||
//!   [0^8 || BE64(bits)]), the reference chunked loop is the same
//!   block sequence; verified against the NIST CAVS `gcmEncryptExtIV128`
//!   vectors via an independent spec-level simulation).
//! - `bcryptorandom` with an absurd length follows Rust allocation
//!   semantics (the reference raises a Lua memory error from
//!   `lua_newuserdata`); scripts pass small lengths.
//! - `unsupported hash type %s` prints the raw bytes up to the first
//!   NUL in the reference (`%s`); here the byte slice is truncated at
//!   the NUL and rendered lossily — exact parity for NUL-free names.
//! - Number coercion for `hash_type`/salt/ikm/info/in (aes_ctr) uses
//!   the shared `as_coerced_bytes` grammar (the documented `%.14g`
//!   divergence on non-integral floats — lua_runtime.rs).

use mlua::{Error as LuaError, Lua, MultiValue, Result as LuaResult, Value, Variadic};

use aes::{Aes128, Aes192, Aes256};
use cipher::{Block, BlockDecrypt, BlockEncrypt, KeyInit as _, KeyIvInit as _, StreamCipher as _};
use ctr::Ctr128BE;
use ghash::{GHash, universal_hash::UniversalHash};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha224, Sha256};

use crate::lua_runtime::{
    as_coerced_bytes, as_integer, as_strict_bytes, check_argc, check_argc_range, lua_toboolean,
};

/// Register the 10g-5а crypto family (replacing the six 10c stubs):
/// `bcryptorandom`/`hash`/`aes`/`aes_gcm`/`aes_ctr`/`hkdf` — parity
/// `lua.c:4517-4685` registry names.
pub fn register_crypto_functions(lua: &Lua) -> LuaResult<()> {
    let globals = lua.globals();
    let reg = |name: &str, f: mlua::Function| {
        globals
            .set(name, f)
            .unwrap_or_else(|e| panic!("register lua function {name}: {e}"));
    };

    // -- bcryptorandom (parity lua.c:570-590) -----------------------------
    reg("bcryptorandom", lua.create_function(bcryptorandom_fn)?);
    // -- hash (parity lua.c:624-645) ---------------------------------------
    reg("hash", lua.create_function(hash_fn)?);
    // -- aes (parity lua.c:647-672) ----------------------------------------
    reg("aes", lua.create_function(aes_fn)?);
    // -- aes_gcm (parity lua.c:674-712) ------------------------------------
    reg("aes_gcm", lua.create_function(aes_gcm_fn)?);
    // -- aes_ctr (parity lua.c:714-744) ------------------------------------
    reg("aes_ctr", lua.create_function(aes_ctr_fn)?);
    // -- hkdf (parity lua.c:746-775) ---------------------------------------
    reg("hkdf", lua.create_function(hkdf_fn)?);

    Ok(())
}

// ---------------------------------------------------------------------------
// bcryptorandom
// ---------------------------------------------------------------------------

/// `bcryptorandom(len)` → random string of `len` bytes (parity
/// lua.c:570-590): `len` < 0 → "bcryptorandom: invalid arg"; entropy
/// failure is FATAL — "could not get entropy bytes" (the reference
/// comment: "they expect us to give them crypto secure random blob").
/// `len` = 0 → empty string (the fill loop is skipped).
fn bcryptorandom_fn(lua: &Lua, args: Variadic<Value>) -> LuaResult<Value> {
    check_argc("bcryptorandom", args.len(), 1)?;
    let len = as_integer(&args[0])?;
    if len < 0 {
        return Err(LuaError::RuntimeError(
            "bcryptorandom: invalid arg".to_string(),
        ));
    }
    let len_us = len as usize;
    let mut buf = vec![0u8; len_us];
    // aws-lc-rs: the OS CSPRNG class on Windows is BCryptGenRandom —
    // the same class as the reference (Cygwin getrandom source).
    aws_lc_rs::rand::fill(&mut buf)
        .map_err(|_| LuaError::RuntimeError("could not get entropy bytes".to_string()))?;
    Ok(Value::String(lua.create_string(buf)?))
}

// ---------------------------------------------------------------------------
// hash
// ---------------------------------------------------------------------------

/// `hash(hash_type, data)` → raw digest bytes (parity lua.c:624-645):
/// `hash_type` is `luaL_checkstring` (COERCED — lua.c:631), `data` is
/// `lua_reqlstring` (STRICT — lua.c:635); "sha256" → 32 bytes,
/// "sha224" → 28 bytes, otherwise "unsupported hash type %s"
/// (lua_hash_type, lua.c:558-568 — shared with `hkdf`). The reference
/// "hash failure" branch (USHA errors) is unreachable for the fixed
/// algorithm set.
fn hash_fn(lua: &Lua, args: Variadic<Value>) -> LuaResult<Value> {
    check_argc("hash", args.len(), 2)?;
    let hash_type = as_coerced_bytes(&args[0])?;
    let data = as_strict_bytes(&args[1])?;
    let digest: Vec<u8> = match hash_type.as_slice() {
        b"sha256" => Sha256::digest(data).to_vec(),
        b"sha224" => Sha224::digest(data).to_vec(),
        _ => return Err(unsupported_hash_type(&hash_type)),
    };
    Ok(Value::String(lua.create_string(digest)?))
}

/// Parity `luaL_error(L, "unsupported hash type %s", ...)` (lua.c:566):
/// `%s` stops at the first NUL — truncate there, render lossily.
fn unsupported_hash_type(hash_type: &[u8]) -> LuaError {
    let cstr = hash_type.split(|b| *b == 0).next().unwrap_or(&[]);
    LuaError::RuntimeError(format!(
        "unsupported hash type {}",
        String::from_utf8_lossy(cstr)
    ))
}

// ---------------------------------------------------------------------------
// aes (single-block ECB)
// ---------------------------------------------------------------------------

/// `aes(bEncrypt, key, in)` → one AES-ECB block (parity lua.c:647-672):
/// `bEncrypt` — `lua_toboolean`; key STRICT 16/24/32; input STRICT
/// exactly 16. The reference nil-on-failure branch (aes_setkey/
/// aes_cipher errors) is unreachable after the length validation —
/// AES never fails on a valid key size.
fn aes_fn(lua: &Lua, args: Variadic<Value>) -> LuaResult<Value> {
    check_argc("aes", args.len(), 3)?;
    let encrypt = lua_toboolean(args.first());
    let key = as_strict_bytes(&args[1])?;
    if key.len() != 16 && key.len() != 24 && key.len() != 32 {
        return Err(LuaError::RuntimeError(format!(
            "aes: wrong key length {}. should be 16,24,32.",
            key.len()
        )));
    }
    let input = as_strict_bytes(&args[2])?;
    if input.len() != 16 {
        return Err(LuaError::RuntimeError(format!(
            "aes: wrong data length {}. should be 16.",
            input.len()
        )));
    }
    let block: [u8; 16] = input.try_into().expect("length validated above");
    let out = aes_block(&key, &block, !encrypt);
    Ok(Value::String(lua.create_string(out)?))
}

// ---------------------------------------------------------------------------
// aes_gcm (manual NIST SP 800-38D construction)
// ---------------------------------------------------------------------------

/// `aes_gcm(bEncrypt, key, iv, in, [aad])` → (out, atag) (parity
/// lua.c:674-712): argc 4..5; key STRICT 16/24/32; iv STRICT
/// non-zero — ANY length (the reference validates `!iv_len` only);
/// input STRICT any length; aad — 5th argument, nil/absent → none.
/// The tag is ALWAYS computed over the ciphertext side (parity
/// gcm.c:342-367: encrypt hashes `out`, decrypt hashes `input`) —
/// verification is the script's job (the reference does not compare
/// the tag either). The reference (nil, nil)-on-failure branch is
/// unreachable after the validation (GCM never fails on valid
/// parameters).
fn aes_gcm_fn(lua: &Lua, args: Variadic<Value>) -> LuaResult<MultiValue> {
    check_argc_range("aes_gcm", args.len(), 4, 5)?;
    let encrypt = lua_toboolean(args.first());
    let key = as_strict_bytes(&args[1])?;
    if key.len() != 16 && key.len() != 24 && key.len() != 32 {
        return Err(LuaError::RuntimeError(format!(
            "aes_gcm: wrong key length {}. should be 16,24,32.",
            key.len()
        )));
    }
    let iv = as_strict_bytes(&args[2])?;
    if iv.is_empty() {
        return Err(LuaError::RuntimeError(
            "aes_gcm: zero iv length".to_string(),
        ));
    }
    let input = as_strict_bytes(&args[3])?;
    // parity lua_isnoneornil(L,5): none (argc < 5) or explicit nil.
    let aad = match args.get(4) {
        None | Some(Value::Nil) => None,
        Some(v) => Some(as_strict_bytes(v)?),
    };
    let (out, tag) = gcm_crypt(encrypt, &key, &iv, &input, aad.as_deref());
    Ok(MultiValue::from_vec(vec![
        Value::String(lua.create_string(out)?),
        Value::String(lua.create_string(tag)?),
    ]))
}

/// GCM per NIST SP 800-38D — transcription of the `gcm.c` semantics
/// (GRC public-domain reference implements the same specification):
/// H = E_K(0^128); J0 = IV||0^31||1 for a 96-bit IV, otherwise
/// GHASH_H(IV||0^s||[len(IV)]_64); C = GCTR_{inc32}(J0, P);
/// tag = E_K(J0) XOR GHASH_H(A||0^v||Cside||0^u||[len(A)]_64||
/// [len(Cside)]_64) — Cside is the ciphertext side (out for encrypt,
/// input for decrypt; parity gcm.c:342-367).
fn gcm_crypt(
    encrypt: bool,
    key: &[u8],
    iv: &[u8],
    input: &[u8],
    aad: Option<&[u8]>,
) -> (Vec<u8>, [u8; 16]) {
    let h = aes_block(key, &[0u8; 16], false);

    // J0 (parity gcm.c:271-290; construction proof: gcm.c ≡ NIST
    // SP 800-38D ≡ aes-gcm init_ctr — the length field is a FULL
    // 16-byte block [0^8 || BE64(len(IV)*8)] appended AFTER the
    // padded IV, NOT 8 bytes merged into the padding). The gcm.c
    // BE32 truncation differs only for IV ≥ 512 MiB — unreachable.
    let j0: [u8; 16] = if iv.len() == 12 {
        let mut j = [0u8; 16];
        j[..12].copy_from_slice(iv);
        j[15] = 1;
        j
    } else {
        let mut buf = iv.to_vec();
        pad16(&mut buf);
        let mut lenblock = [0u8; 16];
        lenblock[8..].copy_from_slice(&((iv.len() as u64) * 8).to_be_bytes());
        buf.extend_from_slice(&lenblock);
        ghash_block(&h, &buf)
    };
    let base_ectr = aes_block(key, &j0, false);

    // GCTR with the inc32 counter (parity gcm.c:330-373).
    let mut out = vec![0u8; input.len()];
    let mut counter = j0;
    for (out_chunk, in_chunk) in out.chunks_mut(16).zip(input.chunks(16)) {
        gcm_inc32(&mut counter);
        let ks = aes_block(key, &counter, false);
        for ((o, i), k) in out_chunk.iter_mut().zip(in_chunk).zip(ks.iter()) {
            *o = i ^ k;
        }
    }

    // Tag over (A || Cside || length blocks) (parity gcm.c:385-411).
    // Both-empty inputs degenerate to tag = E_K(J0): GHASH over the
    // zero length blocks is zero (gcm_finish:398 skips the block —
    // mathematically identical).
    let aad = aad.unwrap_or(&[]);
    let cside: &[u8] = if encrypt { &out } else { input };
    let mut gh = Vec::with_capacity(aad.len() + 16 + cside.len() + 32);
    gh.extend_from_slice(aad);
    pad16(&mut gh);
    gh.extend_from_slice(cside);
    pad16(&mut gh);
    gh.extend_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
    gh.extend_from_slice(&((cside.len() as u64) * 8).to_be_bytes());
    let s = ghash_block(&h, &gh);
    let mut tag = [0u8; 16];
    for i in 0..16 {
        tag[i] = base_ectr[i] ^ s[i];
    }
    (out, tag)
}

/// Increment the rightmost 32 bits of the counter (parity gcm.c:335 —
/// NIST inc32: the carry beyond bit 96 is DROPPED; contrast the FULL
/// 128-bit increment of aes-ctr.c, which is `ctr::Ctr128BE`).
fn gcm_inc32(counter: &mut [u8; 16]) {
    for b in counter[12..].iter_mut().rev() {
        let (sum, overflowed) = b.overflowing_add(1);
        *b = sum;
        if !overflowed {
            break;
        }
    }
}

/// Zero-pad up to a 16-byte block.
fn pad16(v: &mut Vec<u8>) {
    let rem = v.len() % 16;
    if rem != 0 {
        v.resize(v.len() + 16 - rem, 0);
    }
}

/// GHASH_H over `data` (a multiple of 16 by construction — the
/// padding and length blocks are appended by the callers).
fn ghash_block(h: &[u8; 16], data: &[u8]) -> [u8; 16] {
    debug_assert!(data.len().is_multiple_of(16));
    let key = ghash::Key::clone_from_slice(h);
    let mut g = GHash::new(&key);
    // update_padded zero-pads the tail — a no-op here (data is
    // block-aligned); kept for the trait's byte-oriented ergonomics.
    g.update_padded(data);
    let block = g.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&block);
    out
}

// ---------------------------------------------------------------------------
// aes_ctr
// ---------------------------------------------------------------------------

/// `aes_ctr(key, iv, in)` → keystream XOR (parity lua.c:714-744):
/// key STRICT 16/24/32; iv STRICT exactly 16; input —
/// `luaL_checklstring` (COERCED — lua.c:732, the only coerced slot of
/// the family). AES-CTR: the 16-byte big-endian counter starts AT the
/// IV with the FULL 128-bit increment (aes-ctr.c:33-36 `ctr_increment`
/// — contrast the GCM inc32), which is exactly `ctr::Ctr128BE`. The
/// reference nil-on-failure branch is unreachable after validation.
fn aes_ctr_fn(lua: &Lua, args: Variadic<Value>) -> LuaResult<Value> {
    check_argc("aes_ctr", args.len(), 3)?;
    let key = as_strict_bytes(&args[0])?;
    if key.len() != 16 && key.len() != 24 && key.len() != 32 {
        return Err(LuaError::RuntimeError(format!(
            "aes_ctr: wrong key length {}. should be 16,24,32.",
            key.len()
        )));
    }
    let iv = as_strict_bytes(&args[1])?;
    if iv.len() != 16 {
        return Err(LuaError::RuntimeError(format!(
            "aes_ctr: wrong iv length {}. should be 16.",
            iv.len()
        )));
    }
    let input = as_coerced_bytes(&args[2])?;
    // key/iv lengths validated above — new_from_slices cannot fail.
    let mut out = input;
    match key.len() {
        16 => Ctr128BE::<Aes128>::new_from_slices(&key, &iv)
            .expect("key/iv validated above")
            .apply_keystream(&mut out),
        24 => Ctr128BE::<Aes192>::new_from_slices(&key, &iv)
            .expect("key/iv validated above")
            .apply_keystream(&mut out),
        _ => Ctr128BE::<Aes256>::new_from_slices(&key, &iv)
            .expect("key/iv validated above")
            .apply_keystream(&mut out),
    }
    Ok(Value::String(lua.create_string(out)?))
}

// ---------------------------------------------------------------------------
// hkdf
// ---------------------------------------------------------------------------

/// `hkdf(hash_type, salt, ikm, info, okm_len)` → OKM string (parity
/// lua.c:746-775): `hash_type` — `luaL_checkstring` (COERCED,
/// lua.c:754); salt/ikm/info — explicit nil → NULL (RFC defaults:
/// salt → HashLen zeros, info → empty; hkdf.c:100-107/151-154 — the
/// nil-vs-empty distinction is unobservable for the 64-byte HMAC
/// block), anything else coerced (`luaL_checklstring`); `okm_len` —
/// checkinteger, < 0 → "hkdf: invalid arg". RFC 5869 bounds
/// (hkdf.c:155-161): okm_len = 0 or N > 255 → shaBadParam → NIL (not
/// an error).
fn hkdf_fn(lua: &Lua, args: Variadic<Value>) -> LuaResult<Value> {
    check_argc("hkdf", args.len(), 5)?;
    let hash_type = as_coerced_bytes(&args[0])?;
    // parity lua.c:757-761: LUA_TNIL → NULL, otherwise checklstring.
    let nil_or_coerced = |idx: usize| -> LuaResult<Option<Vec<u8>>> {
        match &args[idx] {
            Value::Nil => Ok(None),
            v => Ok(Some(as_coerced_bytes(v)?)),
        }
    };
    let salt = nil_or_coerced(1)?;
    let ikm = nil_or_coerced(2)?;
    let info = nil_or_coerced(3)?;
    let okm_len = as_integer(&args[4])?;
    if okm_len < 0 {
        return Err(LuaError::RuntimeError("hkdf: invalid arg".to_string()));
    }
    let okm_len_us = okm_len as usize;
    // parity lua.c:759: ikm NULL → пустое сообщение HMAC.
    let ikm_bytes: &[u8] = ikm.as_deref().unwrap_or(&[]);
    let kind = match hash_type.as_slice() {
        b"sha256" => HashKind::Sha256,
        b"sha224" => HashKind::Sha224,
        _ => return Err(unsupported_hash_type(&hash_type)),
    };
    hkdf_okm(
        lua,
        kind,
        salt.as_deref(),
        ikm_bytes,
        info.as_deref(),
        okm_len_us,
    )
}

/// The digest choice of the `hash`/`hkdf` surface (parity
/// `lua_hash_type`, lua.c:558-568). Concrete dispatch instead of a
/// generic `<D: Digest>`: `hmac` 0.12 requires `D: CoreProxy` for
/// `HmacCore<D>: BlockSizeUser` — an implementer trait not reachable
/// from this crate's dependency set (the quic.rs precedent pins the
/// concrete `Hmac<Sha256>`).
#[derive(Clone, Copy)]
enum HashKind {
    Sha224,
    Sha256,
}

impl HashKind {
    /// HashLen in bytes (FIPS 180-4: SHA-224 → 28, SHA-256 → 32).
    fn hash_len(self) -> usize {
        match self {
            HashKind::Sha224 => 28,
            HashKind::Sha256 => 32,
        }
    }

    /// The extract/expand HMAC primitive (hkdf.c `hmac`).
    fn hmac(self, key: &[u8], msg: &[u8]) -> Vec<u8> {
        match self {
            HashKind::Sha224 => hmac_sha224(key, msg),
            HashKind::Sha256 => hmac_sha256(key, msg),
        }
    }
}

/// RFC 5869 extract+expand over `kind` (hkdf.c transcription —
/// D-g6-разрешение 1: NOT the QUIC-core primitives, they are private
/// and SHA256-hardened). Returns NIL for the RFC bound violations
/// (okm_len = 0, N > 255 — hkdf.c:155-161); the prk_len bound is
/// unreachable (the PRK is always HashLen).
fn hkdf_okm(
    lua: &Lua,
    kind: HashKind,
    salt: Option<&[u8]>,
    ikm: &[u8],
    info: Option<&[u8]>,
    okm_len: usize,
) -> LuaResult<Value> {
    let hash_len = kind.hash_len();
    // RFC 5869 bounds (hkdf.c:155-161) — saturating division: an
    // absurd okm_len must reach the N > 255 nil, not overflow.
    let n = okm_len
        .saturating_div(hash_len)
        .saturating_add(usize::from(!okm_len.is_multiple_of(hash_len)));
    if okm_len == 0 || n > 255 {
        return Ok(Value::Nil);
    }
    // Extract: PRK = HMAC(salt_or_zeros, IKM) (hkdf.c:100-107). The
    // nil salt becomes HashLen zeros; HMAC key normalization makes
    // nil-vs-empty unobservable (block size 64).
    let salt_key: Vec<u8> = salt.map_or(vec![0u8; hash_len], |s| s.to_vec());
    let prk = kind.hmac(&salt_key, ikm);
    // Expand: T(0) = empty; T(i) = HMAC(PRK, T(i-1)||info||i)
    // (hkdf.c:163-177); N ≤ 255 — the counter byte cannot wrap.
    let info = info.unwrap_or(&[]);
    let mut okm = Vec::with_capacity(okm_len);
    let mut t: Vec<u8> = Vec::new();
    for i in 1u8..=n as u8 {
        let mut msg = Vec::with_capacity(t.len() + info.len() + 1);
        msg.extend_from_slice(&t);
        msg.extend_from_slice(info);
        msg.push(i);
        t = kind.hmac(&prk, &msg);
        let take = if usize::from(i) < n {
            hash_len
        } else {
            okm_len - okm.len()
        };
        okm.extend_from_slice(&t[..take]);
    }
    Ok(Value::String(lua.create_string(okm)?))
}

/// HMAC-SHA-256/224 over `msg` with an arbitrary-length key (hkdf.c
/// `hmac` primitive). `Hmac::new_from_slice` never fails on length —
/// the expect documents the invariant (quic.rs precedent: the same
/// fully-qualified call).
fn hmac_sha256(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(msg);
    mac.finalize().into_bytes().to_vec()
}

fn hmac_sha224(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut mac = <Hmac<Sha224> as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(msg);
    mac.finalize().into_bytes().to_vec()
}

// ---------------------------------------------------------------------------
// shared AES primitive
// ---------------------------------------------------------------------------

/// Single-block AES (parity `aes_cipher`, aes.c — table-driven,
/// ENCRYPT/DECRYPT selectable). The key length MUST be 16/24/32 —
/// validated by every caller before reaching here (the `_` arm is an
/// invariant guard, not a reachable branch).
fn aes_block(key: &[u8], block: &[u8; 16], decrypt: bool) -> [u8; 16] {
    let mut out = [0u8; 16];
    match key.len() {
        16 => {
            let c = Aes128::new_from_slice(key).expect("AES-128 key length validated by caller");
            let mut b: Block<Aes128> = (*block).into();
            if decrypt {
                c.decrypt_block(&mut b);
            } else {
                c.encrypt_block(&mut b);
            }
            out.copy_from_slice(&b);
        }
        24 => {
            let c = Aes192::new_from_slice(key).expect("AES-192 key length validated by caller");
            let mut b: Block<Aes192> = (*block).into();
            if decrypt {
                c.decrypt_block(&mut b);
            } else {
                c.encrypt_block(&mut b);
            }
            out.copy_from_slice(&b);
        }
        _ => {
            let c = Aes256::new_from_slice(key).expect("AES-256 key length validated by caller");
            let mut b: Block<Aes256> = (*block).into();
            if decrypt {
                c.decrypt_block(&mut b);
            } else {
                c.encrypt_block(&mut b);
            }
            out.copy_from_slice(&b);
        }
    }
    out
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------
// Vector provenance (also recorded in the 10g-5а CLOSED journal entry):
// - HKDF: RFC 5869 A.1-A.3 (official values, cross-checked against the
//   RFC text by the generator); the SHA-224 cases were generated with
//   python cryptography 51.0.1 (OpenSSL backend — independent of the
//   RustCrypto stack used here).
// - GCM: NIST CAVS `gcmEncryptExtIV128.rsp` vectors (ivlen 1 byte /
//   128 bytes — provenance: the aes-gcm 0.10.3 crate tests); the rest
//   via OpenSSL + an independent spec-level SP 800-38D simulation
//   (construction proof: gcm.c ≡ NIST ≡ spec for all tested lengths).
// - CTR: SP 800-38A F.5.1 (published); the rest via OpenSSL.
// - ECB: FIPS 197 C.1 (published, cross-checked); AES-192/256 via
//   OpenSSL.
// - SHA: FIPS 180-4 ("abc", empty — published).
#[cfg(test)]
mod tests {
    use mlua::{Error as LuaError, Lua, MultiValue, Value};

    use super::{aes_block, gcm_crypt, gcm_inc32, pad16, register_crypto_functions};

    fn unhex(s: &str) -> Vec<u8> {
        assert!(s.len().is_multiple_of(2));
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
            .collect()
    }

    fn bytes_range(n: usize) -> Vec<u8> {
        (0..n as u8).collect()
    }

    /// Lua string literal with \xNN escapes for the binary bytes
    /// (printable ASCII stays raw; `"`/`\`/newline escaped).
    fn bytes_lit(b: &[u8]) -> String {
        let mut s = String::from("\"");
        for &c in b {
            match c {
                b'"' => s.push_str("\\\""),
                b'\\' => s.push_str("\\\\"),
                b'\n' => s.push_str("\\n"),
                0x20..=0x7e => s.push(c as char),
                _ => s.push_str(&format!("\\x{c:02x}")),
            }
        }
        s.push('"');
        s
    }

    /// Bare runtime text (the tests.rs err_text discipline: host
    /// errors raised inside a chunk arrive wrapped in CallbackError).
    fn err_text(e: &LuaError) -> String {
        match e {
            LuaError::CallbackError { cause, .. } => err_text(cause),
            LuaError::RuntimeError(s) => s.clone(),
            other => other.to_string(),
        }
    }

    /// Bare runtime with ONLY the crypto family registered (no engine
    /// wiring — the family is stateless).
    fn rt() -> Lua {
        let lua = Lua::new();
        register_crypto_functions(&lua).expect("register crypto functions");
        lua
    }

    fn as_bytes(v: &Value) -> Vec<u8> {
        match v {
            Value::String(s) => s.as_bytes().to_vec(),
            other => panic!("expected string, got {}", other.type_name()),
        }
    }

    fn eval_string(lua: &Lua, src: &str) -> Vec<u8> {
        let v: Value = lua
            .load(src)
            .eval()
            .unwrap_or_else(|e| panic!("eval {src}: {}", err_text(&e)));
        as_bytes(&v)
    }

    fn eval_err(lua: &Lua, src: &str) -> String {
        match lua.load(src).eval::<Value>() {
            Err(e) => err_text(&e),
            Ok(v) => panic!("expected an error for {src}, got {v:?}"),
        }
    }

    fn eval_nil(lua: &Lua, src: &str) {
        match lua.load(src).eval::<Value>() {
            Ok(Value::Nil) => {}
            Ok(other) => panic!("expected nil for {src}, got {other:?}"),
            Err(e) => panic!("eval {src}: {}", err_text(&e)),
        }
    }

    /// (out, atag) — the aes_gcm two-value surface.
    fn eval_gcm(lua: &Lua, src: &str) -> (Vec<u8>, Vec<u8>) {
        let mv: MultiValue = lua
            .load(src)
            .eval()
            .unwrap_or_else(|e| panic!("eval {src}: {}", err_text(&e)));
        let mut it = mv.into_iter();
        let first = it.next().expect("first return value");
        let second = it.next().expect("second return value");
        (as_bytes(&first), as_bytes(&second))
    }

    // -- registration surface ------------------------------------------------

    #[test]
    fn all_six_names_registered() {
        let lua = rt();
        for name in ["bcryptorandom", "hash", "aes", "aes_gcm", "aes_ctr", "hkdf"] {
            let v: Value = lua
                .globals()
                .get(name)
                .unwrap_or_else(|e| panic!("get {name}: {e}"));
            assert!(matches!(v, Value::Function(_)), "{name} is not a function");
        }
    }

    // -- bcryptorandom ---------------------------------------------------------

    #[test]
    fn bcryptorandom_shapes() {
        let lua = rt();
        // len = 0 → empty string (parity: the fill loop is skipped).
        assert!(eval_string(&lua, "return bcryptorandom(0)").is_empty());
        // length + non-repetition (collision probability ~ 2^-64).
        let a = eval_string(&lua, "return bcryptorandom(16)");
        let b = eval_string(&lua, "return bcryptorandom(16)");
        assert_eq!(a.len(), 16);
        assert_ne!(a, b);
        // negative length → the reference error text.
        assert_eq!(
            eval_err(&lua, "return bcryptorandom(-1)"),
            "bcryptorandom: invalid arg"
        );
        // non-integral float → the shared as_integer grammar.
        assert_eq!(
            eval_err(&lua, "return bcryptorandom(1.5)"),
            "number has no integer representation"
        );
        // wrong type.
        assert_eq!(
            eval_err(&lua, "return bcryptorandom('x')"),
            "integer expected, got string"
        );
        // wrong argc.
        assert_eq!(
            eval_err(&lua, "return bcryptorandom()"),
            "bcryptorandom expect exactly 1 arguments, got 0"
        );
        assert_eq!(
            eval_err(&lua, "return bcryptorandom(1, 2)"),
            "bcryptorandom expect exactly 1 arguments, got 2"
        );
    }

    // -- hash ------------------------------------------------------------------

    #[test]
    fn hash_vectors_and_errors() {
        let lua = rt();
        // FIPS 180-4 "abc" digests.
        assert_eq!(
            eval_string(
                &lua,
                &format!("return hash(\"sha256\", {})", bytes_lit(b"abc"))
            ),
            unhex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
        assert_eq!(
            eval_string(
                &lua,
                &format!("return hash(\"sha224\", {})", bytes_lit(b"abc"))
            ),
            unhex("23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7")
        );
        // empty input.
        assert_eq!(
            eval_string(&lua, "return hash(\"sha256\", \"\")"),
            unhex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        );
        assert_eq!(
            eval_string(&lua, "return hash(\"sha224\", \"\")"),
            unhex("d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f")
        );
        // unsupported type (the reference lua_hash_type text).
        assert_eq!(
            eval_err(&lua, "return hash(\"md5\", \"x\")"),
            "unsupported hash type md5"
        );
        // hash_type is COERCED (luaL_checkstring — lua.c:631): a number
        // renders as its string form, then fails the algorithm match.
        assert_eq!(
            eval_err(&lua, "return hash(123, \"x\")"),
            "unsupported hash type 123"
        );
        // %s stops at the first NUL (documented divergence note).
        assert_eq!(
            eval_err(
                &lua,
                &format!("return hash({}, \"x\")", bytes_lit(b"md5\0x"))
            ),
            "unsupported hash type md5"
        );
        // data is STRICT (lua_reqlstring — lua.c:635).
        assert_eq!(
            eval_err(&lua, "return hash(\"sha256\", 42)"),
            "string expected, got integer"
        );
        // wrong argc.
        assert_eq!(
            eval_err(&lua, "return hash(\"sha256\")"),
            "hash expect exactly 2 arguments, got 1"
        );
    }

    // -- aes (single-block ECB) --------------------------------------------------

    #[test]
    fn aes_vectors_and_errors() {
        let lua = rt();
        let k16 = bytes_lit(&bytes_range(16));
        let k24 = bytes_lit(&bytes_range(24));
        let k32 = bytes_lit(&bytes_range(32));
        // FIPS 197 C.1 (AES-128): key 00..0f, block 00112233...eeff.
        let blk = unhex("00112233445566778899aabbccddeeff");
        assert_eq!(
            eval_string(
                &lua,
                &format!("return aes(true, {}, {})", k16, bytes_lit(&blk))
            ),
            unhex("69c4e0d86a7b0430d8cdb78070b4c55a")
        );
        // decrypt round-trip (direction via lua_toboolean).
        let ct = unhex("69c4e0d86a7b0430d8cdb78070b4c55a");
        assert_eq!(
            eval_string(
                &lua,
                &format!("return aes(false, {}, {})", k16, bytes_lit(&ct))
            ),
            blk
        );
        // nil bEncrypt → decrypt (lua_toboolean nil → false); 0 → true.
        assert_eq!(
            eval_string(
                &lua,
                &format!("return aes(nil, {}, {})", k16, bytes_lit(&ct))
            ),
            blk
        );
        assert_eq!(
            eval_string(
                &lua,
                &format!("return aes(0, {}, {})", k16, bytes_lit(&blk))
            ),
            ct
        );
        // AES-192/256 (OpenSSL-generated vectors, FIPS 197 inputs).
        let blk2 = unhex("3243f6a8885a308d313198a2e0370734");
        assert_eq!(
            eval_string(
                &lua,
                &format!("return aes(true, {}, {})", k24, bytes_lit(&blk2))
            ),
            unhex("bc3aaab5d97baa7b325d7b8f69cd7ca8")
        );
        assert_eq!(
            eval_string(
                &lua,
                &format!("return aes(true, {}, {})", k32, bytes_lit(&blk2))
            ),
            unhex("9a198830ff9a4e39ec1501547d4a6b1b")
        );
        // wrong key length.
        assert_eq!(
            eval_err(
                &lua,
                &format!(
                    "return aes(true, {}, {})",
                    bytes_lit(&bytes_range(8)),
                    bytes_lit(&blk)
                )
            ),
            "aes: wrong key length 8. should be 16,24,32."
        );
        // wrong data length.
        assert_eq!(
            eval_err(
                &lua,
                &format!("return aes(true, {}, {})", k16, bytes_lit(&bytes_range(15)))
            ),
            "aes: wrong data length 15. should be 16."
        );
        // strict key type.
        assert_eq!(
            eval_err(&lua, &format!("return aes(true, 42, {})", bytes_lit(&blk))),
            "string expected, got integer"
        );
        // wrong argc.
        assert_eq!(
            eval_err(&lua, &format!("return aes(true, {})", k16)),
            "aes expect exactly 3 arguments, got 2"
        );
    }

    // -- gcm: input sets mirroring the generator --------------------------------

    fn iv_set(ivlen: usize) -> Vec<u8> {
        match ivlen {
            1 => vec![0xaa],
            4 => vec![1, 2, 3, 4],
            12 | 13 | 16 | 20 => bytes_range(ivlen),
            60 => (0..60usize).map(|i| ((i * 3 + 1) % 256) as u8).collect(),
            other => panic!("no iv set for length {other}"),
        }
    }

    fn pt_set(ptlen: usize) -> Vec<u8> {
        match ptlen {
            0 => vec![],
            1 => vec![0xab],
            16 => (0..16usize).map(|i| ((i * 11 + 5) % 256) as u8).collect(),
            17 => bytes_range(17),
            60 => (0..60usize).map(|i| ((i * 7 + 3) % 256) as u8).collect(),
            other => panic!("no pt set for length {other}"),
        }
    }

    fn aad_set(which: u8) -> Option<Vec<u8>> {
        match which {
            0 => None,
            1 => Some(vec![]),
            2 => Some(bytes_range(16)),
            3 => Some((0xa0..0xb4u8).collect()),
            other => panic!("no aad set for key {other}"),
        }
    }

    struct GcmCase {
        name: &'static str,
        key: Vec<u8>,
        iv: Vec<u8>,
        pt: Vec<u8>,
        aad: Option<Vec<u8>>,
        ct: &'static str,
        tag: &'static str,
    }

    /// The 14 generator picks (key × iv × pt × aad coverage) plus the
    /// two NIST CAVS vectors. Expected values from vectors_out.txt.
    fn gcm_cases() -> Vec<GcmCase> {
        let mut cases = vec![
            GcmCase {
                name: "CAVS ivlen8",
                key: unhex("15b2d414826453f9e1c7dd0b69d8d1eb"),
                iv: unhex("b6"),
                pt: unhex("8cfa255530c6fbc19d51bd4aeb39c91b"),
                aad: None,
                ct: "4822cb98bd5f5d921ee19285c9032375",
                tag: "8a40670ebac98cf4e9cc1bf8f803167d",
            },
            GcmCase {
                name: "CAVS ivlen1024bit",
                key: unhex("71eebc49c8fb773b2224eaff3ad68714"),
                iv: unhex(concat!(
                    "07e961e67784011f72faafd95b0eb64089c8de15ad685ec57e63d56e679d3e20",
                    "2b18b75fcbbec3185ffc41653bc2ac4ae6ae8be8c85636f353a9d19a86100d0b",
                    "d035cc6bdefcab4318ac7b1a08b819427ad8f6abc782466c6ebd4d6a0dd76e7",
                    "8389b0a2a66506bb85f038ffc1da220c24f3817c7b2d02c5e8fc5e7e3be5074bc"
                )),
                pt: unhex("705da82292143d2c949dc4ba014f6396"),
                aad: None,
                ct: "032363cf0828a03553478bec0f51f372",
                tag: "c681b2c568feaa21900bc44b86aeb946",
            },
        ];
        // (klen, ivlen, ptlen, aad-which, ct, tag) — the generator picks.
        let picks: [(usize, usize, usize, u8, &str, &str); 14] = [
            (
                16,
                12,
                17,
                0,
                "936da5cd621ef15343db6b813aae7e07a3",
                "06ea0a99f117cbe2ced432b138c45de3",
            ),
            (16, 12, 0, 0, "", "435b9ba12d75a4be8a977ea3cd011890"),
            (
                16,
                12,
                16,
                2,
                "967cbce85727b00616ba12f4bf37efa2",
                "87833dc996fe20bf1b7ba8cfbb146801",
            ),
            (
                16,
                13,
                17,
                3,
                "da149056e20a370eae35fdbf2e86eff00b",
                "a9c9116c0c9f41ba198c3643919620e6",
            ),
            (
                24,
                20,
                60,
                3,
                "cfbb8384f87ca13156a6fa55ab06f17c3a1dab757e7458ce3cdd127bf10d51051fcadf840d325b83228100dfff6046282d5e68151ffc09c660dc5d58",
                "161d5071c205260aa5f92e90a8e75a8d",
            ),
            (32, 16, 1, 0, "cc", "4907ed966dbd80fa2f48d6fc05b40a0e"),
            (
                32,
                12,
                60,
                2,
                "4408c703dac3ef2fb603dedbe6b71d01f0ac06bc7fedc2d893d55c45daa7d56ee2fa5f0450c71f8c6f8656ddbfb96d74bd0301e535a0de5eb405b3b9",
                "ec651622b87899a21d64b0a4f0562828",
            ),
            (24, 12, 0, 1, "", "950edcb5356be966303c24cbd11a10d8"),
            (
                32,
                60,
                17,
                3,
                "37f45bb3a5bebf5951866a24c7ab6685d4",
                "0151d52ad0e4cbff26efe6d1a2fa2d06",
            ),
            (
                16,
                16,
                60,
                1,
                "a9a2828686a4e4f7cafa5e3ed321cd93379b3d2b46cf50c48c936925225b3eacad6b413972ddad745d9e653e868483623c58b0db34e9528908380b29",
                "66967d692afc795131235b2735dde045",
            ),
            (24, 13, 1, 0, "de", "e2bcfde92a88cc6990918bdcfb1c4d12"),
            (
                16,
                1,
                17,
                0,
                "198af51bef884ff3b85bcefd5ff181e1ce",
                "79e07e5605bcc677d9d33dccc382622b",
            ),
            (
                16,
                4,
                60,
                3,
                "5e1726e83e4b68ded4405250e7787505fb0143dc06048be7b89c92f670a7277d4f4dd119401d6c6d2be99d4b8f97c590cf1933b268f6d4b0c2809c8e",
                "5c3c06ac91990ff2d55394d6b5a4081a",
            ),
            (24, 1, 0, 0, "", "4344bc1b487b2145c9b085892f1cb0da"),
        ];
        for (n, (klen, ivlen, ptlen, aad_which, ct, tag)) in picks.into_iter().enumerate() {
            cases.push(GcmCase {
                name: case_label(n),
                key: bytes_range(klen),
                iv: iv_set(ivlen),
                pt: pt_set(ptlen),
                aad: aad_set(aad_which),
                ct,
                tag,
            });
        }
        cases
    }

    /// Stable per-case label for panic messages.
    fn case_label(n: usize) -> &'static str {
        match n {
            0 => "case0 k16 iv12 pt17 aad-none",
            1 => "case1 k16 iv12 pt0 aad-none",
            2 => "case2 k16 iv12 pt16 aad-16",
            3 => "case3 k16 iv13 pt17 aad-20",
            4 => "case4 k24 iv20 pt60 aad-20",
            5 => "case5 k32 iv16 pt1 aad-none",
            6 => "case6 k32 iv12 pt60 aad-16",
            7 => "case7 k24 iv12 pt0 aad-0",
            8 => "case8 k32 iv60 pt17 aad-20",
            9 => "case9 k16 iv16 pt60 aad-0",
            10 => "case10 k24 iv13 pt1 aad-none",
            11 => "case11 k16 iv1 pt17 aad-none",
            12 => "case12 k16 iv4 pt60 aad-20",
            13 => "case13 k24 iv1 pt0 aad-none",
            _ => "case?",
        }
    }

    fn gcm_src(encrypt: bool, key: &[u8], iv: &[u8], data: &[u8], aad: Option<&[u8]>) -> String {
        let mut s = format!(
            "local o, t = aes_gcm({}, {}, {}, {}",
            if encrypt { "true" } else { "false" },
            bytes_lit(key),
            bytes_lit(iv),
            bytes_lit(data)
        );
        if let Some(a) = aad {
            s.push_str(", ");
            s.push_str(&bytes_lit(a));
        }
        s.push_str(")\nreturn o, t");
        s
    }

    #[test]
    fn gcm_vectors_encrypt_decrypt() {
        let lua = rt();
        for case in gcm_cases() {
            // encrypt → (ct, tag)
            let src = gcm_src(true, &case.key, &case.iv, &case.pt, case.aad.as_deref());
            let (ct, tag) = eval_gcm(&lua, &src);
            assert_eq!(ct, unhex(case.ct), "{}: ciphertext", case.name);
            assert_eq!(tag, unhex(case.tag), "{}: tag", case.name);
            // decrypt → (pt, tag2): the tag is ALWAYS over the
            // ciphertext side (parity gcm.c:342-367) — hence tag2 == tag.
            let src = gcm_src(false, &case.key, &case.iv, &ct, case.aad.as_deref());
            let (pt2, tag2) = eval_gcm(&lua, &src);
            assert_eq!(pt2, case.pt, "{}: decrypt round-trip", case.name);
            assert_eq!(tag2, tag, "{}: tag side parity", case.name);
        }
    }

    #[test]
    fn gcm_shapes_and_errors() {
        let lua = rt();
        let k16 = bytes_lit(&bytes_range(16));
        let iv12 = bytes_lit(&bytes_range(12));
        let pt = bytes_lit(&bytes_range(17));
        // explicit nil aad == absent aad (parity lua_isnoneornil(5)).
        let no_aad = eval_gcm(
            &lua,
            &gcm_src(
                true,
                &bytes_range(16),
                &bytes_range(12),
                &bytes_range(17),
                None,
            ),
        );
        let nil_aad = eval_gcm(
            &lua,
            &format!(
                "local o, t = aes_gcm(true, {}, {}, {}, nil)\nreturn o, t",
                k16, iv12, pt
            ),
        );
        assert_eq!(no_aad, nil_aad);
        // wrong key length.
        assert_eq!(
            eval_err(
                &lua,
                &format!(
                    "return aes_gcm(true, {}, {}, \"x\")",
                    bytes_lit(&bytes_range(8)),
                    iv12
                )
            ),
            "aes_gcm: wrong key length 8. should be 16,24,32."
        );
        // zero iv length — ANY other length is valid (parity lua.c:689).
        assert_eq!(
            eval_err(&lua, &format!("return aes_gcm(true, {}, \"\", \"x\")", k16)),
            "aes_gcm: zero iv length"
        );
        // 1-byte iv is VALID (the reference validates `!iv_len` only).
        assert_eq!(
            eval_gcm(&lua, &gcm_src(true, &bytes_range(16), &[0xaa], b"x", None))
                .0
                .len(),
            1
        );
        // strict input type.
        assert_eq!(
            eval_err(
                &lua,
                &format!("return aes_gcm(true, {}, {}, 42)", k16, iv12)
            ),
            "string expected, got integer"
        );
        // wrong argc (range 4..5).
        assert_eq!(
            eval_err(&lua, &format!("return aes_gcm(true, {}, {})", k16, iv12)),
            "aes_gcm expect from 4 to 5 arguments, got 3"
        );
        assert_eq!(
            eval_err(
                &lua,
                &format!(
                    "return aes_gcm(true, {}, {}, \"x\", \"a\", \"b\")",
                    k16, iv12
                )
            ),
            "aes_gcm expect from 4 to 5 arguments, got 6"
        );
    }

    // -- aes_ctr ---------------------------------------------------------------

    #[test]
    fn ctr_vectors_and_errors() {
        let lua = rt();
        // SP 800-38A F.5.1 (AES-128, published).
        let k = bytes_lit(&unhex("2b7e151628aed2a6abf7158809cf4f3c"));
        let iv = bytes_lit(&unhex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"));
        let pt = unhex(concat!(
            "6bc1bee22e409f96e93d7e117393172a",
            "ae2d8a571e03ac9c9eb76fac45af8e51",
            "30c81c46a35ce411e5fbc1191a0a52ef",
            "f69f2445df4f9b17ad2b417be66c3710"
        ));
        assert_eq!(
            eval_string(
                &lua,
                &format!("return aes_ctr({}, {}, {})", k, iv, bytes_lit(&pt))
            ),
            unhex(concat!(
                "874d6191b620e3261bef6864990db6ce",
                "9806f66b7970fdff8617187bb9fffdff",
                "5ae4df3edbd5d35e5b4f09020db03eab",
                "1e031dda2fbe03d1792170a0f3009cee"
            ))
        );
        // AES-192/256, 33 bytes (OpenSSL-generated; iv = 00..0f).
        let iv16 = bytes_lit(&bytes_range(16));
        let pt33 = unhex(concat!(
            "02070c11161b20252a2f34393e43484d",
            "52575c61666b70757a7f84898e93989d",
            "a2"
        ));
        assert_eq!(
            eval_string(
                &lua,
                &format!(
                    "return aes_ctr({}, {}, {})",
                    bytes_lit(&bytes_range(24)),
                    iv16,
                    bytes_lit(&pt33)
                )
            ),
            unhex(concat!(
                "0267b3ef50986b9df073cd9f21b168e3",
                "7ba03f89c71eb6cadf2b10009c17dd68",
                "f1"
            ))
        );
        assert_eq!(
            eval_string(
                &lua,
                &format!(
                    "return aes_ctr({}, {}, {})",
                    bytes_lit(&bytes_range(32)),
                    iv16,
                    bytes_lit(&pt33)
                )
            ),
            unhex(concat!(
                "586908461ee051b3da0161043c80eedf",
                "32a44cb4a5ee28282f697fd8fc76b852",
                "be"
            ))
        );
        // empty input → empty output (the keystream loop is skipped).
        assert!(
            eval_string(
                &lua,
                &format!(
                    "return aes_ctr({}, {}, \"\")",
                    bytes_lit(&bytes_range(16)),
                    bytes_lit(&bytes_range(16))
                )
            )
            .is_empty()
        );
        // counter-wrap edge: iv = ff..ff, 2 blocks — the FULL 128-bit
        // increment carries across the whole counter (Ctr128BE).
        let ff16 = bytes_lit(&[0xffu8; 16]);
        let wrap_ct = eval_string(
            &lua,
            &format!(
                "return aes_ctr({}, {}, {})",
                bytes_lit(&bytes_range(16)),
                ff16,
                bytes_lit(&[0u8; 32])
            ),
        );
        assert_eq!(
            wrap_ct,
            unhex(concat!(
                "3c441f32ce07822364d7a2990e50bb13",
                "c6a13b37878f5b826f4f8162a1c8d879"
            ))
        );
        // input is COERCED (luaL_checklstring — lua.c:732): the number
        // result equals the string result of its rendering.
        let k16 = bytes_lit(&bytes_range(16));
        assert_eq!(
            eval_string(&lua, &format!("return aes_ctr({}, {}, 123)", k16, iv16)),
            eval_string(&lua, &format!("return aes_ctr({}, {}, \"123\")", k16, iv16))
        );
        // errors.
        assert_eq!(
            eval_err(
                &lua,
                &format!(
                    "return aes_ctr({}, {}, \"x\")",
                    bytes_lit(&bytes_range(8)),
                    iv16
                )
            ),
            "aes_ctr: wrong key length 8. should be 16,24,32."
        );
        assert_eq!(
            eval_err(
                &lua,
                &format!(
                    "return aes_ctr({}, {}, \"x\")",
                    k16,
                    bytes_lit(&bytes_range(15))
                )
            ),
            "aes_ctr: wrong iv length 15. should be 16."
        );
        assert_eq!(
            eval_err(&lua, &format!("return aes_ctr(42, {}, \"x\")", iv16)),
            "string expected, got integer"
        );
        assert_eq!(
            eval_err(&lua, &format!("return aes_ctr({}, \"x\")", k16)),
            "aes_ctr expect exactly 3 arguments, got 2"
        );
    }

    // -- hkdf --------------------------------------------------------------------

    #[test]
    fn hkdf_vectors_and_errors() {
        let lua = rt();
        let ikm22 = vec![0x0bu8; 22];
        let salt13 = bytes_range(13);
        let info10 = (0xf0..0xfau8).collect::<Vec<u8>>();
        // RFC 5869 A.1 (SHA-256, L=42 — official).
        assert_eq!(
            eval_string(
                &lua,
                &format!(
                    "return hkdf(\"sha256\", {}, {}, {}, 42)",
                    bytes_lit(&salt13),
                    bytes_lit(&ikm22),
                    bytes_lit(&info10)
                )
            ),
            unhex(concat!(
                "3cb25f25faacd57a90434f64d0362f2a",
                "2d2d0a90cf1a5a4c5db02d56ecc4c5bf",
                "34007208d5b887185865"
            ))
        );
        // RFC 5869 A.2 (L=82 — official).
        let ikm80 = bytes_range(80);
        let salt80 = (0x60..0xb0u8).collect::<Vec<u8>>();
        let info80 = (0xb0..=0xffu8).collect::<Vec<u8>>();
        assert_eq!(
            eval_string(
                &lua,
                &format!(
                    "return hkdf(\"sha256\", {}, {}, {}, 82)",
                    bytes_lit(&salt80),
                    bytes_lit(&ikm80),
                    bytes_lit(&info80)
                )
            ),
            unhex(concat!(
                "b11e398dc80327a1c8e7f78c596a4934",
                "4f012eda2d4efad8a050cc4c19afa97c",
                "59045a99cac7827271cb41c65e590e09",
                "da3275600c2f09b8367793a9aca3db",
                "71cc30c58179ec3e87c14c01d5c1f343",
                "4f1d87"
            ))
        );
        // RFC 5869 A.3 (empty salt/info, L=42 — official).
        assert_eq!(
            eval_string(
                &lua,
                &format!(
                    "return hkdf(\"sha256\", \"\", {}, \"\", 42)",
                    bytes_lit(&ikm22)
                )
            ),
            unhex(concat!(
                "8da4e775a563c18f715f802a063c5a31",
                "b8a11f5c5ee1879ec3454e5f3c738d2d",
                "9d201395faa4b61a96c8"
            ))
        );
        // SHA-224 structural vector (OpenSSL-generated; RFC has no
        // SHA-224 cases): the same A.1 inputs.
        assert_eq!(
            eval_string(
                &lua,
                &format!(
                    "return hkdf(\"sha224\", {}, {}, {}, 42)",
                    bytes_lit(&salt13),
                    bytes_lit(&ikm22),
                    bytes_lit(&info10)
                )
            ),
            unhex(concat!(
                "2f21cd7cbc818ca5c561b933728e2e08",
                "e154a87e1432399a820dee13aa222d0c",
                "ee6152fa539ab70f8e80"
            ))
        );
        // nil salt/info → RFC defaults; nil == empty is UNOBSERVABLE
        // (HMAC key normalization, block size 64 > HashLen).
        let nil_form = eval_string(
            &lua,
            &format!(
                "return hkdf(\"sha224\", nil, {}, nil, 32)",
                bytes_lit(&ikm22)
            ),
        );
        let empty_form = eval_string(
            &lua,
            &format!(
                "return hkdf(\"sha224\", \"\", {}, \"\", 32)",
                bytes_lit(&ikm22)
            ),
        );
        assert_eq!(nil_form, empty_form);
        assert_eq!(
            nil_form,
            unhex(concat!(
                "2a268083ea787e06604a5845f1a53544",
                "dd7847bd6fb74adfcc1178baac5a0fe7"
            ))
        );
        // RFC bounds: okm_len = 0 → NIL; N > 255 → NIL (sha256:
        // 255*32 = 8160 is the max); the max itself succeeds.
        eval_nil(&lua, "return hkdf(\"sha256\", nil, nil, nil, 0)");
        eval_nil(&lua, "return hkdf(\"sha256\", nil, nil, nil, 8161)");
        let max = eval_string(&lua, "return hkdf(\"sha256\", nil, nil, nil, 8160)");
        assert_eq!(max.len(), 8160);
        // errors.
        assert_eq!(
            eval_err(&lua, "return hkdf(\"sha256\", nil, nil, nil, -1)"),
            "hkdf: invalid arg"
        );
        assert_eq!(
            eval_err(&lua, "return hkdf(\"md5\", nil, nil, nil, 32)"),
            "unsupported hash type md5"
        );
        // hash_type coercion (luaL_checkstring — lua.c:754).
        assert_eq!(
            eval_err(&lua, "return hkdf(123, nil, nil, nil, 32)"),
            "unsupported hash type 123"
        );
        // okm_len grammar.
        assert_eq!(
            eval_err(&lua, "return hkdf(\"sha256\", nil, nil, nil, 1.5)"),
            "number has no integer representation"
        );
        assert_eq!(
            eval_err(&lua, "return hkdf(\"sha256\", nil, nil, nil, 'x')"),
            "integer expected, got string"
        );
        // wrong argc.
        assert_eq!(
            eval_err(&lua, "return hkdf(\"sha256\", nil, nil, nil)"),
            "hkdf expect exactly 5 arguments, got 4"
        );
    }

    // -- pure primitives -----------------------------------------------------------

    #[test]
    fn gcm_inc32_drops_carry_beyond_96_bits() {
        // rightmost 32 bits wrap to zero; the left 96 bits stay.
        let mut c = [0xffu8; 16];
        gcm_inc32(&mut c);
        assert_eq!(&c[..12], &[0xffu8; 12]);
        assert_eq!(&c[12..], &[0u8; 4]);
        // plain increment.
        let mut c2 = [0u8; 16];
        c2[15] = 7;
        gcm_inc32(&mut c2);
        assert_eq!(c2[15], 8);
        // carry across the 32-bit boundary stays INSIDE the right part.
        let mut c3 = [0u8; 16];
        c3[14] = 0xff;
        c3[15] = 0xff;
        gcm_inc32(&mut c3);
        assert_eq!(&c3[12..], &[0u8, 1, 0, 0]);
    }

    #[test]
    fn pad16_shapes() {
        let mut v: Vec<u8> = vec![];
        pad16(&mut v);
        assert!(v.is_empty());
        let mut v = vec![1u8; 16];
        pad16(&mut v);
        assert_eq!(v.len(), 16);
        let mut v = vec![1u8; 17];
        pad16(&mut v);
        assert_eq!(v.len(), 32);
        // the padding starts AFTER the original 17 bytes.
        assert!(v[17..].iter().all(|&b| b == 0));
    }

    #[test]
    fn gcm_crypt_function_level_nist_vector() {
        // The NIST CAVS ivlen8 vector through gcm_crypt directly (no
        // Lua layer) — the spec-level path the generator validated.
        let key = unhex("15b2d414826453f9e1c7dd0b69d8d1eb");
        let iv = unhex("b6");
        let pt = unhex("8cfa255530c6fbc19d51bd4aeb39c91b");
        let (ct, tag) = gcm_crypt(true, &key, &iv, &pt, None);
        assert_eq!(ct, unhex("4822cb98bd5f5d921ee19285c9032375"));
        assert_eq!(tag.to_vec(), unhex("8a40670ebac98cf4e9cc1bf8f803167d"));
        // decrypt direction: tag over the ciphertext side again.
        let (pt2, tag2) = gcm_crypt(false, &key, &iv, &ct, None);
        assert_eq!(pt2, pt);
        assert_eq!(tag2, tag);
    }

    #[test]
    fn aes_block_roundtrip_all_key_sizes() {
        let blk: [u8; 16] = [0x42u8; 16];
        for klen in [16usize, 24, 32] {
            let key = bytes_range(klen);
            let enc = aes_block(&key, &blk, false);
            let dec = aes_block(&key, &enc, true);
            assert_eq!(dec, blk, "round-trip failed for AES-{}", klen * 8);
        }
    }
}
