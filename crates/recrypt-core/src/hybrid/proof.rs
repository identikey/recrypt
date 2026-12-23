//! Proof-bearing range reads over a trusted ciphertext commitment.
use super::*;
use crate::sign::MultiSig;
use bao_tree::ChunkNum;
use iroh_io::AsyncStreamReader;
use zeroize::Zeroize;

/// Bao leaf groups are 16 KiB (16 × 1 KiB Blake3 chunks). Plaintext and
/// ciphertext offsets are the same because XChaCha20 is a stream cipher.
pub const PROOF_WINDOW_GROUP_BYTES: u64 = 16 * 1024;

/// One call may disclose at most 64 groups (1 MiB of ciphertext).
pub const MAX_PROOF_WINDOW_GROUPS: u64 = 64;

/// Proof bytes for that window, including parent hashes on a 1 TiB tree.
/// The reader stops after this many bytes and never pulls a whole object.
pub const MAX_PROOF_WINDOW_BYTES: u64 =
    MAX_PROOF_WINDOW_GROUPS * PROOF_WINDOW_GROUP_BYTES + MAX_PROOF_WINDOW_GROUPS * 40 * 64;

/// Blake3 chunk size used by bao-tree. Group alignment is measured in these.
const BAO_CHUNK_BYTES: u64 = 1024;

/// How the stored Bao root was authenticated before decryption.
///
/// The root of the ciphertext is not inside [`KeyMaterial`]. A caller must
/// either present the existing signature over `wrapped_key || bao_hash`, or
/// state that some other check already verified the root and length.
#[derive(Clone)]
pub enum StoredRootTrust<'a> {
    /// The caller already verified `bao_hash` and `ciphertext_len` against a
    /// trusted source binding them to this wrapped key. A signed root alone
    /// cannot authenticate a separately supplied key. This variant is explicit
    /// so a bare stored hash cannot be treated as authenticated.
    ExternallyVerified {
        bao_hash: [u8; 32],
        ciphertext_len: u64,
    },
    /// Existing file signature over `wrapped_key || bao_hash`.
    /// `ciphertext_len` must still match the size inside the wrapped key.
    Signed {
        bao_hash: [u8; 32],
        ciphertext_len: u64,
        signature: &'a MultiSig,
        verifying_keys: &'a VerifyingKeys,
        policy: VerifyPolicy,
    },
}

/// Authorized disclosure and the plaintext slice to write.
///
/// `authorized` is a half-open byte range of whole 16 KiB groups. The last
/// group of a file may be short and must end at the ciphertext length.
/// `requested` is the half-open slice to return and must sit inside
/// `authorized`. This type does not round a smaller grant outward.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProofWindow {
    pub authorized: Range<u64>,
    pub requested: Range<u64>,
}

impl<B: PreBackend> HybridEncryptor<B> {
    /// Decrypt `window.requested` from a bao range proof.
    ///
    /// `proof` is the bao-tree encoded response for exactly `window.authorized`
    /// (parent hashes interleaved with those ciphertext groups). It is not the
    /// raw ciphertext and it is not the post-order outboard. The reader is
    /// capped at [`MAX_PROOF_WINDOW_BYTES`].
    ///
    /// The stored root is checked with `trust` before any proof byte is read.
    /// No plaintext is written until the complete proof and its EOF validate.
    /// Only the requested slice is decrypted. Memory use is bounded by one
    /// proof window. An output I/O error can leave a partial write.
    ///
    /// Supplying the full ciphertext to this function is not the same as
    /// [`Self::decrypt_range`]. [`Self::decrypt_range`] still accepts a full
    /// ciphertext reader and a full outboard and keeps that behavior.
    pub async fn decrypt_proof_window<R, W>(
        &self,
        secret: &SecretKey,
        wrapped_key: &Ciphertext,
        trust: &StoredRootTrust<'_>,
        proof: R,
        window: ProofWindow,
        mut plaintext_out: W,
    ) -> CoreResult<()>
    where
        R: AsyncRead + Unpin + Send,
        W: AsyncWrite + Unpin + Send,
    {
        let (bao_hash, ciphertext_len) = authenticate_stored_root(wrapped_key, trust)?;

        let key_material_bytes = Zeroizing::new(self.backend.decrypt(secret, wrapped_key)?);
        let mut key_material = KeyMaterial::from_bytes(&key_material_bytes)
            .map_err(|_| CoreError::Decryption("wrapped key did not yield key material".into()))?;
        let symmetric_key = Zeroizing::new(key_material.symmetric_key);
        key_material.symmetric_key.zeroize();

        if ciphertext_len != key_material.plaintext_size {
            return Err(CoreError::MetadataMismatch);
        }
        if ciphertext_len > MAX_ENCRYPT_FILE_SIZE {
            return Err(CoreError::FileTooLarge {
                size: ciphertext_len,
                max: MAX_ENCRYPT_FILE_SIZE,
            });
        }

        validate_proof_window(ciphertext_len, &window)?;
        let expected_offsets = authorized_group_starts(ciphertext_len, &window.authorized)?;

        if ciphertext_len == 0 {
            if bao_hash != *blake3::hash(&[]).as_bytes() || key_material.plaintext_hash != bao_hash
            {
                return Err(CoreError::IntegrityCheckFailed);
            }
            return match CappedProof::new(proof, MAX_PROOF_WINDOW_BYTES)
                .trailing()
                .await?
            {
                ProofTail::Clean => Ok(()),
                _ => Err(CoreError::TrailingProofBytes),
            };
        }
        let mut staged = Zeroizing::new(Vec::with_capacity(
            (window.requested.end - window.requested.start) as usize,
        ));
        let tree = BaoTree::new(ciphertext_len, BLOCK_SIZE);
        let expected_root = blake3::Hash::from(bao_hash);
        let ranges = chunk_ranges_for_bytes(&window.authorized)?;
        let mut decoder = ResponseDecoder::new(
            expected_root,
            ranges,
            tree,
            CappedProof::new(proof, MAX_PROOF_WINDOW_BYTES),
        );

        let mut next_group = 0usize;
        let mut covered_to = window.requested.start;

        loop {
            decoder = match decoder.next().await {
                ResponseDecoderNext::Done(rest) => {
                    match rest.trailing().await? {
                        ProofTail::Clean => {}
                        ProofTail::Trailing => return Err(CoreError::TrailingProofBytes),
                        ProofTail::OverCap => {
                            return Err(CoreError::ProofTooLarge {
                                max: MAX_PROOF_WINDOW_BYTES,
                            });
                        }
                    }
                    break;
                }
                ResponseDecoderNext::More((next_decoder, result)) => {
                    let item = result.map_err(map_decode_error)?;
                    if let BaoContentItem::Leaf(leaf) = item {
                        let expected = expected_offsets
                            .get(next_group)
                            .copied()
                            .ok_or(CoreError::OffsetMismatch)?;
                        if leaf.offset != expected {
                            return Err(CoreError::OffsetMismatch);
                        }
                        let leaf_end = leaf
                            .offset
                            .checked_add(leaf.data.len() as u64)
                            .ok_or(CoreError::OffsetMismatch)?;
                        if leaf.offset < window.authorized.start || leaf_end > window.authorized.end
                        {
                            return Err(CoreError::OffsetMismatch);
                        }
                        next_group += 1;

                        let overlap_start = window.requested.start.max(leaf.offset);
                        let overlap_end = window.requested.end.min(leaf_end);
                        if overlap_start < overlap_end {
                            if overlap_start != covered_to {
                                return Err(CoreError::ProofCoverage);
                            }
                            let s = (overlap_start - leaf.offset) as usize;
                            let e = (overlap_end - leaf.offset) as usize;
                            staged.extend_from_slice(&leaf.data[s..e]);
                            covered_to = overlap_end;
                        }
                    }
                    next_decoder
                }
            };
        }

        if next_group != expected_offsets.len() || covered_to != window.requested.end {
            return Err(CoreError::ProofCoverage);
        }
        let mut cipher = XChaCha20::new((&*symmetric_key).into(), (&key_material.nonce).into());
        cipher
            .try_seek(window.requested.start)
            .map_err(|_| CoreError::ProofWindowBounds)?;
        cipher
            .try_apply_keystream(&mut staged)
            .map_err(|_| CoreError::ProofWindowBounds)?;
        if window.requested == (0..ciphertext_len)
            && blake3::hash(&staged).as_bytes() != &key_material.plaintext_hash
        {
            return Err(CoreError::IntegrityCheckFailed);
        }
        plaintext_out
            .write_all(&staged)
            .await
            .map_err(|e| CoreError::Decryption(format!("write range: {e}")))?;
        Ok(())
    }
}

fn map_decode_error(err: bao_tree::io::DecodeError) -> CoreError {
    if matches!(err,bao_tree::io::DecodeError::Io(ref e) if e.kind()==std::io::ErrorKind::FileTooLarge)
    {
        CoreError::ProofTooLarge {
            max: MAX_PROOF_WINDOW_BYTES,
        }
    } else {
        CoreError::IntegrityCheckFailed
    }
}

/// Reads at most `limit` bytes. A later read that would pass the limit fails
/// instead of looking like a short proof.
struct CappedProof<R> {
    inner: R,
    left: u64,
}

enum ProofTail {
    Clean,
    Trailing,
    OverCap,
}

impl<R: AsyncRead + Unpin> CappedProof<R> {
    fn new(inner: R, limit: u64) -> Self {
        Self { inner, left: limit }
    }

    async fn trailing(mut self) -> CoreResult<ProofTail> {
        let mut byte = [0u8; 1];
        let n = self
            .inner
            .read(&mut byte)
            .await
            .map_err(|e| CoreError::Decryption(format!("read proof tail: {e}")))?;
        if n == 0 {
            Ok(ProofTail::Clean)
        } else if self.left == 0 {
            Ok(ProofTail::OverCap)
        } else {
            Ok(ProofTail::Trailing)
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncStreamReader for CappedProof<R> {
    async fn read_bytes(&mut self, len: usize) -> std::io::Result<Bytes> {
        if len == 0 {
            return Ok(Bytes::new());
        }
        if len as u64 > self.left {
            return Err(std::io::Error::new(
                std::io::ErrorKind::FileTooLarge,
                "proof byte cap",
            ));
        }
        let mut buf = vec![0u8; len];
        let mut filled = 0;
        while filled < len {
            let n = self.inner.read(&mut buf[filled..]).await?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        self.left -= filled as u64;
        buf.truncate(filled);
        Ok(Bytes::from(buf))
    }

    async fn read<const L: usize>(&mut self) -> std::io::Result<[u8; L]> {
        let got = self.read_bytes(L).await?;
        if got.len() < L {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        let mut out = [0u8; L];
        out.copy_from_slice(&got);
        Ok(out)
    }
}

fn authenticate_stored_root(
    wrapped_key: &Ciphertext,
    trust: &StoredRootTrust<'_>,
) -> CoreResult<([u8; 32], u64)> {
    match trust {
        StoredRootTrust::ExternallyVerified {
            bao_hash,
            ciphertext_len,
        } => Ok((*bao_hash, *ciphertext_len)),
        StoredRootTrust::Signed {
            bao_hash,
            ciphertext_len,
            signature,
            verifying_keys,
            policy,
        } => {
            let mut payload = wrapped_key.to_bytes();
            payload.extend(bao_hash);
            if !crate::sign::verify_message(&payload, signature, verifying_keys, *policy)? {
                return Err(CoreError::IntegrityCheckFailed);
            }
            Ok((*bao_hash, *ciphertext_len))
        }
    }
}

fn validate_proof_window(ciphertext_len: u64, window: &ProofWindow) -> CoreResult<()> {
    if window.authorized.end > ciphertext_len || window.requested.end > ciphertext_len {
        return Err(CoreError::RangeOutOfBounds {
            plaintext_size: ciphertext_len,
        });
    }
    if (ciphertext_len != 0 && window.authorized.is_empty())
        || window.authorized.start > window.authorized.end
        || window.requested.start > window.requested.end
        || window.requested.start < window.authorized.start
        || window.requested.end > window.authorized.end
    {
        return Err(CoreError::ProofWindowBounds);
    }
    if !window
        .authorized
        .start
        .is_multiple_of(PROOF_WINDOW_GROUP_BYTES)
    {
        return Err(CoreError::ProofWindowBounds);
    }
    let ends_at_file = window.authorized.end == ciphertext_len;
    if !ends_at_file
        && !window
            .authorized
            .end
            .is_multiple_of(PROOF_WINDOW_GROUP_BYTES)
    {
        return Err(CoreError::ProofWindowBounds);
    }
    let groups = authorized_group_starts(ciphertext_len, &window.authorized)?.len() as u64;
    if groups > MAX_PROOF_WINDOW_GROUPS {
        return Err(CoreError::ProofWindowBounds);
    }
    Ok(())
}

fn authorized_group_starts(ciphertext_len: u64, authorized: &Range<u64>) -> CoreResult<Vec<u64>> {
    if authorized.start == authorized.end {
        return Ok(Vec::new());
    }
    let mut starts = Vec::new();
    let mut offset = authorized.start;
    while offset < authorized.end {
        if offset > ciphertext_len {
            return Err(CoreError::ProofWindowBounds);
        }
        starts.push(offset);
        if starts.len() as u64 > MAX_PROOF_WINDOW_GROUPS {
            return Err(CoreError::ProofWindowBounds);
        }
        offset = offset
            .checked_add(PROOF_WINDOW_GROUP_BYTES)
            .ok_or(CoreError::ProofWindowBounds)?;
    }
    Ok(starts)
}

fn chunk_ranges_for_bytes(authorized: &Range<u64>) -> CoreResult<ChunkRanges> {
    if !authorized.start.is_multiple_of(BAO_CHUNK_BYTES) {
        return Err(CoreError::ProofWindowBounds);
    }
    let start = ChunkNum(authorized.start / BAO_CHUNK_BYTES);
    let end = ChunkNum(
        authorized
            .end
            .div_ceil(BAO_CHUNK_BYTES)
            .min(u64::MAX / BAO_CHUNK_BYTES),
    );
    Ok(ChunkRanges::from(start..end))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hybrid::tests::make_buf;
    use crate::pre::backends::MockBackend;
    use std::io::Cursor;
    async fn encode_window_proof(
        ciphertext: &[u8],
        outboard: &[u8],
        bao_hash: [u8; 32],
        authorized: Range<u64>,
    ) -> Vec<u8> {
        let tree = BaoTree::new(ciphertext.len() as u64, BLOCK_SIZE);
        let mut outboard = PostOrderMemOutboard {
            root: blake3::Hash::from(bao_hash),
            tree,
            data: outboard.to_vec(),
        };
        let ranges = chunk_ranges_for_bytes(&authorized).expect("test range");
        let mut encoded = Vec::new();
        encode_ranges(
            Bytes::from(ciphertext.to_vec()),
            &mut outboard,
            &ranges,
            &mut encoded,
        )
        .await
        .expect("encode proof");
        encoded
    }

    fn external_trust(bao_hash: [u8; 32], len: u64) -> StoredRootTrust<'static> {
        StoredRootTrust::ExternallyVerified {
            bao_hash,
            ciphertext_len: len,
        }
    }

    #[tokio::test]
    async fn test_proof_window_empty_and_zero_width() {
        let enc = HybridEncryptor::new(MockBackend);
        let pair = enc.backend().generate_keypair().unwrap();
        for n in [0usize, 16384] {
            let mut ct = Vec::new();
            let encrypted = enc
                .encrypt_streaming(&pair.public, Cursor::new(vec![3; n]), &mut ct)
                .await
                .unwrap();
            let trust = external_trust(encrypted.bao_hash, ct.len() as u64);
            let mut out = Vec::new();
            let result = enc
                .decrypt_proof_window(
                    &pair.secret,
                    &encrypted.wrapped_key,
                    &trust,
                    Cursor::new(Vec::<u8>::new()),
                    ProofWindow {
                        authorized: 0..0,
                        requested: 0..0,
                    },
                    &mut out,
                )
                .await;
            if n == 0 {
                result.unwrap();
            } else {
                assert!(matches!(result, Err(CoreError::ProofWindowBounds)));
            }
            assert!(out.is_empty());
        }
    }

    #[tokio::test]
    async fn test_proof_window_decrypts_authorized_slice() {
        let plaintext = make_buf(100 * 1024);
        let backend = MockBackend;
        let encryptor = HybridEncryptor::new(backend);
        let kp = encryptor.backend().generate_keypair().unwrap();

        let mut ciphertext = Vec::new();
        let result = encryptor
            .encrypt_streaming(&kp.public, Cursor::new(&plaintext), &mut ciphertext)
            .await
            .unwrap();

        // 10000..20000 crosses a 16 KiB boundary. Authorization names both
        // whole groups; the call does not widen a smaller grant.
        let authorized = 0..32 * 1024;
        let requested = 10_000..20_000;
        let proof = encode_window_proof(
            &ciphertext,
            &result.outboard,
            result.bao_hash,
            authorized.clone(),
        )
        .await;
        assert!(
            proof.len() < ciphertext.len(),
            "proof should be the window, not the object"
        );

        let mut out = Vec::new();
        encryptor
            .decrypt_proof_window(
                &kp.secret,
                &result.wrapped_key,
                &external_trust(result.bao_hash, ciphertext.len() as u64),
                Cursor::new(proof),
                ProofWindow {
                    authorized,
                    requested: requested.clone(),
                },
                &mut out,
            )
            .await
            .unwrap();
        assert_eq!(
            out,
            plaintext[requested.start as usize..requested.end as usize]
        );
    }

    #[tokio::test]
    async fn test_proof_window_last_short_group_and_exact_cap() {
        let plaintext = make_buf(8 * 1024);
        let backend = MockBackend;
        let encryptor = HybridEncryptor::new(backend);
        let kp = encryptor.backend().generate_keypair().unwrap();
        let mut ciphertext = Vec::new();
        let result = encryptor
            .encrypt_streaming(&kp.public, Cursor::new(&plaintext), &mut ciphertext)
            .await
            .unwrap();
        assert!(result.outboard.is_empty());

        let authorized = 0..plaintext.len() as u64;
        let proof = encode_window_proof(
            &ciphertext,
            &result.outboard,
            result.bao_hash,
            authorized.clone(),
        )
        .await;
        let mut out = Vec::new();
        encryptor
            .decrypt_proof_window(
                &kp.secret,
                &result.wrapped_key,
                &external_trust(result.bao_hash, ciphertext.len() as u64),
                Cursor::new(proof),
                ProofWindow {
                    authorized,
                    requested: 100..200,
                },
                &mut out,
            )
            .await
            .unwrap();
        assert_eq!(out, plaintext[100..200]);

        let wide =
            make_buf((MAX_PROOF_WINDOW_GROUPS as usize + 1) * PROOF_WINDOW_GROUP_BYTES as usize);
        let mut wide_ct = Vec::new();
        let wide_result = encryptor
            .encrypt_streaming(&kp.public, Cursor::new(&wide), &mut wide_ct)
            .await
            .unwrap();
        let err = encryptor
            .decrypt_proof_window(
                &kp.secret,
                &wide_result.wrapped_key,
                &external_trust(wide_result.bao_hash, wide_ct.len() as u64),
                Cursor::new(Vec::<u8>::new()),
                ProofWindow {
                    authorized: 0..wide_ct.len() as u64,
                    requested: 0..1,
                },
                &mut Vec::new(),
            )
            .await
            .expect_err("65 groups must be rejected before the proof is accepted");
        assert!(matches!(err, CoreError::ProofWindowBounds), "{err}");
    }

    #[tokio::test]
    async fn test_proof_window_rejects_unaligned_and_out_of_bounds() {
        let plaintext = make_buf(64 * 1024);
        let backend = MockBackend;
        let encryptor = HybridEncryptor::new(backend);
        let kp = encryptor.backend().generate_keypair().unwrap();
        let mut ciphertext = Vec::new();
        let result = encryptor
            .encrypt_streaming(&kp.public, Cursor::new(&plaintext), &mut ciphertext)
            .await
            .unwrap();
        let trust = external_trust(result.bao_hash, ciphertext.len() as u64);

        let err = encryptor
            .decrypt_proof_window(
                &kp.secret,
                &result.wrapped_key,
                &trust,
                Cursor::new(Vec::<u8>::new()),
                ProofWindow {
                    authorized: 100..16 * 1024,
                    requested: 100..200,
                },
                &mut Vec::new(),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, CoreError::ProofWindowBounds), "{err}");

        let err = encryptor
            .decrypt_proof_window(
                &kp.secret,
                &result.wrapped_key,
                &trust,
                Cursor::new(Vec::<u8>::new()),
                ProofWindow {
                    authorized: 0..ciphertext.len() as u64 + 16 * 1024,
                    requested: 0..10,
                },
                &mut Vec::new(),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, CoreError::RangeOutOfBounds { .. }), "{err}");
    }

    #[tokio::test]
    async fn test_proof_window_wrong_key_and_metadata() {
        let plaintext = make_buf(32 * 1024);
        let backend = MockBackend;
        let encryptor = HybridEncryptor::new(backend);
        let kp = encryptor.backend().generate_keypair().unwrap();
        let other = encryptor.backend().generate_keypair().unwrap();
        let mut ciphertext = Vec::new();
        let result = encryptor
            .encrypt_streaming(&kp.public, Cursor::new(&plaintext), &mut ciphertext)
            .await
            .unwrap();
        let authorized = 0..16 * 1024;
        let proof = encode_window_proof(
            &ciphertext,
            &result.outboard,
            result.bao_hash,
            authorized.clone(),
        )
        .await;
        let window = ProofWindow {
            authorized: authorized.clone(),
            requested: 0..100,
        };

        let err = encryptor
            .decrypt_proof_window(
                &other.secret,
                &result.wrapped_key,
                &external_trust(result.bao_hash, ciphertext.len() as u64),
                Cursor::new(proof.clone()),
                window.clone(),
                &mut Vec::new(),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                CoreError::Decryption(_) | CoreError::PreBackend(_) | CoreError::MetadataMismatch
            ),
            "{err}"
        );

        let err = encryptor
            .decrypt_proof_window(
                &kp.secret,
                &result.wrapped_key,
                &external_trust(result.bao_hash, ciphertext.len() as u64 - 1),
                Cursor::new(proof.clone()),
                window.clone(),
                &mut Vec::new(),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, CoreError::MetadataMismatch), "{err}");

        let mut wrong_root = result.bao_hash;
        wrong_root[0] ^= 0xff;
        let err = encryptor
            .decrypt_proof_window(
                &kp.secret,
                &result.wrapped_key,
                &external_trust(wrong_root, ciphertext.len() as u64),
                Cursor::new(proof),
                window,
                &mut Vec::new(),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, CoreError::IntegrityCheckFailed), "{err}");
    }

    #[tokio::test]
    async fn test_proof_window_malformed_trailing_mutation_and_offset() {
        let plaintext = make_buf(64 * 1024);
        let backend = MockBackend;
        let encryptor = HybridEncryptor::new(backend);
        let kp = encryptor.backend().generate_keypair().unwrap();
        let mut ciphertext = Vec::new();
        let result = encryptor
            .encrypt_streaming(&kp.public, Cursor::new(&plaintext), &mut ciphertext)
            .await
            .unwrap();
        let trust = external_trust(result.bao_hash, ciphertext.len() as u64);
        let authorized = 16 * 1024..32 * 1024;
        let mut proof = encode_window_proof(
            &ciphertext,
            &result.outboard,
            result.bao_hash,
            authorized.clone(),
        )
        .await;
        let window = ProofWindow {
            authorized: authorized.clone(),
            requested: 20_000..21_000,
        };

        let mut truncated = proof.clone();
        truncated.pop();
        let err = encryptor
            .decrypt_proof_window(
                &kp.secret,
                &result.wrapped_key,
                &trust,
                Cursor::new(truncated),
                window.clone(),
                &mut Vec::new(),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, CoreError::IntegrityCheckFailed), "{err}");

        proof.push(0x5a);
        let mut rejected = Vec::new();
        let err = encryptor
            .decrypt_proof_window(
                &kp.secret,
                &result.wrapped_key,
                &trust,
                Cursor::new(proof.clone()),
                window.clone(),
                &mut rejected,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, CoreError::TrailingProofBytes), "{err}");
        assert!(rejected.is_empty());
        proof.pop();

        let flip_at = proof.len() / 2;
        proof[flip_at] ^= 0xff;
        let err = encryptor
            .decrypt_proof_window(
                &kp.secret,
                &result.wrapped_key,
                &trust,
                Cursor::new(proof),
                window.clone(),
                &mut Vec::new(),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, CoreError::IntegrityCheckFailed), "{err}");

        let other =
            encode_window_proof(&ciphertext, &result.outboard, result.bao_hash, 0..16 * 1024).await;
        let err = encryptor
            .decrypt_proof_window(
                &kp.secret,
                &result.wrapped_key,
                &trust,
                Cursor::new(other),
                window,
                &mut Vec::new(),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                CoreError::IntegrityCheckFailed
                    | CoreError::OffsetMismatch
                    | CoreError::ProofCoverage
            ),
            "{err}"
        );
    }

    #[tokio::test]
    async fn test_proof_window_signed_root() {
        use crate::sign::{SigningKeys, VerifyPolicy, VerifyingKeys, sign_message};
        use recrypt_ffi::ed25519::ed25519_keygen;

        let plaintext = make_buf(32 * 1024);
        let backend = MockBackend;
        let encryptor = HybridEncryptor::new(backend);
        let kp = encryptor.backend().generate_keypair().unwrap();
        let mut ciphertext = Vec::new();
        let result = encryptor
            .encrypt_streaming(&kp.public, Cursor::new(&plaintext), &mut ciphertext)
            .await
            .unwrap();
        let ed = ed25519_keygen();
        let signing = SigningKeys {
            ed25519: ed.signing_key,
            ml_dsa: None,
        };
        let verifying = VerifyingKeys {
            ed25519: ed.verifying_key,
            ml_dsa: None,
        };
        let mut payload = result.wrapped_key.to_bytes();
        payload.extend(&result.bao_hash);
        let signature = sign_message(&payload, &signing).unwrap();

        let authorized = 0..16 * 1024;
        let proof = encode_window_proof(
            &ciphertext,
            &result.outboard,
            result.bao_hash,
            authorized.clone(),
        )
        .await;
        let mut out = Vec::new();
        encryptor
            .decrypt_proof_window(
                &kp.secret,
                &result.wrapped_key,
                &StoredRootTrust::Signed {
                    bao_hash: result.bao_hash,
                    ciphertext_len: ciphertext.len() as u64,
                    signature: &signature,
                    verifying_keys: &verifying,
                    policy: VerifyPolicy::PqOptional,
                },
                Cursor::new(proof.clone()),
                ProofWindow {
                    authorized: authorized.clone(),
                    requested: 0..32,
                },
                &mut out,
            )
            .await
            .unwrap();
        assert_eq!(out, plaintext[..32]);

        let mut forged = result.bao_hash;
        forged[1] ^= 0x01;
        let err = encryptor
            .decrypt_proof_window(
                &kp.secret,
                &result.wrapped_key,
                &StoredRootTrust::Signed {
                    bao_hash: forged,
                    ciphertext_len: ciphertext.len() as u64,
                    signature: &signature,
                    verifying_keys: &verifying,
                    policy: VerifyPolicy::PqOptional,
                },
                Cursor::new(proof),
                ProofWindow {
                    authorized,
                    requested: 0..32,
                },
                &mut Vec::new(),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, CoreError::Signature(_)), "{err}");
    }
}
