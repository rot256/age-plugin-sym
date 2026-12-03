# age-plugin-sym

A symmetric age recipient, so a sops key group depends on a passphrase alone.
It is the third Shamir group of `.sops.yaml`: a post-quantum hedge that assumes no public-key primitive, ML-KEM included.

## Construction (v1, frozen)

- Key-encryption key: `Argon2i(passphrase, salt)`, 32 bytes; Argon2i is the data-independent variant (RFC 9106).
  t = 4 passes, m = 64 MiB, p = 4 lanes.
- `salt`: 32 fresh random bytes per stanza, so every key-encryption key is used once and the nonce is fixed at zero.
- Wrap: `ChaCha20-Poly1305(kek, nonce = 0, plaintext = age file key, ad = "age-plugin-sym:v1:wrap")`.
- Stanza: `-> sym` (no arguments), body `0x01 || salt || ciphertext` (1 + 32 + 32 bytes).
- Malformed stanzas (arguments, length, unknown version) are rejected before Argon2i; every authentication failure is one error (`age.ErrIncorrectIdentity`).
- Parameters live in the code per version, never in the stanza; a change is a new version byte.
- `TestKnownAnswerV1` freezes the encoding, checked against an independent implementation (Python cryptography: Argon2i from OpenSSL, ChaCha20-Poly1305).

The key-encryption key is 256-bit; the end-to-end bound is age's 16-byte file key (128-bit, as for every age recipient, ML-KEM included), decided 2026-12-03.

## Use

- Passphrase: one line of 32 to 1024 bytes, used as is (the repo's: 32 random bytes in base64, also in the password manager).
  From the macOS login keychain item named by `AGE_PLUGIN_SYM_KEYCHAIN_SERVICE` (the repo's: `infra-sops-sym`), or from the file named by `AGE_PLUGIN_SYM_PASSPHRASE_FILE`; exactly one may be set.
- Keychain: `age-plugin-sym keychain-store SERVICE < file` creates the item from the plugin itself, so its access list trusts only this binary.
  Any other program (`security`, scripts, agents running as the user) gets the "wants to access your keychain" dialog instead of the secret.
  The binary is ad-hoc signed and the access list names its code hash: after a rebuild that changes it, macOS asks once for the new binary (Always Allow).
- `age-plugin-sym recipient`: the recipient for `.sops.yaml`.
- `age-plugin-sym identity`: the identity sops needs to call the plugin (`SOPS_AGE_KEY`); no secret in it.
- Install: `just sym-plugin` (`go install` into `~/go/bin`).
- Test: `go test ./...` (real Argon2i parameters; one test builds the binary and drives it through age's plugin client); `AGE_PLUGIN_SYM_KEYCHAIN_TEST=1` adds a round trip through a temporary login keychain item.
