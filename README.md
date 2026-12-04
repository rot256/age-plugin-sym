# age-plugin-sym

A symmetric [age](https://age-encryption.org) recipient: the file key is wrapped under a passphrase with Argon2i and ChaCha20-Poly1305.
It lets a sops key group depend on a passphrase alone, with no public-key assumption.

```sh
go install github.com/rot256/age-plugin-sym@latest
```

## With sops

```sh
age-plugin-sym recipient   # for .sops.yaml
age-plugin-sym identity    # for SOPS_AGE_KEY
```

Neither string is secret. The plugin reads the passphrase (one line, 32 to 1024 bytes) from exactly one of:

- `AGE_PLUGIN_SYM_PASSPHRASE_FILE`: a file.
- `AGE_PLUGIN_SYM_KEYCHAIN_SERVICE`: a macOS login keychain item, created with `age-plugin-sym keychain-store SERVICE < file` so that only this binary can read it.

## As a Go library

```go
p, err := sym.NewPassphrase(secret)
if err != nil {
	return err
}
defer p.Wipe()

r, err := age.Decrypt(in, sym.NewIdentity(p))
w, err := age.Encrypt(out, sym.NewRecipient(p))
```

Files cross freely between the library and the plugin.

## Format

- `kek = Argon2i(passphrase, salt, t = 4, m = 64 MiB, p = 4)`, 32 bytes.
- `salt`: 32 random bytes per stanza, so each kek is used once and the nonce is zero.
- `ChaCha20-Poly1305(kek, nonce = 0, file key, ad = "age-plugin-sym:v1:wrap")`.
- Stanza `-> sym`, body `0x01 || salt || ciphertext` (65 bytes).
- The first body byte is the version, which fixes every parameter.
- Malformed stanzas are rejected before Argon2i runs. All authentication failures return `age.ErrIncorrectIdentity`.

`TestKnownAnswerV1` pins the encoding against an independent implementation.

## Security

- The passphrase is the whole secret. Use 256 random bits (`openssl rand -base64 32`).
- The end-to-end bound is age's 128-bit file key, as for every age recipient.
- Stanzas carry age's `postquantum` label, so age will not combine them with classical recipients in one file. sops wraps each key separately, so key groups can still mix them.
