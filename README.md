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

`recipient` needs the passphrase and prints a recipient specific to it: encrypting to it with another passphrase fails.
Neither string holds the passphrase, but the recipient, like a file encrypted to it, lets anyone test guesses at it: use a random passphrase.
The plugin reads the passphrase (any length; a single trailing newline is stripped) from exactly one of:

- `AGE_PLUGIN_SYM_PASSPHRASE_FILE`: a file, by absolute path.
- `AGE_PLUGIN_SYM_KEYCHAIN_SERVICE`: a macOS login keychain item, created with `age-plugin-sym keychain-store SERVICE < file`.
  Other programs get a keychain prompt to read the item, but any program running as the user can still run the plugin.

## As a Go library

```go
p := sym.NewPassphrase(secret)
defer p.Wipe()

r, err := age.Decrypt(in, sym.NewIdentity(p))
w, err := age.Encrypt(out, sym.NewRecipient(p))
```

Files cross freely between the library and the plugin.
