# Security Policy — VaultNotes

## Threat Model Summary
- **Untrusted sync server:** The relay database (`sync-server`) and blob store
  must contain only opaque ciphertext, public keys, hashed device tokens, and
  routing metadata (`vault_id`, `op_id`, `device_id`, `key_epoch`, `cursor`).
- **Client-side protection:** Decrypted note text and search indexes should only
  exist in memory while unlocked (or in a SQLCipher-encrypted local database).
- **Blob integrity:** `PUT /v1/blobs/{sha256}` verifies the digest of the
  uploaded ciphertext before persisting it.
- **Device revocation:** Compromised devices are revoked via bearer-auth
  `POST /v1/devices/revoke`, and remaining clients rotate `key_epoch`.

## Reporting a Vulnerability
Please report security issues privately via the repository's security advisory
channel before opening a public issue.
