# PGP Toolkit

`pgp-toolkit` is a free local OpenPGP helper that uses the system's maintained GnuPG program and a dedicated keyring at `~/.local/share/local-pgp-toolkit`. It does not use or modify the normal GnuPG keyring. The CLI requires a terminal for passphrases; passphrases are never accepted as command-line arguments or environment variables.

## Common workflow

1. Install GnuPG from the operating system's trusted package source, then install this project with `python3 -m pip install .`.
2. Run `pgp-toolkit keygen --name "Your Name" --email you@example.net`. Choose and confirm a strong key passphrase in the terminal. Record the full primary fingerprint and store the generated revocation certificate offline.
3. Share only the public key: `pgp-toolkit export-public --fingerprint FULL_FINGERPRINT --output my-public-key.asc`. When importing someone else's key, confirm the complete fingerprint through a separate trusted channel before approving it.
4. Encrypt a file to a recipient's confirmed fingerprint with `pgp-toolkit encrypt --input file --recipient FULL_FINGERPRINT --output file.asc`. The recipient decrypts with `pgp-toolkit decrypt --input file.asc --output file`.
5. Use `pgp-toolkit sign` and `pgp-toolkit verify` for detached signatures. Verification is only meaningful after the signer's public key has been authenticated separately.
6. Protect a key with `pgp-toolkit backup --fingerprint FULL_FINGERPRINT --output private-key.gpg`. The backup has a separate passphrase and is immediately restore-tested in a temporary keyring. Move the encrypted backup off the device and keep its passphrase separately. `pgp-toolkit restore-test --input private-key.gpg` checks a backup without changing the active keyring; `pgp-toolkit restore --input private-key.gpg` imports it only after key-passphrase and fingerprint confirmation.

Output files are created without overwriting existing files. Temporary private-key material is limited to memory-backed storage, is removed after use, and is never written to command output. The implementation uses standard GnuPG key and message formats for interoperability. It is not a substitute for independently verifying fingerprints or safeguarding recovery material.
