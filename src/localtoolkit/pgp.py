from __future__ import annotations

import argparse
import getpass
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Sequence


class PGPError(ValueError):
    pass


def _gpg() -> str:
    binary = shutil.which("gpg")
    if not binary:
        raise PGPError("GnuPG is not installed. Install it from your operating system's trusted package repository.")
    return binary


def _home(value: Path | None = None) -> Path:
    path = value or Path(os.environ.get("PGP_TOOLKIT_HOME", "~/.local/share/local-pgp-toolkit")).expanduser()
    if path.is_symlink() or (path.exists() and not path.is_dir()):
        raise PGPError("The tool's keyring path must be a real directory, not a symbolic link or file.")
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.chmod(0o700)
    return path.resolve()


def _temp(prefix: str):
    root = Path("/dev/shm")
    if not root.is_dir() or not os.access(root, os.W_OK):
        raise PGPError("A writable memory-backed /dev/shm is required for temporary private data.")
    return tempfile.TemporaryDirectory(prefix=prefix, dir=root)


def _run(args: Sequence[str], home: Path, passphrase: str | None = None) -> bytes:
    command = [_gpg(), "--no-options", "--no-auto-key-retrieve", "--homedir", str(home)]
    data = None
    if passphrase is not None:
        if "\n" in passphrase or "\r" in passphrase:
            raise PGPError("Passphrases cannot contain line breaks.")
        command.extend(["--batch", "--pinentry-mode", "loopback", "--passphrase-fd", "0"])
        data = (passphrase + "\n").encode("utf-8")
    result = subprocess.run(command + list(args), input=data, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, check=False)
    if result.returncode:
        raise PGPError("GnuPG could not complete the operation. Check the selected file, key, and passphrase.")
    return result.stdout


def _kill_agent(home: Path) -> None:
    conf = shutil.which("gpgconf")
    if conf:
        subprocess.run([conf, "--homedir", str(home), "--kill", "gpg-agent"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)


def _fingerprints(home: Path, secret: bool = False) -> set[str]:
    flag = "--list-secret-keys" if secret else "--list-keys"
    raw = _run(["--batch", "--with-colons", flag], home).decode("utf-8", "replace")
    primary = False
    fingerprints: set[str] = set()
    for line in raw.splitlines():
        fields = line.split(":")
        if fields[0] in ({"sec"} if secret else {"pub"}):
            primary = True
        elif fields[0] in ({"ssb", "pub", "sub"} if secret else {"sub"}):
            primary = False
        elif fields[0] == "fpr" and primary and len(fields) > 9:
            fingerprints.add(fields[9].upper())
            primary = False
    return fingerprints


def _fingerprint(value: str) -> str:
    normalized = re.sub(r"[\s:]", "", value).upper()
    if not re.fullmatch(r"[0-9A-F]{40,64}", normalized):
        raise PGPError("Enter the complete 40- or 64-character fingerprint, not a short key ID.")
    return normalized


def _passphrase(label: str, confirm: bool = False) -> str:
    if not sys.stdin.isatty() or not sys.stderr.isatty():
        raise PGPError("Run this command in a terminal; passphrases are never accepted from command arguments or environment variables.")
    try:
        first = getpass.getpass(label)
        if confirm and first != getpass.getpass("Confirm passphrase: "):
            raise PGPError("The passphrases did not match.")
    except (EOFError, KeyboardInterrupt) as exc:
        raise PGPError("Passphrase entry was cancelled.") from exc
    if len(first) < 12 or "\n" in first or "\r" in first:
        raise PGPError("Use a passphrase with at least 12 characters and no line breaks.")
    return first


def _new_output(value: Path) -> Path:
    path = value.expanduser()
    if path.exists() or path.is_symlink():
        raise PGPError("That output already exists. Nothing was overwritten.")
    parent = path.parent.resolve()
    if not parent.is_dir():
        raise PGPError("The output folder must already exist.")
    return parent / path.name


def _publish(staged: Path, destination: Path, mode: int) -> None:
    fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), mode)
    try:
        with os.fdopen(fd, "wb") as out, staged.open("rb") as source:
            shutil.copyfileobj(source, out)
    except Exception:
        destination.unlink(missing_ok=True)
        raise
    os.chmod(destination, mode)


def generate_key(name: str, email: str, home: Path | None = None) -> str:
    if not name.strip() or len(name) > 80 or any(char in name for char in "\r\n<>"):
        raise PGPError("Enter a name of 1–80 characters without angle brackets or line breaks.")
    if not re.fullmatch(r"[^\s<>@]+@[^\s<>@]+\.[^\s<>@]+", email):
        raise PGPError("Enter a valid email address.")
    directory = _home(home)
    listing = _run(["--batch", "--with-colons", "--list-keys"], directory).decode("utf-8", "replace")
    if email.casefold() in listing.casefold():
        raise PGPError("A key for that email already exists in this tool's keyring. No key was changed.")
    secret = _passphrase("New key passphrase (hidden): ", confirm=True)
    uid = f"{name.strip()} <{email}>"
    _run(["--quick-generate-key", uid, "ed25519", "cert", "2y"], directory, secret)
    candidates = _fingerprints(directory)
    matches = []
    for fingerprint in candidates:
        raw = _run(["--batch", "--with-colons", "--list-keys", fingerprint], directory).decode("utf-8", "replace")
        if email.casefold() in raw.casefold():
            matches.append(fingerprint)
    if len(matches) != 1:
        raise PGPError("GnuPG created a key but it could not be identified safely. Keep the keyring for inspection.")
    fingerprint = matches[0]
    try:
        _run(["--quick-add-key", fingerprint, "ed25519", "sign", "2y"], directory, secret)
        _run(["--quick-add-key", fingerprint, "cv25519", "encrypt", "2y"], directory, secret)
    finally:
        del secret
        _kill_agent(directory)
    revocation = directory / "openpgp-revocs.d" / f"{fingerprint}.rev"
    print("Full fingerprint: " + fingerprint)
    if revocation.is_file():
        print("Store this revocation certificate offline: " + str(revocation))
    print("This tool uses its own private keyring; your existing GnuPG keyring was not changed.")
    return fingerprint


def export_public(fingerprint: str, output: Path, home: Path | None = None) -> Path:
    directory = _home(home)
    selected = _fingerprint(fingerprint)
    if selected not in _fingerprints(directory):
        raise PGPError("That public key is not in this tool's keyring.")
    destination = _new_output(output)
    with _temp("pgp-public-") as temp:
        staged = Path(temp) / "public.asc"
        _run(["--armor", "--output", str(staged), "--export", selected], directory)
        _publish(staged, destination, 0o644)
    print("Public key exported: " + str(destination))
    return destination


def import_public(source: Path, home: Path | None = None) -> str:
    path = source.expanduser().resolve(strict=True)
    if not path.is_file():
        raise PGPError("Choose one regular public-key file.")
    directory = _home(home)
    with _temp("pgp-import-") as temp:
        temporary = Path(temp) / "keyring"
        temporary.mkdir(mode=0o700)
        _run(["--import", str(path)], temporary)
        public = _fingerprints(temporary)
        private = _fingerprints(temporary, secret=True)
        if len(public) != 1 or private:
            raise PGPError("The file must contain exactly one public key and no private key material.")
        selected = next(iter(public))
        if selected in _fingerprints(directory):
            raise PGPError("That public key is already in this keyring. Nothing was changed.")
        print("Verify this complete fingerprint with the owner through a separate trusted channel:\n" + selected)
        if not sys.stdin.isatty():
            raise PGPError("Fingerprint confirmation must be typed in a terminal.")
        if _fingerprint(input("Type the complete fingerprint to confirm: ")) != selected:
            raise PGPError("Fingerprint confirmation did not match; no key was imported.")
        _run(["--import", str(path)], directory)
    print("Public key imported: " + selected)
    return selected


def encrypt_file(source: Path, recipient: str, output: Path, home: Path | None = None) -> Path:
    directory = _home(home)
    selected = _fingerprint(recipient)
    if selected not in _fingerprints(directory):
        raise PGPError("The recipient's complete fingerprint is not in the tool's keyring.")
    source = source.expanduser().resolve(strict=True)
    if not source.is_file():
        raise PGPError("Choose a regular input file.")
    destination = _new_output(output)
    with _temp("pgp-encrypt-") as temp:
        staged = Path(temp) / "encrypted.gpg"
        _run(["--batch", "--trust-model", "always", "--output", str(staged), "--recipient", selected,
              "--encrypt", str(source)], directory)
        _publish(staged, destination, 0o600)
    return destination


def decrypt_file(source: Path, output: Path, home: Path | None = None) -> Path:
    directory = _home(home)
    source = source.expanduser().resolve(strict=True)
    if not source.is_file():
        raise PGPError("Choose a regular encrypted file.")
    destination = _new_output(output)
    secret = _passphrase("Key passphrase (hidden): ")
    with _temp("pgp-decrypt-") as temp:
        staged = Path(temp) / "plaintext"
        try:
            _run(["--output", str(staged), "--decrypt", str(source)], directory, secret)
            _publish(staged, destination, 0o600)
        finally:
            del secret
            _kill_agent(directory)
    print("Decrypted file created with owner-only permissions: " + str(destination))
    return destination


def sign_file(source: Path, fingerprint: str, output: Path, home: Path | None = None) -> Path:
    directory = _home(home)
    selected = _fingerprint(fingerprint)
    if selected not in _fingerprints(directory, secret=True):
        raise PGPError("That private signing key is not in this tool's keyring.")
    source = source.expanduser().resolve(strict=True)
    if not source.is_file():
        raise PGPError("Choose a regular file to sign.")
    destination = _new_output(output)
    secret = _passphrase("Key passphrase (hidden): ")
    with _temp("pgp-sign-") as temp:
        staged = Path(temp) / "signature.asc"
        try:
            _run(["--local-user", selected, "--armor", "--detach-sign", "--output", str(staged), str(source)], directory, secret)
            _publish(staged, destination, 0o644)
        finally:
            del secret
            _kill_agent(directory)
    return destination


def verify_signature(signature: Path, source: Path, home: Path | None = None) -> str:
    directory = _home(home)
    signature = signature.expanduser().resolve(strict=True)
    source = source.expanduser().resolve(strict=True)
    status = _run(["--status-fd", "1", "--verify", str(signature), str(source)], directory).decode("utf-8", "replace")
    for line in status.splitlines():
        if line.startswith("[GNUPG:] VALIDSIG "):
            fields = line.split()
            fingerprint = fields[11].upper() if len(fields) > 11 else fields[2].upper()
            print("Signature is valid. Signer primary-key fingerprint: " + fingerprint)
            print("A valid signature proves control of this key, not the real-world identity of its owner.")
            return fingerprint
    raise PGPError("GnuPG did not report a valid signature.")


def _primary_secret_fingerprints(home: Path) -> set[str]:
    raw = _run(["--batch", "--with-colons", "--list-secret-keys"], home).decode("utf-8", "replace")
    primary = False
    result: set[str] = set()
    for line in raw.splitlines():
        fields = line.split(":")
        if fields[0] == "sec":
            primary = True
        elif fields[0] in {"ssb", "pub", "sub"}:
            primary = False
        elif fields[0] == "fpr" and primary and len(fields) > 9:
            result.add(fields[9].upper())
            primary = False
    return result


def backup_key(fingerprint: str, output: Path, home: Path | None = None) -> Path:
    directory = _home(home)
    selected = _fingerprint(fingerprint)
    if selected not in _primary_secret_fingerprints(directory):
        raise PGPError("That secret key is not in this tool's keyring.")
    destination = _new_output(output)
    key_secret = _passphrase("Key passphrase (hidden): ")
    backup_secret = _passphrase("New backup passphrase (hidden): ", confirm=True)
    try:
        with _temp("pgp-backup-") as temp:
            staged_key = Path(temp) / "private-key.asc"
            staged_backup = Path(temp) / "private-key-backup.gpg"
            _run(["--armor", "--output", str(staged_key), "--export-secret-keys", selected], directory, key_secret)
            os.chmod(staged_key, 0o600)
            _run(["--symmetric", "--cipher-algo", "AES256", "--output", str(staged_backup), str(staged_key)], directory, backup_secret)
            os.chmod(staged_backup, 0o600)
            restore_test(staged_backup, backup_secret, key_secret, selected)
            _publish(staged_backup, destination, 0o600)
    finally:
        del key_secret
        del backup_secret
        _kill_agent(directory)
    print("Encrypted key backup created and restored into a temporary keyring: " + str(destination))
    print("Store the backup offline and keep its passphrase separately.")
    return destination


def restore_test(backup: Path, backup_passphrase: str | None = None,
                 key_passphrase: str | None = None, expected_fingerprint: str | None = None) -> str:
    path = backup.expanduser().resolve(strict=True)
    if backup_passphrase is None:
        backup_passphrase = _passphrase("Backup passphrase (hidden): ")
    if key_passphrase is None:
        key_passphrase = _passphrase("Original key passphrase (hidden): ")
    with _temp("pgp-restore-test-") as temp:
        temporary = Path(temp)
        staged_key = temporary / "private-key.asc"
        home = temporary / "keyring"
        home.mkdir(mode=0o700)
        _run(["--output", str(staged_key), "--decrypt", str(path)], temporary, backup_passphrase)
        os.chmod(staged_key, 0o600)
        _run(["--import", str(staged_key)], home, key_passphrase)
        fingerprints = _primary_secret_fingerprints(home)
        if len(fingerprints) != 1:
            raise PGPError("The backup did not restore exactly one private key.")
        restored = next(iter(fingerprints))
        if expected_fingerprint and restored != expected_fingerprint:
            raise PGPError("The backup restored a different key than expected.")
        _kill_agent(home)
    print("The encrypted backup restored successfully in memory-backed temporary storage; its keyring was discarded.")
    return restored


def restore_key(backup: Path, home: Path | None = None) -> str:
    directory = _home(home)
    path = backup.expanduser().resolve(strict=True)
    backup_secret = _passphrase("Backup passphrase (hidden): ")
    key_secret = _passphrase("Original key passphrase (hidden): ")
    try:
        with _temp("pgp-restore-") as temp:
            temporary = Path(temp)
            staged_key = temporary / "private-key.asc"
            imported_home = temporary / "keyring"
            imported_home.mkdir(mode=0o700)
            _run(["--output", str(staged_key), "--decrypt", str(path)], temporary, backup_secret)
            os.chmod(staged_key, 0o600)
            _run(["--import", str(staged_key)], imported_home, key_secret)
            fingerprints = _primary_secret_fingerprints(imported_home)
            if len(fingerprints) != 1:
                raise PGPError("The backup did not contain exactly one private key.")
            selected = next(iter(fingerprints))
            if selected in _primary_secret_fingerprints(directory):
                raise PGPError("That private key is already in this tool's keyring. Nothing was overwritten.")
            print("Verify the full fingerprint against your offline record:\n" + selected)
            if not sys.stdin.isatty() or _fingerprint(input("Type the full fingerprint to restore: ")) != selected:
                raise PGPError("Fingerprint confirmation failed. The working keyring was not changed.")
            _run(["--import", str(staged_key)], directory, key_secret)
            if selected not in _primary_secret_fingerprints(directory):
                raise PGPError("GnuPG did not import the confirmed secret key.")
    finally:
        del backup_secret
        del key_secret
        _kill_agent(directory)
    print("The confirmed key was restored to the tool's private keyring: " + selected)
    return selected


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Offline OpenPGP helper powered by GnuPG.")
    commands = parser.add_subparsers(dest="command", required=True)
    keygen = commands.add_parser("keygen", help="Create a protected Ed25519 key with signing and encryption subkeys.")
    keygen.add_argument("--name", required=True)
    keygen.add_argument("--email", required=True)
    keygen.add_argument("--home", type=Path)
    listing = commands.add_parser("fingerprints", help="List the tool keyring's primary-key fingerprints.")
    listing.add_argument("--home", type=Path)
    export = commands.add_parser("export-public", help="Export only public key data.")
    export.add_argument("--fingerprint", required=True)
    export.add_argument("--output", required=True, type=Path)
    export.add_argument("--home", type=Path)
    imp = commands.add_parser("import-public", help="Import one public key after fingerprint confirmation.")
    imp.add_argument("--input", required=True, type=Path)
    imp.add_argument("--home", type=Path)
    encrypt = commands.add_parser("encrypt", help="Encrypt a file for a full recipient fingerprint.")
    encrypt.add_argument("--recipient", required=True)
    encrypt.add_argument("--input", required=True, type=Path)
    encrypt.add_argument("--output", required=True, type=Path)
    encrypt.add_argument("--home", type=Path)
    decrypt = commands.add_parser("decrypt", help="Decrypt to a new owner-only file.")
    decrypt.add_argument("--input", required=True, type=Path)
    decrypt.add_argument("--output", required=True, type=Path)
    decrypt.add_argument("--home", type=Path)
    sign = commands.add_parser("sign", help="Create an ASCII-armored detached signature.")
    sign.add_argument("--fingerprint", required=True)
    sign.add_argument("--input", required=True, type=Path)
    sign.add_argument("--output", required=True, type=Path)
    sign.add_argument("--home", type=Path)
    verify = commands.add_parser("verify", help="Verify a detached signature.")
    verify.add_argument("--signature", required=True, type=Path)
    verify.add_argument("--input", required=True, type=Path)
    verify.add_argument("--home", type=Path)
    backup = commands.add_parser("backup", help="Encrypt a private-key backup and test-restore it in memory.")
    backup.add_argument("--fingerprint", required=True)
    backup.add_argument("--output", required=True, type=Path)
    backup.add_argument("--home", type=Path)
    restore_test_parser = commands.add_parser("restore-test", help="Test a backup without changing the working keyring.")
    restore_test_parser.add_argument("--input", required=True, type=Path)
    restore_test_parser.add_argument("--home", type=Path)
    restore = commands.add_parser("restore", help="Restore a backup after key-passphrase and fingerprint confirmation.")
    restore.add_argument("--input", required=True, type=Path)
    restore.add_argument("--home", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == "keygen":
            generate_key(args.name, args.email, args.home)
        elif args.command == "fingerprints":
            for fingerprint in sorted(_fingerprints(_home(args.home))):
                print(fingerprint)
        elif args.command == "export-public":
            export_public(args.fingerprint, args.output, args.home)
        elif args.command == "import-public":
            import_public(args.input, args.home)
        elif args.command == "encrypt":
            encrypt_file(args.input, args.recipient, args.output, args.home)
        elif args.command == "decrypt":
            decrypt_file(args.input, args.output, args.home)
        elif args.command == "sign":
            sign_file(args.input, args.fingerprint, args.output, args.home)
        elif args.command == "verify":
            verify_signature(args.signature, args.input, args.home)
        elif args.command == "backup":
            backup_key(args.fingerprint, args.output, args.home)
        elif args.command == "restore-test":
            restore_test(args.input)
        elif args.command == "restore":
            restore_key(args.input, args.home)
    except (PGPError, OSError, subprocess.SubprocessError) as exc:
        print("PGP tool: " + str(exc), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())