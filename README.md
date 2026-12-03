# Log Encryption with age & GPG Guide

A beginner-friendly guide to protecting security logs at rest: why logs need encryption, how **age** and **GPG** work, how to layer them, and how to automate sealing logs on a server that should never be able to read them back.

---

## Table of Contents
1. [Why encrypt logs](#why-encrypt-logs)
2. [Public-key encryption for logs](#public-key-encryption-for-logs)
3. [age](#age)
4. [GPG](#gpg)
5. [Layering age + GPG](#layering-age--gpg)
6. [Automating log sealing](#automating-log-sealing)
7. [Key management](#key-management)
8. [Retention](#retention)
9. [Decrypting for analysis](#decrypting-for-analysis)
10. [Common mistakes](#common-mistakes)

---

## Why encrypt logs

Security logs contain sensitive data:
- IP addresses of users and attackers
- Usernames, sometimes passwords typed into the wrong field
- Internal hostnames and network layout
- Captured attacker payloads

If a server is compromised, plaintext logs tell the attacker **what you detected** and **how your network looks**. Encrypting logs once they are closed protects history even after a breach.

## Public-key encryption for logs

The key idea: the server only has the **public key**.

```
server (public key)  --encrypt-->  file.age  --copy-->  your machine (private key) --decrypt-->
```

- The server can encrypt new logs.
- The server **cannot decrypt** old logs, even if fully compromised.
- Only the holder of the private key (kept offline) can read them.

## age

[age](https://github.com/FiloSottile/age) is a simple, modern file encryption tool (X25519 + ChaCha20-Poly1305).

```bash
sudo apt install age
age-keygen -o key.txt            # prints "Public key: age1..."
```

Encrypt with the public key only:
```bash
age -r age1examplepublickey... -o log.jsonl.age log.jsonl
```

Decrypt with the private key:
```bash
age -d -i key.txt -o log.jsonl log.jsonl.age
```

Passphrase mode (no key file):
```bash
age -p -o secret.age secret.txt
```

Pros: tiny, no config, no keyring, hard to misuse.

## GPG

GnuPG implements OpenPGP and is widely supported.

```bash
gpg --quick-gen-key "Log Archive <logs@example.invalid>" cv25519 encr never
gpg --armor --export logs@example.invalid > logs-public.asc
gpg --armor --export-secret-keys logs@example.invalid > logs-secret.asc   # keep offline
```

On the server, import only the public key and encrypt:
```bash
gpg --import logs-public.asc
gpg --batch --yes --trust-model always \
    --cipher-algo AES256 -r logs@example.invalid \
    -o log.jsonl.gpg -e log.jsonl
```

Pros: standard, many tools understand it. Cons: complex, large attack surface, easy to misconfigure.

## Layering age + GPG

Encrypting twice with **independent** tools and algorithms means a flaw in one does not expose the data:

```
log.jsonl  --age (X25519/ChaCha20)-->  log.jsonl.age  --gpg (cv25519/AES-256)-->  log.jsonl.age.gpg
```

```bash
age -r "$AGE_PUB" log.jsonl \
 | gpg --batch --trust-model always --cipher-algo AES256 -r "$GPG_ID" -e \
 > log.jsonl.age.gpg
```

Decrypt in reverse order:
```bash
gpg -d log.jsonl.age.gpg | age -d -i key.txt > log.jsonl
```

Is it necessary? For most people one well-implemented layer (age) is enough. Layering is defence in depth against implementation bugs and key compromise of one system.

## Automating log sealing

Pattern for a systemd timer that seals closed logs every few minutes:

```bash
#!/bin/bash
# seal-logs.sh (example)
set -euo pipefail
SRC=/var/log/myapp
OUT=/var/log/myapp/archive
for f in "$SRC"/*.jsonl; do
  [ -s "$f" ] || continue
  tmp="$f.sealing"
  mv "$f" "$tmp"                                  # rotate first, the app reopens a new file
  dest="$OUT/$(basename "$f" .jsonl)-$(date -u +%Y%m%dT%H%M%SZ).jsonl.age.gpg"
  age -r "$AGE_PUB" "$tmp" \
    | gpg --batch --trust-model always --cipher-algo AES256 -r "$GPG_ID" -e > "$dest.part"
  # verify the output is a valid OpenPGP message before destroying plaintext
  gpg --list-packets "$dest.part" >/dev/null 2>&1
  mv "$dest.part" "$dest"
  shred -u "$tmp"
done
```

```ini
# seal-logs.timer
[Timer]
OnBootSec=2min
OnUnitActiveSec=10min
[Install]
WantedBy=timers.target
```

Rules:
- **Never delete plaintext until the encrypted file is verified.**
- If sealing fails, keep the file and retry; never lose logs silently.
- Keep plaintext logs on **tmpfs** (RAM) if you want them to vanish on power loss.
- `shred` is not reliable on SSDs or copy-on-write filesystems; tmpfs + encryption is the better protection.

## Key management

| Key | Where it lives |
|---|---|
| Public keys | On the server |
| Private keys | Offline: encrypted USB drive, password manager, hardware token |
| Backup of private keys | A second, separate location |

- Protect private keys with a passphrase. A key file stored next to the data it protects gives little protection if that device is stolen.
- Test recovery: decrypt an archive from the backup copy, not just from the primary.
- **Lose the private key = lose every log.** There is no recovery.

## Retention

Delete old archives on a schedule:
```bash
find /var/log/myapp/archive -name '*.age.gpg' -mtime +90 -delete
```

Pick the retention period based on your needs (incident investigation window, legal requirements, disk space).

## Decrypting for analysis

On your analysis machine:
```bash
for f in *.jsonl.age.gpg; do
  gpg -d "$f" | age -d -i key.txt
done > all.jsonl

jq -r '.src' all.jsonl | sort | uniq -c | sort -rn | head
```

Do analysis offline, and delete decrypted copies when finished.

## Common mistakes

- Putting the **private** key on the server "for convenience"
- Encrypting but never testing decryption
- One copy of the private key
- Deleting plaintext before verifying the ciphertext
- Encrypting archives but leaving years of plaintext in old rotated logs
- Forgetting other places logs live (journald, application logs, IDS output)

---

## References
- https://age-encryption.org/ and https://github.com/FiloSottile/age
- https://gnupg.org/documentation/
- RFC 9580 (OpenPGP)
