# Quantum safety

Zaphod is a **burned test identity**. This page records what its crypto is, what
it is not, and what would have to change for a real identity. It is a caveat, not
a migration: the fixture is deliberately classical because its purpose is to be
public.

## What is classical

| operation | algorithm | quantum-safe? |
| --- | --- | --- |
| note and artifact signatures | Ed25519 over SSHSIG (`ssh-keygen -Y`) | **no** |
| key fingerprints and pins | SHA-256 | yes (hash) |
| note encryption | age to the Ed25519 key (X25519) | **no** for confidentiality |
| SSH transport | OpenSSH default KEX | hybrid `sntrup761x25519` on current OpenSSH |

Shor's algorithm recovers an Ed25519 private key from its public key. That is
why the burned key is safe to publish and why it is useless as a credential: it
is already public. For a **real** identity, publishing the public half would be
enough for a future quantum adversary to sign as that identity.

age recipients are X25519. age has no standard ML-KEM recipient, so encrypting
notes to an age identity is classical confidentiality even if the signature over
the ciphertext is post-quantum. Transport and data-at-rest are different
properties; OpenSSH's hybrid key exchange protects the wire, not the artifact.

## What would be quantum-safe

- **Signatures:** ML-DSA-65 (FIPS 204). isotope implements it for certificates,
  receipts and seed bundles (`SignReceiptMLDSA65`, `-alg ml-dsa-65`). OpenSSH has
  no standard ML-DSA signature key type, so `ssh-keygen -t ed25519` cannot be
  switched by a flag.
- **Key exchange:** a hybrid KEM (e.g. X25519 + ML-KEM-768). OpenSSH's
  `sntrup761x25519` is the deployed example; age would need an ML-KEM recipient
  plugin.
- **Pinning:** pin only the post-quantum root. A trust set that also pins an
  Ed25519 root still accepts Ed25519 evidence and is therefore hybrid, not
  quantum-safe.

## For this repository

Do not replace the burned Ed25519 vector with an ML-DSA key and call it a
migration. The guard (`scripts/guard-keys.sh`), the fingerprint pin, the SSHSIG
namespaces and the age scripts all assume the current shape. A real deployment
that wants quantum-safe evidence should use isotope's ML-DSA path for the
artifact signature and keep the burned key as a test vector.

See `isotope/docs/quantum-safe.md` for the protocol-level model.
