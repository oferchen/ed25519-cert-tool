# ed25519-cert-tool

[![CI](https://github.com/oferchen/ed25519-cert-tool/actions/workflows/ci.yml/badge.svg)](https://github.com/oferchen/ed25519-cert-tool/actions/workflows/ci.yml)

First-principles Rust library and CLI for **Ed25519** (RFC 8032 / RFC 8410) cryptography, X.509 certificate & chain verification, mathematical invariant proving, and post-quantum / ECDLP risk auditing.

---

## Architecture

| Module | Responsibility |
| :--- | :--- |
| [`src/lib.rs`](src/lib.rs) | Public library root exposing cryptographic primitives and certificate auditing |
| [`src/math.rs`](src/math.rs) | $\mathbb{F}_{2^{255}-19}$ radix-$2^{51}$ field arithmetic and $\mathbb{Z}_\ell$ scalar arithmetic |
| [`src/simd.rs`](src/simd.rs) | CPU-dispatched SIMD limb kernels (AArch64 NEON, x86_64 AVX2/SSE2, scalar fallback) |
| [`src/curve.rs`](src/curve.rs) | Extended Twisted Edwards $(X:Y:Z:T)$ group laws, windowed scalar multiplication, RFC 8032 compression |
| [`src/ed25519.rs`](src/ed25519.rs) | `SignatureScheme` trait, Ed25519 signing, and zero-inversion cofactored verification |
| [`src/cert.rs`](src/cert.rs) | PEM/DER X.509 parsing, Ed25519 chain verification, and parallel `audit_der_batch` risk auditing |
| [`src/cli.rs`](src/cli.rs) / [`src/main.rs`](src/main.rs) | `clap` CLI subcommands (`prove-math`, `sign`, `verify`, `verify-cert`, `verify-chain`, `audit`) |
| [`src/error.rs`](src/error.rs) | Structured `CryptoError` enum via `thiserror` |

---

## Performance & SIMD Optimizations

![Ed25519 Algorithmic & SIMD Optimization Pipeline](https://raw.githubusercontent.com/oferchen/ed25519-cert-tool/ci-assets/assets/optimization-architecture.png)

* **CPU-Dispatched SIMD/NEON (`src/simd.rs`)**:
  * **AArch64 NEON**: Uses `vld1q_u64` / `vaddq_u64` / `vsubq_u64` / `vst1q_u64` with a zero-branch `#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]` fast path.
  * **x86_64 AVX2 & SSE2**: Runtime detection via `is_x86_feature_detected!("avx2")` for 256-bit `_mm256_add_epi64` / `_mm256_sub_epi64`, falling back to baseline 128-bit SSE2.
* **Symmetric Squaring & Word Packing (`src/math.rs`)**:
  * `FieldElement::square` exploits cross-term symmetry to use **15 `u128` products** instead of 25.
  * `FieldElement::to_bytes` packs the five 51-bit limbs directly into four `u64` little-endian words without bit-by-bit loops.
* **Windowed Scalar Multiplication (`src/curve.rs`)**:
  * **4-bit Fixed Window (`scalar_mul`)**: Uses a 16-entry stack-allocated `[ExtendedPoint; 16]` table (0 heap allocations), cutting point additions by ~50%.
  * **2-bit Joint-Window Shamir's Trick (`double_scalar_mul`)**: Precomputes $[i]P + [j]Q$ for $i, j \in \{0..3\}$ on the stack, cutting point additions during signature verification by ~33%.
* **Parallel X.509 Fleet Auditing (`src/cert.rs`)**:
  * `audit_der_batch` parallelizes DER parsing and risk classification across `std::thread::available_parallelism()` via `std::thread::scope` for bundles of $\ge 8$ certificates.

---

## Mathematical Foundations

### 1. Prime Field $\mathbb{F}_{2^{255}-19}$ (`src/math.rs`)

Field arithmetic operates modulo the Crandall prime $p = 2^{255} - 19$.

* **Radix-$2^{51}$ Representation**: Each `FieldElement([u64; 5])` represents an element $x \in \mathbb{F}_p$ in 5 limbs of 51 nominal bits (`MASK51 = (1 << 51) - 1`):
  $$x = \sum_{i=0}^{4} h_i \cdot 2^{51i}$$
  Using 51 bits per `u64` leaves 13 bits of headroom for carry-free limb additions.
* **Crandall Reduction**: Because $2^{255} \equiv 19 \pmod p$, any carry out of bit 255 (limb 4) is multiplied by $19$ and folded back into limb 0 (`reduce_weak`).
* **Schoolbook Multiplication (`mul`)**: Performs a $5 \times 5$ product in `u128`. Products with index sum $i + j \ge 5$ correspond to powers $2^{51(i+j)} = 2^{255} \cdot 2^{51(i+j-5)} \equiv 19 \cdot 2^{51(i+j-5)} \pmod p$, so terms `b1..b4` are pre-multiplied by $19$ inline.
* **Underflow-Free Subtraction (`sub`)**: Computes $(a - b) \bmod p$ by adding $2p = 2^{256} - 38$ (`TWO_P_0 = (1 << 52) - 38`, `TWO_P_I = (1 << 52) - 2`) before subtracting, preventing unsigned underflow.
* **Constant-Time Canonical Encoding (`to_bytes`)**: Computes $q = \lfloor (h + 19) / 2^{255} \rfloor \in \{0, 1\}$ via carry propagation. If $h \ge p$, then $h + 19 \ge 2^{255}$ ($q = 1$), so adding $19q$ and masking each limb to 51 bits subtracts $2^{255} - 19 = p$.
* **Fermat Inversion (`inv`) & `pow22523`**: Computes $a^{-1} \equiv a^{p-2} = a^{2^{255}-21} \pmod p$ via an addition chain (254 squarings, 11 multiplications), and `pow22523` computes $a^{2^{252}-3} \pmod p$ for square-root recovery.

### 2. Scalar Field $\mathbb{Z}_\ell$ (`src/math.rs`)

Ed25519 has group order $|E(\mathbb{F}_p)| = 8\ell$ (cofactor $h = 8$), where the prime-order subgroup order is:
$$\ell = 2^{252} + 27742317777372353535851937790883648493$$
`Scalar(BigUint)` implements modular arithmetic ($\text{add}$, $\text{mul}$, $\text{neg}$) modulo $\ell$ and enforces canonical $0 \le S < \ell$ during signature decoding (`from_bytes_le_strict`).

### 3. Twisted Edwards Curve, Birational Equivalence & Extended Coordinates (`src/curve.rs`)

Ed25519 is the Twisted Edwards curve over $\mathbb{F}_p$ with $a = -1$ and $d = -121665 / 121666 \pmod p$:
$$-x^2 + y^2 = 1 + d x^2 y^2 \pmod p$$
It is birationally equivalent to the Montgomery curve **Curve25519** ($v^2 = u^3 + 486662 u^2 + u$) via:
$$x = \sqrt{-486664}\,\frac{u}{v}, \qquad y = \frac{u - 1}{u + 1}$$
which fixes the curve parameter $d = -\frac{486662 - 2}{486662 + 2} = -\frac{121665}{121666} \pmod p$ and gives the group order $|E(\mathbb{F}_p)| = 8\ell$.

* **Extended Coordinates $(X : Y : Z : T)$**: `ExtendedPoint` represents affine $(x, y)$ as:
  $$x = \frac{X}{Z}, \quad y = \frac{Y}{Z}, \quad xy = \frac{T}{Z}$$
  with identity $\mathcal{O} = (0 : 1 : 1 : 0)$ and projective curve equation $(-X^2 + Y^2)Z^2 = Z^4 + d X^2 Y^2$.
* **Zero-Inversion Group Laws**:
  * **Complete Unified Addition (`add`)**: Hisil et al. (2008) formulas for $a = -1$, valid for all point pairs (including doubling and $\mathcal{O}$) with $0$ inversions.
  * **Dedicated Doubling (`double`)**: $4\text{S} + 4\text{M}$ with $0$ inversions.
  * **Projective Equality (`PartialEq`)**: Checks $X_1 Z_2 = X_2 Z_1$ and $Y_1 Z_2 = Y_2 Z_1$ without inversion.
  * **2-Bit Joint-Window Shamir's Trick (`double_scalar_mul`)**: Computes $[a]P + [b]Q$ in a single doubling loop using a 16-entry stack table.
* **RFC 8032 Compression & Decompression (`encode` / `decode`)**:
  * `encode` uses a single inversion ($Z^{-1}$) to recover $(x, y)$, serializes $y$ in 32 little-endian bytes, and stores `x.is_odd()` in bit 255.
  * `decode` solves $x^2 = \frac{y^2 - 1}{d y^2 + 1} = \frac{u}{v} \pmod p$. Since $p \equiv 5 \pmod 8$, it computes the candidate root:
    $$x = u v^3 (u v^7)^{(p-5)/8} = u v^3 (u v^7)^{2^{252}-3} \pmod p$$
    If $v x^2 = -u$, it multiplies $x$ by $\sqrt{-1} = 2^{(p-1)/4} \pmod p$ (`sqrt_neg1`); if $v x^2 \ne u$, no square root exists and decoding fails. Finally, it negates $x$ if its parity does not match bit 255.

### 4. Ed25519 Signing & Cofactored Verification (`src/ed25519.rs`)

* **Public Key**: $A = [a]B$ for scalar $a \in \mathbb{Z}_\ell$, where $B$ is the RFC 8032 base point ($y = 4/5 \pmod p$, even $x$).
* **Signing**:
  1. $r = \text{SHA-512}(\text{nonce\_prefix} \parallel M) \bmod \ell$, $R = [r]B$
  2. $k = \text{SHA-512}(\text{encode}(R) \parallel \text{encode}(A) \parallel M) \bmod \ell$
  3. $S = (r + k \cdot a) \bmod \ell$
* **Zero-Inversion Cofactored Verification**:
  Computes $k$ and checks:
  $$[8]\big([S]B + [-k]A - R\big) = \mathcal{O}$$
  via `double_scalar_mul` followed by three doublings. Multiplying by the cofactor $8$ clears any small-order torsion component in $E(\mathbb{F}_p)[8]$.

---

## Threat Model & Cryptographic Risk Auditing (`audit`)

![Cryptographic Security Margins by Algorithm & Threat Model](https://raw.githubusercontent.com/oferchen/ed25519-cert-tool/ci-assets/assets/security-margins.png)

The `audit` subcommand (`src/cert.rs`) parses X.509 certificates (PEM, PEM bundles, or DER), inspects both the **signature algorithm OID** and the **subject public key** (including RSA modulus size), and classifies certificates into five risk tiers:

| Risk Tier | Algorithms / OIDs | Classical $O(n^{1/2})$ / NFS | Hypothetical $O(n^{1/3})$ | Shor Quantum | Recommended Action |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `CriticalWeakOrBroken` | MD5/SHA-1 (`1.2.840.113549.1.1.4`/`.5`, `1.2.840.10045.4.3.1`), RSA `< 2048` bits | $\le 80$ bits | — | Broken | Revoke and replace immediately |
| `HighRisk256BitEcc` | Ed25519 (`1.3.101.112`), ECDSA P-256 (`1.2.840.10045.4.3.2`), RSA-2048 | $112\text{--}128$ bits | $84\text{--}85$ bits (ECC) | Broken | Migrate to FIPS 204 ML-DSA (or P-384/Ed448 interim) |
| `InterimSafeEcc` | ECDSA P-384/P-521 (`1.2.840.10045.4.3.3`/`.4`), Ed448 (`1.3.101.113`), RSA $\ge 3072$ | $\ge 128$ bits | $\ge 128$ bits (ECC) | Broken | Acceptable classical margin; plan ML-DSA migration |
| `PostQuantumSafe` | FIPS 204 ML-DSA-44/65/87 (`2.16.840.1.101.3.4.3.17`/`.18`/`.19`) | $\ge 128$ bits | $\ge 128$ bits | Immune | No migration required |
| `Other` | Unrecognized / legacy OIDs | Unknown | Unknown | Review | Inspect OID and key parameters manually |

### Attack Surface & Modern Cryptanalytic Theory

1. **Classical ECDLP: Generic $\Theta(\sqrt{n})$ vs. Index Calculus $O(n^{1/3})$**:
   * In the Generic Group Model (Shoup 1997), any generic discrete-log algorithm requires $\Omega(\sqrt{\ell})$ group operations (matched by Pollard's rho / BSGS at $\sim 2^{126}$ for Ed25519 and $\sim 2^{128}$ for P-256).
   * Faster $O(n^{1/3})$ or sub-exponential index-calculus attacks (e.g., Semaev summation polynomials) apply to **extension / small-characteristic fields** ($\mathbb{F}_{p^k}$ with $k \ge 3$, $\mathbb{F}_{2^m}$), **not** prime fields $\mathbb{F}_p$ like Curve25519 or P-256. `audit` nevertheless tracks $O(n^{1/3})$ as a conservative policy threshold: under it, 256-bit curves drop to $\sim 2^{84}\text{--}2^{85}$ operations, whereas P-384 / Ed448 / P-521 retain $\ge 128$ bits.
2. **Quantum Attacks (Shor's Algorithm) & Post-Quantum Migration**:
   * Shor's algorithm solves ECDLP and integer factorization in $O((\log n)^3)$ quantum gates (resource estimates by Roetteler et al. / Häner et al. place 256-bit ECC at $\sim 2{,}330$ logical qubits). While not practical on current hardware, harvest-now / long-lived PKI threats drive migration under **NSA CNSA 2.0** and **NIST FIPS 204 (ML-DSA)** (Module-LWE / Module-SIS lattice signatures, where best known classical and quantum BKZ Core-SVP attacks remain exponential: $\ge 128$-bit for ML-DSA-44, $\ge 192$-bit for ML-DSA-65, $\ge 256$-bit for ML-DSA-87).
3. **SUF-CMA, Malleability & Cofactor Semantics**:
   * Enforcing canonical $0 \le S < \ell$ (`Scalar::from_bytes_le_strict`) blocks signature malleability ($S \mapsto S + \ell$).
   * Cofactored verification $[8]([S]B + [-k]A - R) = \mathcal{O}$ prevents small-subgroup verification mismatches across implementations on Curve25519. *(Note: `Ed25519Scheme::sign` is intended for educational/proving use and takes a pre-reduced `Scalar` + explicit `nonce_prefix` rather than RFC 8032 seed clamping.)*

---

## Library Usage

```rust
use ed25519_cert_tool::ed25519::{Ed25519Scheme, SignatureScheme};
use ed25519_cert_tool::math::Scalar;

let scheme = Ed25519Scheme::default();
let secret = Scalar::from_bytes_le_mod_order(&[42u8; 32]);
let public_key = scheme.public_key(&secret);
let msg = b"RFC 8032 test payload";

let sig = scheme.sign(&secret, b"prefix", msg);
assert!(scheme.verify(&public_key, msg, &sig));
```

---

## Build, Test, & CI

```bash
make all
```

CI (`.github/workflows/ci.yml`) runs across `ubuntu-latest` (`x86_64`) and `macos-latest` (`aarch64` NEON), generates a real OpenSSL Ed25519 X.509 certificate on each runner, verifies & audits it, generates per-platform graphs & report images, and publishes all $N$ platform artifacts to `ci-assets` (opening a pull request to `main`):

#### Linux (`ubuntu-latest` — x86_64 AVX2/SSE2) — [Text Log](https://raw.githubusercontent.com/oferchen/ed25519-cert-tool/ci-assets/assets/ubuntu-latest/ci-report.txt)
![Ed25519 Lifecycle Flow (ubuntu-latest)](https://raw.githubusercontent.com/oferchen/ed25519-cert-tool/ci-assets/assets/ubuntu-latest/lifecycle-flow.png)
![CI OpenSSL Ed25519 Verification & Audit Log (ubuntu-latest)](https://raw.githubusercontent.com/oferchen/ed25519-cert-tool/ci-assets/assets/ubuntu-latest/ci-report.png)

#### macOS (`macos-latest` — AArch64 NEON) — [Text Log](https://raw.githubusercontent.com/oferchen/ed25519-cert-tool/ci-assets/assets/macos-latest/ci-report.txt)
![Ed25519 Lifecycle Flow (macos-latest)](https://raw.githubusercontent.com/oferchen/ed25519-cert-tool/ci-assets/assets/macos-latest/lifecycle-flow.png)
![CI OpenSSL Ed25519 Verification & Audit Log (macos-latest)](https://raw.githubusercontent.com/oferchen/ed25519-cert-tool/ci-assets/assets/macos-latest/ci-report.png)

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo nextest run --all-targets
cargo test --doc
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --document-private-items
cargo run --release -- prove-math
```

### CLI Examples

```bash
# 1. Verify mathematical invariants: B on curve, [l]B == O, RFC 8032 compression round-trip
./target/release/ed25519-cert-tool prove-math

# 2. Sign a raw payload
./target/release/ed25519-cert-tool sign \
  --secret-hex 0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20 \
  --message "tbsCertificate DER payload"

# 3. Verify a raw signature
./target/release/ed25519-cert-tool verify \
  --pubkey-hex <64-char-hex> \
  --sig-hex <128-char-hex> \
  --message "tbsCertificate DER payload"

# 4. Verify a single Ed25519 X.509 certificate (PEM or DER; omit --issuer for self-signed)
./target/release/ed25519-cert-tool verify-cert --cert ca.pem

# 5. Verify an entire Ed25519 certificate chain bundle (leaf -> intermediate -> root)
./target/release/ed25519-cert-tool verify-chain --bundle chain.pem

# 6. Audit any X.509 certificate (PEM/DER) against classical, O(n^{1/3}), and PQC risk tiers
./target/release/ed25519-cert-tool audit --cert ca.pem
```

> **Note:** Intended for mathematical verification, auditing, and educational use. For production TLS/PKI signing, use constant-time audited libraries such as `ed25519-dalek` and plan migration toward FIPS 204 ML-DSA.
