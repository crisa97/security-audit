# Cryptography Security Checklist

## Objective
Identify weaknesses in cryptographic implementations including weak algorithms, improper key management, TLS misconfiguration, and random number generation flaws.

## Scope
Encryption/decryption code, hashing functions, key generation and storage, TLS configuration, certificate handling, random number generation, and cryptographic protocol implementation.

## Methodology

1. Identify all cryptographic operations across the codebase
2. Review algorithm choices against current best practices
3. Trace key material lifecycle (generation, storage, distribution, rotation, destruction)
4. Check TLS/SSL configuration
5. Review random number generation sources

## Checks

### Algorithm Selection
- [ ] No MD4, MD5, SHA-1 for security-critical operations (may be used for non-security like checksums)
- [ ] No RC4, DES, 3DES, Blowfish (64-bit block), or RC2
- [ ] AES: GCM or CCM mode preferred (not ECB, CBC without HMAC)
- [ ] RSA: key size >= 2048 bits (prefer 4096)
- [ ] ECC: curves P-256, P-384, or P-521 (not secp256k1 for general use, not NIST P-224)
- [ ] No custom cryptographic algorithms
- [ ] Post-quantum readiness considered where applicable

### Key Management
- [ ] Keys stored securely (HSM, vault, key management service, encrypted config)
- [ ] Keys not hardcoded in source code
- [ ] Keys not in configuration files committed to version control
- [ ] Key rotation mechanism documented and functional
- [ ] Encryption keys separated from data
- [ ] Master key protection (wrapping/unwrapping)
- [ ] Key derivation: PBKDF2, bcrypt, scrypt, or Argon2 (not fast hashes)

### TLS / SSL
- [ ] TLS 1.2 minimum (TLS 1.3 preferred)
- [ ] SSL 2.0, 3.0, TLS 1.0, 1.1 disabled
- [ ] Strong cipher suites only (no NULL, export, or anonymous ciphers)
- [ ] HSTS header with `includeSubDomains` and `preload`
- [ ] Certificate validation (no hostname mismatch, no expired certs)
- [ ] Mutual TLS (mTLS) for service-to-service where applicable
- [ ] Certificate pinning for mobile apps

### Hashing
- [ ] Passwords: bcrypt (cost >= 10), scrypt, or Argon2id
- [ ] Password hashing uses unique salt per user
- [ ] Hash length sufficient (> 256 bits for collision resistance)
- [ ] HMAC uses key >= hash output length
- [ ] No double-hashing or ad-hoc composition schemes
- [ ] Purpose-based key separation (different keys for encryption vs. MAC)

### Random Number Generation
- [ ] Cryptographic operations use CSPRNG (not `Math.random()`, `rand()`, `random.randint()`)
- [ ] CSPRNG properly seeded (OS entropy source)
- [ ] No predictable seeds (not time-based, not PID-based)
- [ ] Low-entropy environments (containers, IoT) have fallback entropy sources

### Authenticated Encryption
- [ ] Encrypt-then-MAC or AEAD (AES-GCM, ChaCha20-Poly1305)
- [ ] Nonce/IV not reused with same key
- [ ] Nonce/IV random for GCM (96-bit) or counter-based
- [ ] GCM: tag length >= 128 bits
- [ ] Timing-safe comparisons for MACs

### Digital Signatures
- [ ] Signature verification before processing signed data
- [ ] Replay protection (timestamps, nonces) in signed messages
- [ ] Certificate path validation for PKI-based signatures
- [ ] CRL or OCSP checking enabled

### Certificate Management
- [ ] Certificate expiry monitoring in place
- [ ] Private keys have restricted file permissions (0600)
- [ ] Wildcard certificates minimized
- [ ] Internal CA for microservice TLS

## Evidence Required
- Encryption and hashing function calls with parameters
- Key material storage mechanism
- TLS configuration (nginx, Apache, cloud LB, application code)
- Random number generation calls
- Certificate file locations and metadata
- Crypto library versions

## Expected Outcome
- Classification of weak/strong cryptographic usage
- Key management risk rating
- TLS configuration score (e.g., SSL Labs grade)
- Identified cryptographic implementation errors
