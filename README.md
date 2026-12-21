# crypto-lab-hybrid-wire

## What It Is

This project is a browser teaching demo of a hybrid key exchange that combines X25519 and ML-KEM-768, then derives a session key with HKDF-SHA-256 for AES-256-GCM message encryption. It illustrates the transition problem where systems need confidentiality against both classical and future quantum-capable adversaries. The design is asymmetric and post-quantum-hybrid: two independent key-establishment wires are combined into one session key. Under the demo's passive, one-component-compromised model, its security goal is that the session key remains protected if either X25519 or ML-KEM-768 remains secure. The demo does not authenticate peers.

## When to Use It

This is where hybrid key exchange runs in the real world, not advice to use this code: the lab exists to show how such a handshake fits together.

- TLS 1.3 on the web. The IETF-named X25519MLKEM768 group pairs X25519 with ML-KEM-768 in the handshake; the demo's *Deployed today* tab lists Chrome 124-era draft Kyber → Chrome 131 standardized ML-KEM and Cloudflare, and Cloudflare and Google have both deployed and measured hybrid post-quantum key exchange on production traffic.
- Beyond TLS. The same two-wire idea appears in messaging and remote-shell setup: the *Deployed today* tab lists Signal PQXDH (X25519 plus post-quantum prekeys), iMessage PQ3 and OpenSSH 9.0+ (sntrup761x25519-sha512), with AWS s2n-tls offering hybrid TLS for cloud workloads.
- Traffic that must stay confidential for years. Quantum computers exist today. A fault-tolerant machine can still be too small or slow for Q-Day, when it could compromise an exchange like X25519 at real key sizes. A carefully combined hybrid aims to keep recorded sessions private even then, provided ML-KEM and the protocol remain secure.
- Not on every link. The extra key and ciphertext sizes (+2,272 bytes vs pure X25519) may be too costly where bytes are critical.
- Do NOT use this code in production. It is a browser teaching demo of the hybrid handshake, not a vetted, hardened library; use a reviewed TLS stack for real deployments.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-hybrid-wire](https://systemslibrarian.github.io/crypto-lab-hybrid-wire/)**

The demo lets you step through a six-stage handshake, watch both shared secrets feed the HKDF combiner, and run encrypted chat with tamper detection after session derivation. The threat-model tab is interactive and computes its verdict: toggle either wire to "broken" and the attacker gets that wire's real secret, runs the real HKDF combiner over it plus a guess for the rest, and tries to decrypt a record encrypted under the live session key. For the particular guesses tried by this exhibit, a matching decryption shows that the supplied inputs reproduced the session key. The experiment measures neither the entropy of an undisclosed input nor the security of a complete authenticated handshake. You can navigate tabs for the live handshake, two-wire breakdown, resilience explorer, deployed examples, and rationale. The benchmark runs 50 rounds per path in this browser, including both roles and a scheduled yield every five rounds. It uses no separate warm-up. Network latency, TLS processing and peer authentication are outside that measurement.

### Relationship to the TLS standard

This demo's `HKDF(x25519_secret || mlkem_secret)` with a zero salt and
`hybrid-wire-v1` context is its own chat-key teaching construction. It does not
implement the TLS 1.3 `X25519MLKEM768` named group or produce TLS-compatible
keys or messages. [RFC 10024 §§4.1–4.3 (August 2026)](https://www.rfc-editor.org/rfc/rfc10024.html#section-4)
specifies ML-KEM **first** in client and server key shares and the 64-byte
shared secret, then uses the TLS 1.3 key schedule. The general TLS hybrid
framework is [RFC 9954 (July 2026)](https://www.rfc-editor.org/rfc/rfc9954.html).
TLS also supplies transcript binding and authenticated handshakes, which this
browser exchange does not model. For implementation details and limitations,
see the [demo README](demos/hybrid-wire/README.md#6-a-note-on-the-combiner).

## What Can Go Wrong

- Reusing a message number with the same session key reuses an AES-GCM IV. The sender reserves each number before asynchronous encryption, burns it after errors and discards stale results when the session changes. A reset invalidates the old session before resetting its counter; new sessions use newly established keys.
- Combining the two shared secrets badly. XOR-ing or truncating raw secrets can void the security argument; the secrets must flow through a sound KDF (HKDF here) that binds both wires.
- Larger handshake messages. The added ML-KEM-768 key and ciphertext (+2,272 bytes vs X25519) can push a ClientHello past one packet and trip middlebox ossification on old network gear.
- Treating the hybrid as twice as strong. It is a hedge, not a multiplier: it survives a break of either wire, but a flaw in the combiner or in either implementation can still sink the session.
- Mismatched parameters or versions between peers. If the two ends disagree on the KEM parameter set or the HKDF/transcript binding, key agreement fails or, worse, silently weakens.
- Carrying the classical wire forever. Hybrid is a migration tool; the plan should include moving to PQ-native once ML-KEM has more cryptanalytic maturity.

## Real-World Usage

- TLS 1.3 hybrid key exchange. The IETF-named X25519MLKEM768 group pairs X25519 with ML-KEM-768 in the handshake and is now widely supported across browsers and servers.
- Cloudflare and Google. Both have deployed and measured hybrid post-quantum key exchange on production traffic during the migration period.
- Harvest-now-decrypt-later defense. The two components hedge against different future risks to the confidentiality of recorded sessions.
- AES-256-GCM data protection. The derived session key feeds an AEAD cipher, the same record-protection pattern used by TLS and modern secure channels.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-hybrid-wire
cd crypto-lab-hybrid-wire/demos/hybrid-wire
npm install
npm run dev
```

## Related Demos

- [crypto-lab-hybrid-guide](https://systemslibrarian.github.io/crypto-lab-hybrid-guide/) — the decision guide and combiner theory behind this exact hybrid.
- [crypto-lab-pq-tls-handshake](https://systemslibrarian.github.io/crypto-lab-pq-tls-handshake/) — the X25519MLKEM768 hybrid inside a real TLS 1.3 key schedule.
- [crypto-lab-kyber-vault](https://systemslibrarian.github.io/crypto-lab-kyber-vault/) — ML-KEM (FIPS 203), the post-quantum wire of this exchange.
- [crypto-lab-hybrid-sign](https://systemslibrarian.github.io/crypto-lab-hybrid-sign/) — the same defense-in-depth idea applied to signatures.
- [crypto-lab-ratchet-wire](https://systemslibrarian.github.io/crypto-lab-ratchet-wire/) — a Double Ratchet over X25519 + HKDF + AES-256-GCM, the classical messaging counterpart.

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*

Deployment history source: [Google, September 13, 2024 — A new path for Kyber on the web](https://security.googleblog.com/2024/09/a-new-path-for-kyber-on-web.html). These are TLS named key-exchange groups, not cipher suites.

**Standards reviewed 15 November 2026:** the protocol is *iMessage PQ3*, not "iCloud PQ3". Apple's own announcement, [iMessage with PQ3 (Apple Security Research, February 21, 2024)](https://security.apple.com/blog/imessage-pq3/), describes it as iMessage's post-quantum protocol: "a hybrid design that combines Elliptic Curve cryptography with post-quantum encryption both during the initial key establishment and during rekeying", using Kyber-1024 public keys and Kyber-768 for rekeying, rolling out with iOS 17.4, iPadOS 17.4, macOS 14.4 and watchOS 10.4. The *Deployed today* card previously carried the wrong name.

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

- **ML-KEM specification.** National Institute of Standards and Technology (US). Module-lattice-based key-encapsulation mechanism standard. FIPS 203, National Institute of Standards and Technology (U.S.), 2024. [doi:10.6028/NIST.FIPS.203](https://doi.org/10.6028/NIST.FIPS.203). The algorithm and encoding reference for the KEM component.
- **X25519 specification.** A. Langley, M. Hamburg, S. Turner. Elliptic Curves for Security. RFC 7748, RFC Editor, 2016. [doi:10.17487/RFC7748](https://doi.org/10.17487/RFC7748). The function and encoding reference for the curve component.
- **HKDF specification.** Hugo Krawczyk, Pasi Eronen. HMAC-based Extract-and-Expand Key Derivation Function (HKDF). RFC 5869, 2010. [doi:10.17487/RFC5869](https://doi.org/10.17487/RFC5869). The extract-and-expand key derivation specification.
- **Hybrid TLS profile.** K. Kwiatkowski, P. Kampanakis, B. E. Westerbaan, D. Stebila. Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3. RFC 10024, 2026. [doi:10.17487/RFC10024](https://doi.org/10.17487/RFC10024). The published TLS profile for comparison with the teaching handshake; the lab is not a TLS implementation.

<!-- END GENERATED FURTHER READING -->

The page and this list share `demos/hybrid-wire/src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](demos/hybrid-wire/docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.
