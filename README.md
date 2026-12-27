# crypto-lab-hybrid-wire

## What It Is

This project is a browser teaching demo of a hybrid key exchange that combines X25519 and ML-KEM-768, then derives a session key with HKDF-SHA-256 for AES-256-GCM message encryption. It illustrates the transition problem where systems need confidentiality against both classical and future quantum-capable adversaries. The design is asymmetric and post-quantum-hybrid: two independent key-establishment wires are combined into one session key. Under the demo's passive, one-component-compromised model, its security goal is that the session key remains protected if either X25519 or ML-KEM-768 remains secure. The demo does not authenticate peers.

In the **Challenge**, students write a Python rule that predicts which of six recorded sessions an attacker can decrypt after it recovered a mix of keys and secrets. The lab then runs all six handshakes and lets the attacker try.

## When to Use It

This is where hybrid key exchange runs in the real world, not advice to use this code: the lab exists to show how such a handshake fits together.

- TLS 1.3 on the web. The IETF-named X25519MLKEM768 group pairs X25519 with ML-KEM-768 in the handshake; the demo's *Deployed today* tab lists Chrome 124-era draft Kyber → Chrome 131 standardized ML-KEM and Cloudflare, and Cloudflare and Google have both deployed and measured hybrid post-quantum key exchange on production traffic.
- Beyond TLS. The same two-wire idea appears in messaging and remote-shell setup: the *Deployed today* tab lists Signal PQXDH (X25519 plus post-quantum prekeys), iMessage PQ3 and OpenSSH 9.0+ (sntrup761x25519-sha512), with AWS s2n-tls offering hybrid TLS for cloud workloads.
- Traffic that must stay confidential for years. Quantum computers exist today. A fault-tolerant machine can still be too small or slow for Q-Day, when it could compromise an exchange like X25519 at real key sizes. A carefully combined hybrid aims to keep recorded sessions private even then, provided ML-KEM and the protocol remain secure.
- Not on every link. The extra key and ciphertext sizes (+2,272 bytes vs pure X25519) may be too costly where bytes are critical.
- Do NOT use this code in production. It is a browser teaching demo of the hybrid handshake, not a vetted, hardened library; use a reviewed TLS stack for real deployments.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-hybrid-wire](https://systemslibrarian.github.io/crypto-lab-hybrid-wire/)**

The demo lets you step through a six-stage handshake, watch both shared secrets feed the HKDF combiner, and run encrypted chat with tamper detection after session derivation. The threat-model tab is interactive and computes its verdict: toggle either wire to "broken" and the attacker gets that wire's real secret, runs the real HKDF combiner over it plus a guess for the rest, and tries to decrypt a record encrypted under the live session key. For the particular guesses tried by this exhibit, a matching decryption shows that the supplied inputs reproduced the session key. The experiment measures neither the entropy of an undisclosed input nor the security of a complete authenticated handshake. You can navigate tabs for the live handshake, two-wire breakdown, resilience explorer, deployed examples, rationale, and the [Challenge](#challenge-predict-which-sessions-open). The benchmark runs 50 rounds per path in this browser, including both roles and a scheduled yield every five rounds. It uses no separate warm-up. Network latency, TLS processing and peer authentication are outside that measurement.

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

## Challenge: Predict Which Sessions Open

The [Challenge tab](https://systemslibrarian.github.io/crypto-lab-hybrid-wire/#challenge) lets students write and run Python in the page. It has one exercise, at advanced level.

| The program receives | It must return |
| --- | --- |
| six recorded sessions, each with the numbers of the X25519 key and the ML-KEM key of Bob that it used, and a list of the private keys and shared secrets that the attacker recovered | a list of six answers, in the order of the sessions: `True` if the attacker can decrypt the session |

A game is won only when all six answers agree with the lab. The lab computes no outcome before it has the answers. It then runs six handshakes with the same X25519, ML-KEM-768 and HKDF code as the exhibits, gives the attacker everything on the list, and lets it try every session key that it can make on every record.

| Program | Predicted wins | Why |
| --- | --- | --- |
| The worked solution | every game | A session opens exactly when the attacker has the X25519 secret and the ML-KEM secret of that same session. |
| The starter, which answers `False` for every session | none | In every game at least two sessions can be decrypted. |
| A program that takes one broken wire as enough | none | Every scenario has a session for which this gives the wrong answer. |
| The best guess without the scenario | 1 in 50 | The answers are drawn first. The 50 lists with at least two `True` and two `False` are equally likely. |

The page counts wins over 10 to 20 fresh games and shows the success rate with a 95% interval. An exception, a wrong return type or a timeout stops the run as an error and is never counted as a win. The result is about secrets that the attacker already has. It does not say how hard it is to recover one, and it does not test X25519 or ML-KEM.

The rules of the game are in `demos/hybrid-wire/src/challenge/which-sessions-open.ts`. Python runs in the browser with Pyodide, which is served from this site and is loaded only after the first run.

**Python kit.** The panel links to `hybrid-wire-python-kit.zip`, which plays the same game on your own computer. It needs Python 3.10 or newer and nothing else, so two small stand-ins take the place of ML-KEM-768 and AES-256-GCM. Its source is in [`demos/hybrid-wire/python/`](demos/hybrid-wire/python/), with its own [README](demos/hybrid-wire/python/README.md).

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

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*

Deployment history source: [Google, September 13, 2024 — A new path for Kyber on the web](https://security.googleblog.com/2024/09/a-new-path-for-kyber-on-web.html). These are TLS named key-exchange groups, not cipher suites.

**Standards reviewed 15 November 2026:** the protocol is *iMessage PQ3*, not "iCloud PQ3". Apple's own announcement, [iMessage with PQ3 (Apple Security Research, February 21, 2024)](https://security.apple.com/blog/imessage-pq3/), describes it as iMessage's post-quantum protocol: "a hybrid design that combines Elliptic Curve cryptography with post-quantum encryption both during the initial key establishment and during rekeying", using Kyber-1024 public keys and Kyber-768 for rekeying, rolling out with iOS 17.4, iPadOS 17.4, macOS 14.4 and watchOS 10.4. The *Deployed today* card previously carried the wrong name.

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Quantum attack on the classical wire.** Peter W. Shor. Polynomial-Time Algorithms for Prime Factorization and Discrete Logarithms on a Quantum Computer. SIAM Journal on Computing 26(5), pp. 1484–1509, 1997. [doi:10.1137/S0097539795293172](https://doi.org/10.1137/S0097539795293172). Gives efficient quantum algorithms for factoring and discrete logarithms, the kind of attack that would break the X25519 wire; it is why the Threat model treats recorded traffic as at risk later (harvest now, decrypt later).
- **Break of a post-quantum key exchange.** Wouter Castryck, Thomas Decru. An Efficient Key Recovery Attack on SIDH. Advances in Cryptology – EUROCRYPT 2023, pp. 423–447, 2023. [doi:10.1007/978-3-031-30589-4_15](https://doi.org/10.1007/978-3-031-30589-4_15). Recovers the secret key of SIDH, an isogeny-based post-quantum key exchange, efficiently: a real case of a post-quantum wire failing, the event the Threat model's ML-KEM switch imagines, and a reason the hybrid keeps X25519.
- **ML-KEM specification.** National Institute of Standards and Technology (US). Module-lattice-based key-encapsulation mechanism standard. FIPS 203, National Institute of Standards and Technology (U.S.), 2024. [doi:10.6028/NIST.FIPS.203](https://doi.org/10.6028/NIST.FIPS.203). The algorithm and encoding reference for the KEM component.
- **X25519 specification.** A. Langley, M. Hamburg, S. Turner. Elliptic Curves for Security. RFC 7748, RFC Editor, 2016. [doi:10.17487/RFC7748](https://doi.org/10.17487/RFC7748). The function and encoding reference for the curve component.
- **HKDF specification.** Hugo Krawczyk, Pasi Eronen. HMAC-based Extract-and-Expand Key Derivation Function (HKDF). RFC 5869, 2010. [doi:10.17487/RFC5869](https://doi.org/10.17487/RFC5869). The extract-and-expand key derivation specification.
- **KEM combiner theory.** Federico Giacon, Felix Heuer, Bertram Poettering. KEM Combiners. Public-Key Cryptography – PKC 2018, pp. 190–218, 2018. [doi:10.1007/978-3-319-76578-5_7](https://doi.org/10.1007/978-3-319-76578-5_7). Shows that a parallel KEM combiner whose core function is a split-key pseudorandom function stays IND-CCA secure if at least one ingredient KEM does: the general theory behind the lab's either-wire-survives goal for its HKDF combiner.
- **X25519 and ML-KEM-768 hybrid KEM.** Manuel Barbosa, Deirdre Connolly, João Diogo Duarte, Aaron Kaiser, Peter Schwabe, Karolin Varner, Bas Westerbaan. X-Wing. IACR Communications in Cryptology, 2024. [doi:10.62056/a3qj89n4e](https://doi.org/10.62056/a3qj89n4e). A hybrid KEM built from the same two parts, X25519 and ML-KEM-768, with a proof that it is IND-CCA secure if either part is secure; compare what its combiner hashes with this lab's HKDF combiner, which does not bind the ciphertext or public keys.
- **Hybrid TLS profile.** K. Kwiatkowski, P. Kampanakis, B. E. Westerbaan, D. Stebila. Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3. RFC 10024, 2026. [doi:10.17487/RFC10024](https://doi.org/10.17487/RFC10024). The published TLS profile for comparison with the teaching handshake; the lab is not a TLS implementation.

<!-- END GENERATED FURTHER READING -->

The page and this list share `demos/hybrid-wire/src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](demos/hybrid-wire/docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Hybrid Guide](https://systemslibrarian.github.io/crypto-lab-hybrid-guide/)
- [PQ TLS Handshake](https://systemslibrarian.github.io/crypto-lab-pq-tls-handshake/)
- [Kyber Vault](https://systemslibrarian.github.io/crypto-lab-kyber-vault/)
- [Hybrid Sign](https://systemslibrarian.github.io/crypto-lab-hybrid-sign/)
- [Ratchet Wire](https://systemslibrarian.github.io/crypto-lab-ratchet-wire/)

<!-- END GENERATED RELATED DEMOS -->
