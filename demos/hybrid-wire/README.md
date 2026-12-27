# crypto-lab-hybrid-wire demo

## 1. What It Is

This demo implements a teaching hybrid key exchange that combines X25519 and ML-KEM-768, then derives a shared session key with HKDF-SHA-256 for AES-256-GCM encryption. It illustrates the transition problem of protecting sessions against both present-day classical attacks and future quantum-capable attackers. The construction is asymmetric and post-quantum-hybrid because it mixes two independent key-establishment primitives into one output key. Under the demo's passive, one-component-compromised model, the security goal is that the resulting session key remains protected if either primitive remains secure. This exchange does not model peer authentication.

The crypto is real, not simulated: X25519 comes from the browser's native WebCrypto (with a `@noble/curves` fallback), ML-KEM-768 from `@noble/post-quantum` (FIPS 203), and the combiner and record encryption from WebCrypto HKDF-SHA-256 and AES-256-GCM. The benchmark numbers are measured in your browser. The 2,272 extra bytes shown for ML-KEM count its 1,184-byte encapsulation key and 1,088-byte ciphertext before protocol framing.

> **Do NOT use this in production.** It is a browser teaching demo of the hybrid handshake, not a vetted, hardened, side-channel-resistant library. Use a reviewed TLS stack (e.g. the IETF `X25519MLKEM768` group) for real deployments.

## 2. When to Use It

This is where hybrid key exchange runs in the real world, not advice to use this code.

- TLS 1.3. The IETF `X25519MLKEM768` group pairs X25519 with ML-KEM-768 in the handshake; the *Deployed today* tab lists Chrome 124-era draft Kyber → Chrome 131 standardized ML-KEM and Cloudflare.
- Messaging and remote shells. The *Deployed today* tab lists Signal PQXDH, iMessage PQ3 and OpenSSH 9.0+ as deployed hybrid key establishment, and AWS s2n-tls as available for cloud workloads.
- Traffic with a long confidentiality lifetime, where harvest-now, decrypt-later risk is part of the threat model.
- Not on very constrained bandwidth paths, where the additional hybrid overhead can be too expensive.
- Not this code: it is a teaching demo (see the note above). Use a reviewed TLS stack for real deployments.

## 3. Live Demo

Live GitHub Pages demo: https://systemslibrarian.github.io/crypto-lab-hybrid-wire/

You can walk through each handshake phase, watch both shared secrets concatenate into the HKDF combiner, and run encrypted chat with tamper detection after key derivation. The threat-model tab is interactive, and it computes its answer: switch either wire to "broken" and the attacker is handed that wire's real 32-byte secret, runs the real HKDF combiner over it plus a guess for whatever is left, and tries to decrypt a record encrypted under the live session key. "Session still safe" means those attempts failed; "Session compromised" means one of them returned the plaintext, which is printed on the page. The interface includes tab controls for handshake flow, wire details, the resilience explorer, current deployments, and rationale. A benchmark compares 50 rounds per path for X25519, ML-KEM-768 and the local hybrid. Elapsed time includes both roles and a scheduled yield every five rounds. There is no separate warm-up. These local rates exclude the network and TLS handshake processing.

The exhibit is layered for both newcomers and cryptographers:

1. **Live handshake** — a six-step stepper with a wire diagram whose animation carries meaning: a labelled token rides the blue wire when the X25519 secret is derived, and the purple wire when the ML-KEM ciphertext travels back and the PQ secret is recovered; at step 6 both tokens slide into an HKDF box and the pulse stops. The per-wire byte details, outcome metrics, combiner, and secure chat are revealed progressively so the six-step narrative isn't drowned by a wall of cards.
2. **Two wires** — sizes and the HKDF combiner formula, fronted by a collapsible **"What is a KEM?"** aside that contrasts X25519 (a symmetric Diffie-Hellman exchange, both sides do the same operation) with ML-KEM (an asymmetric encapsulate → ciphertext → decapsulate flow), which is why the purple wire sends a packet back and the blue wire does not.
3. **Threat model** — the "prove it yourself" resilience explorer. Toggles define **"broken"** explicitly ("assume the attacker has recovered *this* wire's 32-byte secret") and, when a wire is broken, reveal its live secret bytes as *known to attacker* while the surviving wire's bytes stay masked — so a learner literally sees that HKDF's input is still half-unknown after a single break. The verdict underneath is not a lookup on the two toggles: every repaint runs a real reconstruction against a real AES-256-GCM record and reports what it did, down to a measurement line ("8 derivations · 0 opened the record · best candidate matched 0/32 bytes").
4. **Deployed today** — real-world hybrid rollouts (Chrome, Cloudflare, Signal PQXDH, AWS s2n-tls, iMessage PQ3, OpenSSH).
5. **Why hybrid** — the rationale, portfolio connections, and a **"Twice as strong? No"** callout that names and refutes the natural wrong guess (hybrid is a hedge in series — break both to win — not a doubling of security bits).
6. **Challenge** — students write `predict(scenario)` in Python and name which of six recorded sessions an attacker can decrypt. The lab then runs the handshakes and the attack. The [main README](../../README.md#challenge-predict-which-sessions-open) has the rules and the predicted results.

The hybrid security claim is *run*, not encoded: `src/crypto/security.ts` performs the reconstruction and derives the verdict from it, and the interactive explorer and the test suite drive exactly the same attack. The unit tests include the negative case — with both secrets leaked the reconstruction must genuinely recover the key and open the record — so the "still safe" results mean something.

## 4. How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-hybrid-wire.git
cd crypto-lab-hybrid-wire/demos/hybrid-wire
npm install
npm run dev
```

No environment variables are required.

## 5. Running the Tests

The crypto is covered by Vitest unit tests (handshake round-trips, HKDF combiner
determinism and independence, forgery rejection, and the resilience claim) plus a
strict accessibility gate driven by Playwright + axe-core.

```bash
npm test          # Python kit, then Vitest: crypto, resilience claim and the Challenge
npm run build     # type-check (tsc --noEmit) + production build
npm run test:a11y # Playwright + axe-core WCAG A/AA gate, both themes
npm run test:challenge-mutations # five deliberate mistakes in the Challenge rules
```

`npm test` runs the checks of the Python kit, which need Python 3.10 or newer, and the
unit suites under `src/__tests__/` and `src/challenge/`. The Playwright specs under `e2e/`
are a separate command and are not collected by Vitest.

The Challenge has 11 unit tests, 15 tests of its Python kit, and 13 browser tests that run
real Python in the page, with an axe check of the finished panel at three widths.
`npm run test:challenge-mutations` makes 5 mistakes in the rules, one at a time, and requires
a named test to fail for each. The record is `mutation-evidence-challenge.json`.

## 6. A Note on the Combiner

The HKDF combiner (`combineSecrets` in `src/crypto/hybrid.ts`) is this demo's
own construction: it concatenates `x25519_secret || mlkem_secret`, then derives
a 32-byte chat key with HKDF-SHA-256, a zero salt and `hybrid-wire-v1` as `info`.
It is **not** the TLS 1.3 `X25519MLKEM768` implementation. The finalized
[RFC 10024, §§4.1–4.3 (August 2026)](https://www.rfc-editor.org/rfc/rfc10024.html#section-4)
puts ML-KEM before X25519 in the client and server key shares **and** the
64-byte shared secret (`mlkem_secret || x25519_secret`), which feeds the TLS 1.3
key schedule. [RFC 9954 (July 2026)](https://www.rfc-editor.org/rfc/rfc9954.html#section-3)
sets out the general TLS hybrid framework; it does not specify this demo's
direct HKDF-to-AES construction. Reversing these two bytestrings in this demo
alone would not add the missing TLS framing, transcript, key schedule, or peer
authentication, and would not make the demo interoperable with TLS.

This combiner does **not** bind the ML-KEM ciphertext or public keys into the
KDF context. TLS 1.3 provides transcript binding in its surrounding handshake;
the demo has no TLS transcript, so it is unbound on its own. Do not reuse the
combiner as a protocol: an actual design would need to commit to the full
handshake (including KEM ciphertext and peer public keys), authenticate peers,
and receive a security review. See the comment on `combineSecrets` for the
precise implementation boundary.

## 7. Part of the Crypto-Lab Suite

This project is one entry in the broader suite at https://systemslibrarian.github.io/crypto-lab/.

Whether you eat or drink or whatever you do, do it all for the glory of God. — 1 Corinthians 10:31

## Publishing requests

`npm run deploy` requests the existing `deploy.yml` workflow at `main`.
The workflow retains unit, production-build and complete browser gates.
Request success does not establish publication; inspect current-head CI,
actual deployment and the public application. Failed requests retain their nonzero status.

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

The page and this list share `src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Hybrid Guide](https://systemslibrarian.github.io/crypto-lab-hybrid-guide/)
- [PQ TLS Handshake](https://systemslibrarian.github.io/crypto-lab-pq-tls-handshake/)
- [Kyber Vault](https://systemslibrarian.github.io/crypto-lab-kyber-vault/)
- [Hybrid Sign](https://systemslibrarian.github.io/crypto-lab-hybrid-sign/)
- [Ratchet Wire](https://systemslibrarian.github.io/crypto-lab-ratchet-wire/)

<!-- END GENERATED RELATED DEMOS -->
