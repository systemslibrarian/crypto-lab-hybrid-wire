"""The Hybrid Wire game: six recorded sessions, two wires in each, and an attacker with some secrets.

Your job is to predict which sessions the attacker can decrypt.

This file is a separate Python version of the game on the page. X25519 and HKDF-SHA-256 are real here,
written out in plain Python. ML-KEM-768 and AES-256-GCM are not part of the Python standard library, so
two small stand-ins take their place: a textbook lattice KEM, and records sealed with HMAC-SHA-256.
What the attacker can open depends only on which secrets it holds, and that is the same in both.
"""

import hashlib
import hmac
import secrets

from labkit.scenario import Game, Outcome, Round, draw_answers, shuffled, yes_or_no

EXERCISES = ("which-sessions-open",)
SESSIONS = ["S1", "S2", "S3", "S4", "S5", "S6"]
LEAST = 2  # at least this many sessions can be decrypted, and at least this many cannot
KEYS = 3   # Bob used this many X25519 key pairs and this many ML-KEM key pairs
RECORD = "hybrid-wire session record"

RULES = yes_or_no("session", "True if the attacker can decrypt the session, False if not.",
                  "that the attacker can decrypt it", "that the attacker cannot decrypt it")


# ---------- Wire 1: X25519 (RFC 7748) ----------

FIELD = 2**255 - 19


def x25519(private, public):
    """The Montgomery ladder of RFC 7748, section 5. Both arguments are 32 bytes."""
    scalar = int.from_bytes(private, "little") & ~(7 | 1 << 255) | 1 << 254
    x1 = int.from_bytes(public, "little") % 2**255
    x2, z2, x3, z3 = 1, 0, x1, 1
    for bit in range(254, -1, -1):
        if scalar >> bit & 1:
            x2, z2, x3, z3 = _step(x1, x3, z3, x2, z2)
            x2, z2, x3, z3 = x3, z3, x2, z2
        else:
            x2, z2, x3, z3 = _step(x1, x2, z2, x3, z3)
    return (x2 * pow(z2, FIELD - 2, FIELD) % FIELD).to_bytes(32, "little")


def _step(x1, x2, z2, x3, z3):
    """Double the first point and add the two points."""
    a, b, c, d = x2 + z2, x2 - z2, x3 + z3, x3 - z3
    aa, bb, da, cb = a * a % FIELD, b * b % FIELD, d * a % FIELD, c * b % FIELD
    e = aa - bb
    return aa * bb % FIELD, e * (aa + 121665 * e) % FIELD, (da + cb) ** 2 % FIELD, x1 * (da - cb) ** 2 % FIELD


def x25519_pair():
    private = secrets.token_bytes(32)
    return private, x25519(private, (9).to_bytes(32, "little"))


# ---------- Wire 2: a textbook lattice KEM in place of ML-KEM-768 ----------
# Same idea as ML-KEM, with one polynomial where ML-KEM-768 has three, and without its checks and
# its compression. It is much too small to be secure. A wrong private key gives a wrong secret.

Q, N = 3329, 256


def _times(a, b):
    """Multiply two polynomials of N coefficients modulo X^N + 1 and Q, packed into two large integers."""
    pack = [int.from_bytes(b"".join((c % Q).to_bytes(4, "little") for c in poly), "little") for poly in (a, b)]
    raw = (pack[0] * pack[1]).to_bytes(8 * N, "little")
    whole = [int.from_bytes(raw[4 * i:4 * i + 4], "little") for i in range(2 * N)]
    return [(whole[i] - whole[i + N]) % Q for i in range(N)]


def _plus(*polys):
    return [sum(column) % Q for column in zip(*polys)]


def _small():
    return [secrets.randbelow(3) - 1 for _ in range(N)]


def kem_pair():
    a, private = [secrets.randbelow(Q) for _ in range(N)], _small()
    return private, (a, _plus(_times(a, private), _small()))


def _kem_secret(bits, ciphertext):
    return hashlib.sha256(repr((bits, ciphertext)).encode()).digest()


def encapsulate(public):
    """Return a fresh 32-byte secret, and the ciphertext that carries it to the owner of the key."""
    a, b = public
    bits, r = [secrets.randbelow(2) for _ in range(N)], _small()
    ciphertext = (_plus(_times(a, r), _small()), _plus(_times(b, r), _small(), [bit * (Q // 2) for bit in bits]))
    return _kem_secret(bits, ciphertext), ciphertext


def decapsulate(private, ciphertext):
    noisy = [v - w for v, w in zip(ciphertext[1], _times(ciphertext[0], private))]
    return _kem_secret([int(Q // 4 < value % Q < 3 * Q // 4) for value in noisy], ciphertext)


# ---------- The combiner and the record ----------

def combine(x25519_secret, mlkem_secret):
    """HKDF-SHA-256 (RFC 5869) over both secrets, with the same salt and info as the page."""
    extracted = hmac.digest(bytes(32), x25519_secret + mlkem_secret, "sha256")
    return hmac.digest(extracted, b"hybrid-wire-v1" + b"\x01", "sha256")


def seal(key, text):
    nonce, plain = secrets.token_bytes(12), text.encode()
    body = bytes(a ^ b for a, b in zip(plain, hmac.digest(key, b"stream" + nonce, "sha256")))
    return nonce, body, hmac.digest(key, b"tag" + nonce + body, "sha256")


def unseal(key, record):
    """Return the text, or None when the tag does not fit this key."""
    nonce, body, tag = record
    if not hmac.compare_digest(tag, hmac.digest(key, b"tag" + nonce + body, "sha256")):
        return None
    return bytes(a ^ b for a, b in zip(body, hmac.digest(key, b"stream" + nonce, "sha256"))).decode()


# ---------- Drawing a scenario ----------

def read_scenario(sessions, recovered):
    """Work the scenario out on paper. For each session: the right answer, and five careless ones."""
    got = {(one["secret"], one.get("bob_key", one.get("session"))) for one in recovered}
    lines = []
    for one in sessions:
        ways_x = [("bob_x25519_private_key", one["bob_x25519_key"]) in got, ("alice_x25519_private_key", one["session"]) in got]
        ways_m = [("bob_mlkem_private_key", one["bob_mlkem_key"]) in got, ("mlkem_shared_secret", one["session"]) in got]
        lines.append((any(ways_x) and any(ways_m),
                      any(ways_x) or any(ways_m),         # one broken wire is enough
                      ways_x[0] and ways_m[0],            # looks only at the private keys of Bob
                      sum(ways_x + ways_m) >= 2,          # counts secrets, and does not ask for which wire
                      any(ways_x),                        # looks only at the X25519 wire
                      any(ways_m)))                       # looks only at the ML-KEM wire
    return lines


def _random_scenario():
    sessions = [{"session": name, "bob_x25519_key": 1 + secrets.randbelow(KEYS), "bob_mlkem_key": 1 + secrets.randbelow(KEYS)}
                for name in SESSIONS]
    recovered = [{"secret": kind, "bob_key": number} for kind in ("bob_x25519_private_key", "bob_mlkem_private_key")
                 for number in sorted(shuffled(range(1, KEYS + 1))[:1 + secrets.randbelow(2)])]
    recovered += [{"secret": kind, "session": name} for kind in ("alice_x25519_private_key", "mlkem_shared_secret")
                  for name in sorted(shuffled(SESSIONS)[:1 + secrets.randbelow(3)])]
    return sessions, recovered


def draw_scenario():
    """Draw the answers first, then a scenario that has them and that catches every careless answer."""
    answers = draw_answers(len(SESSIONS), LEAST)
    while True:
        sessions, recovered = _random_scenario()
        columns = [list(column) for column in zip(*read_scenario(sessions, recovered))]
        right = columns[0]
        if sum(right) != sum(answers) or right in columns[1:]:
            continue
        # Give the sessions new names, so that the open ones stand where the answers say.
        yes = shuffled([name for name, answer in zip(SESSIONS, answers) if answer])
        no = shuffled([name for name, answer in zip(SESSIONS, answers) if not answer])
        name = {session: (yes if is_open else no).pop() for session, is_open in zip(SESSIONS, right)}
        renamed = [{**one, "session": name[one["session"]]} if "session" in one else one for one in (*sessions, *recovered)]
        sessions, recovered = renamed[:len(SESSIONS)], renamed[len(SESSIONS):]
        return sorted(sessions, key=lambda one: one["session"]), shuffled(recovered)


# ---------- Running it ----------

def attack(sessions, recovered):
    """Run every handshake, then let the attacker try everything it holds on every recorded session."""
    bob_x = {number: x25519_pair() for number in range(1, KEYS + 1)}
    bob_m = {number: kem_pair() for number in range(1, KEYS + 1)}
    outcomes = []
    for one in sessions:
        name = one["session"]
        alice_private, alice_public = x25519_pair()
        x_public, m_public = bob_x[one["bob_x25519_key"]][1], bob_m[one["bob_mlkem_key"]][1]
        x_secret = x25519(alice_private, x_public)
        m_secret, ciphertext = encapsulate(m_public)
        record = seal(combine(x_secret, m_secret), RECORD)
        # Recorded on the network: both public keys, alice_public, the ciphertext and the record.

        x_tries, m_tries = {}, {}  # what the attacker computes for each wire, and with which secret
        for item in recovered:
            kind, number = item["secret"], item.get("bob_key")
            if kind == "bob_x25519_private_key":
                x_tries[f"the X25519 private key {number} of Bob"] = x25519(bob_x[number][0], alice_public)
            elif kind == "bob_mlkem_private_key":
                m_tries[f"the ML-KEM private key {number} of Bob"] = decapsulate(bob_m[number][0], ciphertext)
            elif item["session"] == name and kind == "alice_x25519_private_key":
                x_tries["the X25519 private key of Alice for this session"] = x25519(alice_private, x_public)
            elif item["session"] == name:
                m_tries["the ML-KEM shared secret of this session"] = m_secret
        # For a wire without any secret, the attacker can only guess.
        x_tries, m_tries = x_tries or {"a guess": secrets.token_bytes(32)}, m_tries or {"a guess": secrets.token_bytes(32)}

        opened = [(x_from, m_from) for x_from, x_try in x_tries.items() for m_from, m_try in m_tries.items()
                  if unseal(combine(x_try, m_try), record) == RECORD]
        if opened:
            why = f"The attacker opened the record of {name}. It used {opened[0][0]} and {opened[0][1]}."
        else:
            has_x, has_m = x_secret in x_tries.values(), m_secret in m_tries.values()
            missing = ("the ML-KEM secret of this session was missing" if has_x else
                       "the X25519 secret of this session was missing" if has_m else
                       "both secrets of this session were missing")
            tries = len(x_tries) * len(m_tries)
            why = f"The attacker tried {tries} session key{'s' * (tries > 1)} on the record of {name} and none opened it, because {missing}."
        outcomes.append(Outcome(bool(opened), why))
    return outcomes


def create_game(exercise, scenario=None):
    if exercise not in EXERCISES:
        raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
    sessions, recovered = scenario or draw_scenario()
    info = {"sessions": sessions, "recovered": recovered}
    return Game(RULES, Round(info, [f"session {one['session']}" for one in sessions], lambda: attack(sessions, recovered)))
