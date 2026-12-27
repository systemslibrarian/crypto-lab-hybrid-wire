# Hybrid Wire Python kit

This kit plays the same game as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-hybrid-wire/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/which_sessions_open.py` and read it. It prints what the attacker recovered and which keys each session used.
2. Run it. It says that no session can be decrypted, so it wins no games yet.

   ```sh
   python3 run_game.py starters/which_sessions_open.py
   ```

3. Finish the program, so that it names exactly the sessions that the attacker can decrypt.

On Windows, type `py` instead of `python3`.

## The exercise

An attacker recorded six hybrid sessions between Alice and Bob. Later the attacker recovered some of
the secrets. Which of the recorded sessions can the attacker decrypt?

Every session has two wires, X25519 and ML-KEM. Bob has three X25519 key pairs, numbered 1 to 3, and
three ML-KEM key pairs, also numbered 1 to 3. The two lists of numbers are separate. Alice makes a new
X25519 key pair for every session.

`scenario.info()` returns a dictionary:

| Name | Value |
| --- | --- |
| `sessions` | a list of six sessions, each a dictionary with `session`, `bob_x25519_key` and `bob_mlkem_key` |
| `recovered` | a list of what the attacker recovered, each a dictionary with `secret`, and with `bob_key` or `session` |

`session` is the name of the session, `bob_x25519_key` and `bob_mlkem_key` are the numbers of the key
pairs of Bob that the session used. `secret` is one of these:

| Secret | What the attacker has |
| --- | --- |
| `bob_x25519_private_key` | the X25519 private key of Bob with the number `bob_key` |
| `bob_mlkem_private_key` | the ML-KEM private key of Bob with the number `bob_key` |
| `alice_x25519_private_key` | the X25519 private key that Alice made for the session `session` |
| `mlkem_shared_secret` | the 32-byte ML-KEM shared secret of the session `session` |

`predict(scenario)` must return a list of six answers, in the same order as `sessions`: `True` if the
attacker can decrypt the session, `False` if not.

You win a game when all six answers are right. At least two sessions can be decrypted and at least two
cannot. Guessing wins about 1 game in 50. You may call `scenario.info()` up to 8 times per game.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the scenario.
The keys stay in the other process, and the attacker's attempt runs only after your answer is in. Your
program may use 4 seconds for each game. An error, a broken rule or more time than that ends the whole
run, and the stopped game is not a win and not a loss.

## One difference from the page

The page uses ML-KEM-768 and AES-256-GCM. Python has neither of its own, so this kit uses two small
stand-ins. The first is a textbook lattice KEM. It works on the same idea as ML-KEM, but it is much too
small to be secure, and it leaves out most of the standard. The second seals a record with
HMAC-SHA-256. Both still open only with the right key, so the right answers are the same. X25519 and
HKDF-SHA-256 are the real algorithms, written in plain Python.

## What is in the kit

- `starters/`: the program for you to finish.
- `solutions/`: a worked answer. Try it yourself first.
- `oracle.py`: the scenarios, the handshakes and the attacker.
- `run_game.py`: plays the games and counts the wins.
- `labkit/`: the frame of the game, the separate process and small helper functions. You do not need
  to read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

This is a teaching program and nobody has audited it. Do not use it to protect real messages. Real
systems should use a maintained and reviewed library.
