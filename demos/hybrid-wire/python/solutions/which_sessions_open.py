def predict(scenario) -> list[bool]:
    info = scenario.info()

    # Sort what the attacker recovered: by wire, and by what it belongs to.
    bob_x25519_keys, bob_mlkem_keys = set(), set()          # numbers of private keys of Bob
    alice_x25519_sessions, mlkem_secret_sessions = set(), set()  # names of single sessions
    for item in info["recovered"]:
        if item["secret"] == "bob_x25519_private_key":
            bob_x25519_keys.add(item["bob_key"])
        elif item["secret"] == "bob_mlkem_private_key":
            bob_mlkem_keys.add(item["bob_key"])
        elif item["secret"] == "alice_x25519_private_key":
            alice_x25519_sessions.add(item["session"])
        elif item["secret"] == "mlkem_shared_secret":
            mlkem_secret_sessions.add(item["session"])

    answers = []
    for one in info["sessions"]:
        # Each wire has two ways to its secret. One of them is enough.
        x25519_known = one["bob_x25519_key"] in bob_x25519_keys or one["session"] in alice_x25519_sessions
        mlkem_known = one["bob_mlkem_key"] in bob_mlkem_keys or one["session"] in mlkem_secret_sessions
        # The session key is made from both secrets, so the attacker needs both wires of this session.
        answers.append(x25519_known and mlkem_known)
    return answers
