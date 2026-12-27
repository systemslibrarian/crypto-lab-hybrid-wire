def predict(scenario) -> list[bool]:
    info = scenario.info()

    print("What the attacker recovered:")
    for item in info["recovered"]:
        print("  ", item)

    for one in info["sessions"]:
        print(one["session"], "used X25519 key", one["bob_x25519_key"], "and ML-KEM key", one["bob_mlkem_key"], "of Bob")
        # TODO: look at each session on its own.
        # Which of the recovered items say something about this session?
        # What do they give the attacker?

    # One answer for each session, in this order: True if the attacker can decrypt it.
    # For now this says that no session can be decrypted.
    return [False for one in info["sessions"]]
