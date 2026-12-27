import starter from '../python/starters/which_sessions_open.py?raw';
import solution from '../python/solutions/which_sessions_open.py?raw';
import { mountScenarioPanel } from './challenge/panel';
import { INFO_LIMIT, listsOfAnswers } from './challenge/scenario-game';
import { LEAST, SESSIONS, createWhichSessionsOpenGame } from './challenge/which-sessions-open';

const COUNT = SESSIONS.length;

export function mountHybridWireChallenge(panel: HTMLElement, reveal: () => void): void {
  mountScenarioPanel<boolean>(panel, {
    lab: 'hybrid-wire',
    level: 'Advanced',
    goal: 'Predict which recorded sessions an attacker can decrypt after it recovered some keys and some secrets.',
    intro:
      'In the Threat model exhibit you can break one wire or both wires of a single session. Now an attacker has recorded six sessions and has recovered a mixed collection of keys and secrets. You write the rule that says which sessions are lost. Then the lab runs all six handshakes, gives the attacker everything on the list, and lets it try every session key that it can make.',
    rules:
      `Every game is a new set of ${COUNT} sessions. At least ${LEAST} of them can be decrypted by the attacker and at least ${LEAST} cannot. There are ${listsOfAnswers(COUNT, LEAST)} possible lists of answers and all are equally likely, so guessing wins about 1 game in ${listsOfAnswers(COUNT, LEAST)}. You win a game when all ${COUNT} predictions are right. An exception, a wrong return type or a timeout stops the run as an error, and an error is never counted as a win.`,
    exercise: {
      id: 'which-sessions-open',
      label: 'Find the sessions that open',
      description:
        'Alice and Bob set up six sessions. Every session uses one X25519 key and one ML-KEM key of Bob, and a new X25519 key of Alice. The attacker recorded all of them. Later it recovers some private keys and some shared secrets. Your program must decide for each session whether the attacker can decrypt it.',
      inputHint: `Return a list of ${COUNT} answers, in the order of the sessions: True if the attacker can decrypt the session, False if not.`,
      apiHint:
        'def predict(scenario) -> list[bool]. Call scenario.info() with nothing between the parentheses. It returns a dictionary with "sessions" and "recovered". Each session has "session", its name, and "bob_x25519_key" and "bob_mlkem_key", the numbers of the keys of Bob that it used. Each recovered item has "secret" and either "bob_key", the number of a key of Bob, or "session", the name of one session. "secret" is "bob_x25519_private_key", "bob_mlkem_private_key", "alice_x25519_private_key" or "mlkem_shared_secret".',
      explanation:
        'The success rate is the percentage of fresh scenarios for which all your predictions were right. The result is about the handshake of this lab and about secrets that the attacker already has. It does not say how hard it is to recover a secret, and it does not test X25519 or ML-KEM.',
      card: {
        construction:
          'Every session is the handshake from the exhibits above. HKDF makes the session key from the X25519 secret and the ML-KEM secret. Bob has three X25519 keys and three ML-KEM keys, and each kind has its own numbers from 1 to 3. The X25519 secret of a session follows from the private key of either side together with the recorded public key of the other side. The ML-KEM secret follows from the private key of Bob and the recorded ciphertext. Alice has no ML-KEM private key, but the shared secret itself can be recovered from her side.',
        game: 'The attacker has the recording of all six sessions and everything on the "recovered" list. A key of Bob can be useful for more than one session. A key of Alice or a shared secret belongs to the one session that is named.',
        budget: `Reading the scenario is free, and you may do it up to ${INFO_LIMIT} times. You get one list of answers per game.`,
        predict:
          'Suppose that the attacker recovered two secrets that belong to one session. Before you run anything, decide whether that is always enough to decrypt it.',
        notes: [
          'X25519 key 2 and ML-KEM key 2 are two different keys.',
          'The attacker does not guess a missing secret. It has 32 bytes, and no try will ever find them.',
        ],
        links: [
          { href: 'https://doi.org/10.1007/978-3-319-76578-5_7', label: 'Giacon, Heuer and Poettering: KEM combiners' },
          { href: 'https://doi.org/10.62056/a3qj89n4e', label: 'X-Wing: a hybrid KEM from X25519 and ML-KEM-768' },
        ],
      },
      starter,
      solution,
      solutionTitle: 'Ask about each wire of the same session',
      prediction: 'Every fresh game is won: 100% success.',
      solutionExplanation:
        'The program first sorts the recovered items by wire. Then it asks two questions for each session. Is the X25519 secret known, from the key of Bob that this session used or from the key of Alice? Is the ML-KEM secret known, from the key of Bob that this session used or from the shared secret? The session is lost only when both answers are yes, because HKDF needs both secrets. Two ways to the same secret do not help: the other half of the input is still unknown. This is what a hybrid is for. When one wire breaks, for every session at once, the other wire still protects all of them.',
      createGame: () => createWhichSessionsOpenGame(),
    },
    returnShape: `In this lab, <code>predict(scenario)</code> returns a list of ${COUNT} answers, for example <code>return [True, False, False, True, False, False]</code>.`,
    classroom: {
      steps: [
        'Run the starter without changing it. Take one game and write next to each session what the attacker knows about the X25519 wire and about the ML-KEM wire.',
        'Write down your six answers before you change the program.',
        'Finish the program and compare your measured success with your prediction.',
        'Change "and" to "or" in the solution. Find a session that it gets wrong and say which secret was missing.',
        'Suppose that a quantum computer gives the attacker the X25519 secret of every session. Say what the attacker still needs, and what this means for a session that used X25519 alone.',
      ],
      handIn: 'Hand in your program, the exported results and your answers to the last two steps.',
    },
  }, reveal);
}
