/**
 * One deliberate mistake per entry, in the code that decides who wins the Challenge.
 * check-challenge-mutations.mjs applies them one at a time and requires the named test to fail.
 */
export const sourceFile = 'src/challenge/which-sessions-open.ts';
export const testFile = 'src/challenge';

const frame = 'src/challenge/scenario-game.ts';
const byHand = 'reproduces every scenario that was worked out by hand, with real handshakes';

export const mutations = [
  // The win and lose check.
  { name: 'a game with a wrong prediction is won', owner: 'is won only when every prediction is right', file: frame,
    before: 'won: right === cases.length',
    after: 'won: right >= cases.length - 1' },
  { name: 'a wrong prediction counts as right', owner: 'is won only when every prediction is right', file: frame,
    before: 'prediction === answer,',
    after: 'prediction !== answer,' },
  // What the attacker can open.
  { name: 'the attacker is given a missing ML-KEM secret', owner: byHand,
    before: 'if (mlkem.length === 0) mlkem.push(guess());',
    after: "if (mlkem.length === 0) mlkem.push({ from: 'a guess', secret: handshake.mlkemSharedSecret });" },
  { name: 'the attacker uses a secret of another session', owner: byHand,
    before: 'item.session !== session',
    after: 'item.session === session' },
  { name: 'the attacker never uses a private key of Alice', owner: byHand,
    before: 'await x25519SharedSecret(alice.privateKey, bobX(bob_x25519_key).publicKey)',
    after: 'crypto.getRandomValues(new Uint8Array(32))' },
];
