/**
 * Challenge game: predict which recorded sessions an attacker can decrypt.
 *
 * Every game is a set of six hybrid sessions and a list of keys and secrets that the attacker
 * recovered. The student receives both and predicts, for every session, whether the attacker can
 * decrypt it. Then the lab runs all six handshakes with its own X25519, ML-KEM-768 and HKDF code,
 * gives the attacker everything on the list, and lets it try every session key that it can make.
 */
import type { StudentGame } from 'crypto-lab-hidden-bit/experiments';

import {
  DEFAULT_HYBRID_CONTEXT,
  combineSecrets,
  generateHybridKeyPair,
  hybridDecapsulate,
  hybridEncapsulate,
} from '../crypto/hybrid';
import { mlkemDecapsulate } from '../crypto/mlkem768';
import { INTERCEPTED_PLAINTEXT, createInterceptedRecord, tryOpenRecord } from '../crypto/security';
import { bytesEqual } from '../crypto/utils';
import { generateX25519KeyPair, x25519SharedSecret } from '../crypto/x25519';
import {
  createScenarioGame,
  drawAnswers,
  randomBelow,
  shuffled,
  yesOrNo,
  type Outcome,
  type ScenarioRound,
} from './scenario-game';

export const SESSIONS = ['S1', 'S2', 'S3', 'S4', 'S5', 'S6'] as const;
/** At least this many sessions can be decrypted, and at least this many cannot. */
export const LEAST = 2;
/** Bob has this many X25519 key pairs, and this many ML-KEM key pairs. */
const KEYS = [1, 2, 3] as const;

export interface RecordedSession {
  readonly session: string;
  readonly bob_x25519_key: number;
  readonly bob_mlkem_key: number;
}

export type RecoveredSecret =
  | { readonly secret: 'bob_x25519_private_key'; readonly bob_key: number }
  | { readonly secret: 'bob_mlkem_private_key'; readonly bob_key: number }
  | { readonly secret: 'alice_x25519_private_key' | 'mlkem_shared_secret'; readonly session: string };

export interface Scenario {
  readonly sessions: readonly RecordedSession[];
  readonly recovered: readonly RecoveredSecret[];
}

export const rules = yesOrNo({
  exercise: 'which-sessions-open',
  noun: 'session',
  shape: 'True if the attacker can decrypt the session, False if not.',
  yes: 'that the attacker can decrypt it',
  no: 'that the attacker cannot decrypt it',
});

/** What the scenario alone says about one session: the right answer, and five careless ones. */
export interface Reading {
  readonly opens: boolean;
  readonly careless: {
    readonly oneWireIsEnough: boolean;
    readonly onlyKeysOfBob: boolean;
    readonly anyTwoSecrets: boolean;
    readonly onlyX25519: boolean;
    readonly onlyMlkem: boolean;
  };
}

export function readScenario({ sessions, recovered }: Scenario): Reading[] {
  const got = new Set(recovered.map((one) => `${one.secret}/${'bob_key' in one ? one.bob_key : one.session}`));
  return sessions.map((one) => {
    const bobX = got.has(`bob_x25519_private_key/${one.bob_x25519_key}`);
    const aliceX = got.has(`alice_x25519_private_key/${one.session}`);
    const bobM = got.has(`bob_mlkem_private_key/${one.bob_mlkem_key}`);
    const sharedM = got.has(`mlkem_shared_secret/${one.session}`);
    const x25519 = bobX || aliceX;
    const mlkem = bobM || sharedM;
    return {
      opens: x25519 && mlkem,
      careless: {
        oneWireIsEnough: x25519 || mlkem,
        onlyKeysOfBob: bobX && bobM,
        anyTwoSecrets: [bobX, aliceX, bobM, sharedM].filter(Boolean).length >= 2,
        onlyX25519: x25519,
        onlyMlkem: mlkem,
      },
    };
  });
}

function randomScenario(): Scenario {
  const some = <T>(items: readonly T[], most: number): T[] => shuffled(items).slice(0, 1 + randomBelow(most));
  return {
    sessions: SESSIONS.map((session) => ({ session, bob_x25519_key: 1 + randomBelow(KEYS.length), bob_mlkem_key: 1 + randomBelow(KEYS.length) })),
    recovered: [
      ...some(KEYS, 2).map((bob_key) => ({ secret: 'bob_x25519_private_key' as const, bob_key })),
      ...some(KEYS, 2).map((bob_key) => ({ secret: 'bob_mlkem_private_key' as const, bob_key })),
      ...some(SESSIONS, 3).map((session) => ({ secret: 'alice_x25519_private_key' as const, session })),
      ...some(SESSIONS, 3).map((session) => ({ secret: 'mlkem_shared_secret' as const, session })),
    ],
  };
}

/** Draw the answers first, then a scenario that has them and in which every careless rule is wrong somewhere. */
export function drawScenario(): Scenario {
  const answers = drawAnswers(SESSIONS.length, LEAST);
  const openCount = answers.filter(Boolean).length;
  for (;;) {
    const scenario = randomScenario();
    const reading = readScenario(scenario);
    if (reading.filter((one) => one.opens).length !== openCount) continue;
    const names = Object.keys(reading[0]!.careless) as (keyof Reading['careless'])[];
    if (!names.every((name) => reading.some((one) => one.careless[name] !== one.opens))) continue;
    // Give the sessions new names, so that the open ones stand where the answers say.
    const yes = shuffled(SESSIONS.filter((_, place) => answers[place]));
    const no = shuffled(SESSIONS.filter((_, place) => !answers[place]));
    const name = new Map(SESSIONS.map((session, place) => [session as string, (reading[place]!.opens ? yes : no).pop()!]));
    return {
      sessions: scenario.sessions
        .map((one) => ({ ...one, session: name.get(one.session)! }))
        .sort((left, right) => (left.session < right.session ? -1 : 1)),
      recovered: shuffled(scenario.recovered).map((one) => ('session' in one ? { ...one, session: name.get(one.session)! } : one)),
    };
  }
}

interface Candidate { readonly from: string; readonly secret: Uint8Array }

const guess = (): Candidate => ({ from: 'a guess', secret: crypto.getRandomValues(new Uint8Array(32)) });

/** Run every handshake, then let the attacker try everything it holds on every recorded session. */
export async function attack({ sessions, recovered }: Scenario): Promise<Outcome<boolean>[]> {
  // Pair i holds the X25519 key i and the ML-KEM key i of Bob. A session can use halves of two pairs.
  const pairs = await Promise.all(KEYS.map(() => generateHybridKeyPair()));
  const bobX = (number: number) => pairs[number - 1]!.x25519;
  const bobM = (number: number) => pairs[number - 1]!.mlkem;

  const outcomes: Outcome<boolean>[] = [];
  for (const { session, bob_x25519_key, bob_mlkem_key } of sessions) {
    const alice = await generateX25519KeyPair();
    const handshake = await hybridEncapsulate(bobX(bob_x25519_key).publicKey, bobM(bob_mlkem_key).publicKey, alice);
    const record = await createInterceptedRecord(handshake.combinedSessionKey);

    // Bob must be able to read every session. If that fails, the lab is broken and nobody is judged.
    const bob = await hybridDecapsulate(alice.publicKey, handshake.mlkemCiphertext, bobX(bob_x25519_key), bobM(bob_mlkem_key).privateKey);
    if ((await tryOpenRecord(record, bob.combinedSessionKey)) !== INTERCEPTED_PLAINTEXT) {
      throw new Error('Bob could not open the record of a session. Run again.');
    }

    // The attacker sees the public keys, the ciphertext and the record, and uses what it recovered.
    const x25519: Candidate[] = [];
    const mlkem: Candidate[] = [];
    for (const item of recovered) {
      if (item.secret === 'bob_x25519_private_key') {
        x25519.push({ from: `the X25519 private key ${item.bob_key} of Bob`, secret: await x25519SharedSecret(bobX(item.bob_key).privateKey, alice.publicKey) });
      } else if (item.secret === 'bob_mlkem_private_key') {
        // A wrong ML-KEM key gives no error. It gives another secret (implicit rejection, FIPS 203).
        mlkem.push({ from: `the ML-KEM private key ${item.bob_key} of Bob`, secret: await mlkemDecapsulate(handshake.mlkemCiphertext, bobM(item.bob_key).privateKey) });
      } else if (item.session !== session) {
        // A key of Alice or a shared secret from another session says nothing about this one.
        continue;
      } else if (item.secret === 'alice_x25519_private_key') {
        x25519.push({ from: 'the X25519 private key of Alice for this session', secret: await x25519SharedSecret(alice.privateKey, bobX(bob_x25519_key).publicKey) });
      } else {
        mlkem.push({ from: 'the ML-KEM shared secret of this session', secret: handshake.mlkemSharedSecret });
      }
    }
    // For a wire without any secret, the attacker can only guess.
    if (x25519.length === 0) x25519.push(guess());
    if (mlkem.length === 0) mlkem.push(guess());

    let opened: { readonly x: Candidate; readonly m: Candidate } | undefined;
    let tries = 0;
    for (const x of x25519) {
      for (const m of mlkem) {
        if (opened) continue;
        tries += 1;
        const key = await combineSecrets(x.secret, m.secret, DEFAULT_HYBRID_CONTEXT);
        if ((await tryOpenRecord(record, key)) === INTERCEPTED_PLAINTEXT) opened = { x, m };
      }
    }

    const hadX = x25519.some((one) => bytesEqual(one.secret, handshake.x25519SharedSecret));
    const hadM = mlkem.some((one) => bytesEqual(one.secret, handshake.mlkemSharedSecret));
    const missing = hadX
      ? 'the ML-KEM secret of this session was missing'
      : hadM
        ? 'the X25519 secret of this session was missing'
        : 'both secrets of this session were missing';
    outcomes.push({
      answer: opened !== undefined,
      why: opened
        ? `The attacker opened the record of ${session}. It used ${opened.x.from} and ${opened.m.from}.`
        : `The attacker tried ${tries} session key${tries === 1 ? '' : 's'} on the record of ${session} and none opened it, because ${missing}.`,
      evidence: { keys_tried: tries, had_x25519_secret: hadX, had_mlkem_secret: hadM },
    });
  }
  return outcomes;
}

export function roundOf(scenario: Scenario): ScenarioRound<boolean> {
  return {
    info: {
      sessions: scenario.sessions.map((one) => ({ ...one })),
      recovered: scenario.recovered.map((one) => ({ ...one })),
    },
    names: scenario.sessions.map((one) => `session ${one.session}`),
    run: () => attack(scenario),
  };
}

/** One fresh game for the browser Challenge. */
export function createWhichSessionsOpenGame(scenario: Scenario = drawScenario()): StudentGame<boolean[]> {
  return createScenarioGame(rules, roundOf(scenario));
}
