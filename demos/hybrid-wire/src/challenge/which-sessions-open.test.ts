import { describe, expect, it } from 'vitest';

import fixture from '../../python/fixtures/scenarios.json';
import {
  LEAST,
  SESSIONS,
  attack,
  createWhichSessionsOpenGame,
  drawScenario,
  readScenario,
  type RecordedSession,
  type RecoveredSecret,
} from './which-sessions-open';

/** Scenarios with answers worked out by hand. The Python kit reproduces the same file. */
const scenarios = fixture.scenarios as {
  why: string;
  sessions: RecordedSession[];
  recovered: RecoveredSecret[];
  decrypts: boolean[];
}[];

interface Info {
  sessions: { session: string; bob_x25519_key: number; bob_mlkem_key: number }[];
  recovered: { secret: string; bob_key?: number; session?: string }[];
}

/** A student's program, written again here from the rules of the game. */
function answer(info: Info, oneWireIsEnough = false): boolean[] {
  const has = (secret: string, of: number | string) =>
    info.recovered.some((one) => one.secret === secret && (one.bob_key ?? one.session) === of);
  return info.sessions.map((one) => {
    const blue = has('bob_x25519_private_key', one.bob_x25519_key) || has('alice_x25519_private_key', one.session);
    const purple = has('bob_mlkem_private_key', one.bob_mlkem_key) || has('mlkem_shared_secret', one.session);
    return oneWireIsEnough ? blue || purple : blue && purple;
  });
}

describe('Which sessions open Challenge', () => {
  it('reproduces every scenario that was worked out by hand, with real handshakes', async () => {
    expect(scenarios).toHaveLength(7);
    for (const { why, sessions, recovered, decrypts } of scenarios) {
      expect((await attack({ sessions, recovered })).map((one) => one.answer), why).toEqual(decrypts);
      expect(readScenario({ sessions, recovered }).map((one) => one.opens), why).toEqual(decrypts);
    }
  });

  it('gives the program the sessions and the recovered list, and nothing about the outcome', async () => {
    const { sessions, recovered } = scenarios[3]!;
    expect(await createWhichSessionsOpenGame({ sessions, recovered }).oracles.info!(null)).toEqual({ sessions, recovered });
  });

  it('is won in fresh games by asking about both wires, and never by asking about one', async () => {
    for (let trial = 0; trial < 12; trial += 1) {
      const scenario = drawScenario();
      const game = createWhichSessionsOpenGame(scenario);
      const info = await game.oracles.info!(null) as unknown as Info;
      expect(await game.finish(game.parseResult(answer(info)))).toMatchObject({ won: true, title: 'All 6 predictions are right' });
      const careless = createWhichSessionsOpenGame(scenario);
      const lost = await careless.finish(careless.parseResult(answer(info, true)));
      expect(lost.won).toBe(false);
      expect(lost.title).toMatch(/^The prediction for session S[1-6] was wrong$/);
      expect(lost.detail).toMatch(/^Your program predicted that the attacker can decrypt it\. The attacker tried \d+ session keys? on the record of S[1-6]/);
    }
  });

  it('draws scenarios in which every list of answers can occur and all five careless rules fail', () => {
    const lists = new Set<string>();
    for (let draw = 0; draw < 1500; draw += 1) {
      const scenario = drawScenario();
      const reading = readScenario(scenario);
      const answers = reading.map((one) => one.opens);
      const yes = answers.filter(Boolean).length;
      expect(yes >= LEAST && SESSIONS.length - yes >= LEAST).toBe(true);
      expect(scenario.sessions.map((one) => one.session)).toEqual([...SESSIONS]);
      for (const rule of ['oneWireIsEnough', 'onlyKeysOfBob', 'anyTwoSecrets', 'onlyX25519', 'onlyMlkem'] as const) {
        expect(reading.some((one) => one.careless[rule] !== one.opens), rule).toBe(true);
      }
      lists.add(answers.join());
    }
    expect(lists.size).toBe(50);
  });

  it('says what the attacker used and what it missed, and keeps that in the record', async () => {
    const sessions = SESSIONS.map((session) => ({ session, bob_x25519_key: 1, bob_mlkem_key: 2 }));
    const outcomes = await attack({
      sessions,
      recovered: [
        { secret: 'alice_x25519_private_key', session: 'S1' },
        { secret: 'mlkem_shared_secret', session: 'S1' },
        { secret: 'alice_x25519_private_key', session: 'S2' },
        { secret: 'mlkem_shared_secret', session: 'S3' },
        // X25519 key 2 and ML-KEM key 1 belong to none of these sessions.
        { secret: 'bob_x25519_private_key', bob_key: 2 },
        { secret: 'bob_mlkem_private_key', bob_key: 1 },
      ],
    });
    expect(outcomes[0]).toMatchObject({
      why: 'The attacker opened the record of S1. It used the X25519 private key of Alice for this session and the ML-KEM shared secret of this session.',
      evidence: { had_x25519_secret: true, had_mlkem_secret: true },
    });
    expect(outcomes[1]!.why).toBe('The attacker tried 2 session keys on the record of S2 and none opened it, because the ML-KEM secret of this session was missing.');
    expect(outcomes[2]!.why).toBe('The attacker tried 2 session keys on the record of S3 and none opened it, because the X25519 secret of this session was missing.');
    expect(outcomes[3]).toMatchObject({
      why: 'The attacker tried 1 session key on the record of S4 and none opened it, because both secrets of this session were missing.',
      evidence: { keys_tried: 1, had_x25519_secret: false, had_mlkem_secret: false },
    });
  });
});
