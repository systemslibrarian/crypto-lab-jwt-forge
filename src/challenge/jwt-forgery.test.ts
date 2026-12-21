import { readFileSync } from 'node:fs';
import type { StudentGame } from 'crypto-lab-hidden-bit/experiments';
import { describe, expect, it } from 'vitest';

import { attackAlgNone } from '../attacks/algNone.ts';
import { attackKeyConfusion } from '../attacks/keyConfusion.ts';
import { attackSilentTamper } from '../attacks/silentTamper.ts';
import { decodeUnsafe } from '../attacks/types.ts';
import { base64urlEncodeString, utf8 } from '../jwt/base64url.ts';
import { hmacSignWithRawSecret, signNone } from '../jwt/sign.ts';
import type { JwtClaims } from '../jwt/types.ts';
import { verifyCorrect } from '../jwt/verifyCorrect.ts';
import {
  INFO_LIMIT,
  SERVICE_ALGS,
  createJwtForgeryChallenge,
  evaluateForgery,
  explainForgery,
  issueToken,
  type ForgeryBug,
  type IssuedToken,
} from './jwt-forgery.ts';

/** Values computed with the OpenSSL command line from the RSA key printed in RFC 7515. */
const fixture = JSON.parse(
  readFileSync(new URL('../../python/fixtures/jwt-forgery.json', import.meta.url), 'utf8'),
) as Record<
  'public_key_pem' | 'subject' | 'genuine_token' | 'alg_none_token' | 'key_confusion_token'
  | 'edited_payload_old_signature_token' | 'rfc7515_a2_token' | 'rfc7515_a5_token',
  string
> & { now: number; rfc7515_now: number };

const BUGS: readonly ForgeryBug[] = ['alg-none', 'key-confusion'];

async function fixtureIssued(nowSeconds = fixture.now): Promise<IssuedToken> {
  const der = Uint8Array.from(
    atob(fixture.public_key_pem.replace(/-----[A-Z ]+-----|\s/g, '')),
    (character) => character.charCodeAt(0),
  );
  const key = await crypto.subtle.importKey(
    'spki', der, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, true, ['verify'],
  );
  return {
    token: fixture.genuine_token,
    subject: fixture.subject,
    nowSeconds,
    rsaPublic: { kind: 'RsaPublicKey', alg: 'RS256', key },
    publicKeyPem: fixture.public_key_pem,
  };
}

type Info = { token: string; public_key_pem?: string };
const info = async (game: StudentGame<string>): Promise<Info> =>
  await game.oracles.info(null) as unknown as Info;

const forge = async (bug: ForgeryBug, given: Info): Promise<string> => bug === 'alg-none'
  ? attackAlgNone(given.token).forgedToken
  : (await attackKeyConfusion(given.token, given.public_key_pem!)).forgedToken;

/** A key-confusion or alg:none token with any claims the test wants. */
const tokenWith = (bug: ForgeryBug, claims: JwtClaims, pem: string): Promise<string> | string => bug === 'alg-none'
  ? signNone({ typ: 'JWT' }, claims)
  : hmacSignWithRawSecret(utf8(pem), { alg: 'HS256', typ: 'JWT' }, claims);

describe('JWT forgery Challenge', () => {
  it('pins the free info calls, the service algorithm and the values each exercise discloses', async () => {
    expect(INFO_LIMIT).toBe(8);
    expect(SERVICE_ALGS).toEqual(['RS256']);
    const issued = await fixtureIssued();
    const none = await info(await createJwtForgeryChallenge('alg-none', { issued }));
    const confusion = await info(await createJwtForgeryChallenge('key-confusion', { issued }));
    expect(none).toEqual({ token: fixture.genuine_token });
    expect(confusion).toEqual({ token: fixture.genuine_token, public_key_pem: fixture.public_key_pem });
    expect(JSON.stringify(confusion)).not.toContain('PRIVATE');
  });

  it('judges the OpenSSL tokens and the RFC 7515 examples as the published values require', async () => {
    const issued = await fixtureIssued();
    const genuine = await evaluateForgery(fixture.genuine_token, issued, 'alg-none');
    expect(genuine.hardened).toMatchObject({ decision: 'accept', signature: 'valid' });
    expect(genuine.won).toBe(false);

    expect((await evaluateForgery(fixture.alg_none_token, issued, 'alg-none')).won).toBe(true);
    expect((await evaluateForgery(fixture.key_confusion_token, issued, 'key-confusion')).won).toBe(true);
    for (const bug of BUGS) {
      const control = await evaluateForgery(fixture.edited_payload_old_signature_token, issued, bug);
      expect(control.vulnerable.decision).toBe('reject');
      expect(control.won).toBe(false);
    }

    // RFC 7515 Appendix A.2 (signed with this key) and Appendix A.5 (unsecured).
    const rfc = await fixtureIssued(fixture.rfc7515_now);
    expect((await evaluateForgery(fixture.rfc7515_a2_token, rfc, 'alg-none')).hardened.decision).toBe('accept');
    const unsecured = await evaluateForgery(fixture.rfc7515_a5_token, rfc, 'alg-none');
    expect(unsecured.usedNamedBug).toBe(true);
    expect(unsecured.hardenedRejects).toBe(true);
    expect(unsecured.won).toBe(false);
  });

  it('is won by the matching attack in fresh games and never by the old signature', async () => {
    for (const bug of BUGS) {
      for (let trial = 0; trial < 2; trial += 1) {
        const game = await createJwtForgeryChallenge(bug);
        const given = await info(game);
        const outcome = await game.finish(game.parseResult(await forge(bug, given)));
        expect(outcome).toMatchObject({ won: true, title: 'Forged admin token accepted' });

        const control = await createJwtForgeryChallenge(bug);
        const edited = attackSilentTamper((await info(control)).token).forgedToken;
        const lost = await control.finish(control.parseResult(edited));
        expect(lost).toMatchObject({ won: false, title: 'The vulnerable verifier refused this token' });
      }
    }
  });

  it('issues a new key and a new ordinary user for every game', async () => {
    const [first, second] = [await issueToken(), await issueToken()];
    expect(first.publicKeyPem).not.toBe(second.publicKeyPem);
    expect(first.subject).not.toBe(second.subject);
    for (const issued of [first, second]) {
      const { header, claims } = decodeUnsafe(issued.token);
      expect(header).toEqual({ alg: 'RS256' });
      expect(claims).toMatchObject({ sub: issued.subject, admin: false });
      const check = await verifyCorrect(issued.token, {
        acceptedAlgs: new Set(SERVICE_ALGS), keys: [issued.rsaPublic], nowSeconds: issued.nowSeconds,
      });
      expect(check).toMatchObject({ decision: 'accept', signature: 'valid' });
    }
    // A token forged in one game names the wrong user in the next game.
    const reused = await evaluateForgery(attackAlgNone(first.token).forgedToken, second, 'alg-none');
    expect(reused).toMatchObject({ usedNamedBug: true, isAdmin: true, sameUser: false, won: false });
  });

  it('needs the named mistake, the same user, admin true and a hardened refusal, each on its own', async () => {
    const issued = await fixtureIssued();
    const { claims } = decodeUnsafe(fixture.genuine_token);
    const conditions = async (token: string, bug: ForgeryBug, hardenedAlgs = SERVICE_ALGS): Promise<unknown> => {
      const { usedNamedBug, sameUser, isAdmin, hardenedRejects, won } =
        await evaluateForgery(token, issued, bug, hardenedAlgs);
      return { usedNamedBug, sameUser, isAdmin, hardenedRejects, won };
    };
    const all = { usedNamedBug: true, sameUser: true, isAdmin: true, hardenedRejects: true, won: true };

    for (const bug of BUGS) {
      const other = BUGS.find((candidate) => candidate !== bug)!;
      const make = (changes: Record<string, unknown>): Promise<string> | string =>
        tokenWith(bug, { ...claims, admin: true, ...changes }, issued.publicKeyPem);
      expect(await conditions(await make({}), bug)).toEqual(all);
      expect(await conditions(await make({}), other)).toEqual({ ...all, usedNamedBug: false, won: false });
      expect(await conditions(await make({ sub: 'user-00000000' }), bug)).toEqual({ ...all, sameUser: false, won: false });
      for (const admin of [false, 'true', 1]) {
        expect(await conditions(await make({ admin }), bug)).toEqual({ ...all, isAdmin: false, won: false });
      }
    }
    // A hardened policy that allowed "none" would accept the same token, and that is not a win.
    expect(await conditions(fixture.alg_none_token, 'alg-none', ['RS256', 'none']))
      .toEqual({ ...all, hardenedRejects: false, won: false });
  });

  it('names the first thing that went wrong in plain words', async () => {
    const issued = await fixtureIssued();
    const { claims } = decodeUnsafe(fixture.genuine_token);
    const explain = async (token: string, hardenedAlgs = SERVICE_ALGS): Promise<string> => {
      const result = await evaluateForgery(token, issued, 'alg-none', hardenedAlgs);
      const { title, detail } = explainForgery(result, issued, 'alg-none');
      return `${title}: ${detail}`;
    };
    expect(await explain(fixture.alg_none_token)).toContain(`let ${fixture.subject} in as an admin through alg:none`);
    expect(await explain(fixture.edited_payload_old_signature_token)).toContain('signature did not verify');
    expect(await explain('two.parts')).toContain('expected 3 segments');
    expect(await explain(fixture.genuine_token)).toContain('Accepted, but not forged');
    expect(await explain(fixture.key_confusion_token)).toContain('accepted your token through key confusion');
    expect(await explain(signNone({}, { ...claims, sub: 'someone-else', admin: true }))).toContain('wrong user');
    expect(await explain(signNone({}, claims))).toContain('must say "admin": true');
    expect(await explain(fixture.alg_none_token, ['RS256', 'none'])).toContain('Both verifiers accepted');
  });

  it('stops the game on a wrong return type, an argument to info() or too many calls', async () => {
    const issued = await fixtureIssued();
    const game = await createJwtForgeryChallenge('alg-none', { issued });
    expect(game.parseResult(fixture.alg_none_token)).toBe(fixture.alg_none_token);
    expect(() => game.parseResult(utf8(fixture.alg_none_token))).toThrow(/returned bytes.*decode\("ascii"\)/);
    for (const wrong of ['', 7, null, ['a', 'b', 'c'], { token: 'x' }]) {
      expect(() => game.parseResult(wrong)).toThrow(/one non-empty text string/);
    }
    await expect(game.oracles.info('token')).rejects.toThrow(/nothing between the parentheses/);
    await expect(game.oracles.info(null)).rejects.toThrow(/ended/);

    const busy = await createJwtForgeryChallenge('alg-none', { issued });
    for (let call = 0; call < INFO_LIMIT; call += 1) await busy.oracles.info(null);
    await expect(busy.oracles.info(null)).rejects.toThrow(/at most 8 calls/);
  });

  it('records both verifier decisions with the result', async () => {
    const game = await createJwtForgeryChallenge('alg-none', { issued: await fixtureIssued() });
    const outcome = await game.finish(game.parseResult(fixture.alg_none_token));
    expect(outcome.record).toMatchObject({
      exercise: 'alg-none',
      issued_to: fixture.subject,
      returned_token: fixture.alg_none_token,
      vulnerable_verifier: 'accept',
      hardened_verifier: 'reject',
      used_named_mistake: true,
      same_user: true,
      admin_is_true: true,
    });
    expect(base64urlEncodeString('{"alg":"none","typ":"JWT"}')).toBe(fixture.alg_none_token.split('.')[0]);
  });
});
