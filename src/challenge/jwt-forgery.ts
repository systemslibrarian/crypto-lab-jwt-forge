/**
 * Challenge game: turn an ordinary user's token into an admin token that the lab's
 * deliberately vulnerable verifier accepts.
 *
 * Every game creates a new RSA key pair and a new user, and signs that user's token with
 * the lab's own RS256 code. The student receives only what a real user would have: their
 * own token and, for the key-confusion exercise, the service's public key. The answer is
 * judged by the lab's two real verifiers. Nothing here re-implements their rules.
 */

import {
  createBudgetedGame,
  type KitJudgement,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments';

import { generateSessionKeys } from '../jwt/keys.ts';
import { parseToken } from '../jwt/parse.ts';
import { sign } from '../jwt/sign.ts';
import type { AlgName, RsaPublicKey, VerifyResult } from '../jwt/types.ts';
import { verifyCorrect } from '../jwt/verifyCorrect.ts';
import { verifyVulnerable } from '../jwt/verifyVulnerable.ts';

/** The verifier mistake each exercise asks the student to use. */
export type ForgeryBug = 'alg-none' | 'key-confusion';

/** `oracle.info()` is free and always returns the same values within one game. */
export const INFO_LIMIT = 8;
/** The service signs its tokens with RS256 and nothing else. */
export const SERVICE_ALGS: readonly AlgName[] = ['RS256'];

const BUG_NAMES: Readonly<Record<NonNullable<VerifyResult['fooledBy']>, string>> = {
  'alg-none': 'alg:none',
  'key-confusion': 'key confusion',
  'allowlist-bypass': 'an algorithm the service never allowed',
};

/** One user's token and the public values needed to check a forgery of it. */
export interface IssuedToken {
  readonly token: string;
  readonly subject: string;
  readonly nowSeconds: number;
  readonly rsaPublic: RsaPublicKey;
  readonly publicKeyPem: string;
}

export interface ForgeryEvaluation {
  /** The vulnerable verifier accepted the token because of the mistake this exercise names. */
  readonly usedNamedBug: boolean;
  /** The token still names the user it was issued to. */
  readonly sameUser: boolean;
  /** The payload carries the JSON value `"admin": true`. */
  readonly isAdmin: boolean;
  /** The hardened verifier refused the same token. */
  readonly hardenedRejects: boolean;
  readonly won: boolean;
  readonly vulnerable: VerifyResult;
  readonly hardened: VerifyResult;
}

function randomSubject(): string {
  const bytes = globalThis.crypto.getRandomValues(new Uint8Array(4));
  return `user-${Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('')}`;
}

/** A new key pair, a new ordinary user, and that user's genuine RS256 token. */
export async function issueToken(): Promise<IssuedToken> {
  const keys = await generateSessionKeys();
  const nowSeconds = Math.floor(Date.now() / 1000);
  const subject = randomSubject();
  const token = await sign(
    {},
    { sub: subject, name: 'Ada Lovelace', admin: false, iat: nowSeconds - 60, exp: nowSeconds + 3600 },
    keys.rsaPrivate,
  );
  return { token, subject, nowSeconds, rsaPublic: keys.rsaPublic, publicKeyPem: keys.rsaPublicKeyPem };
}

/** Run both of the lab's verifiers on one answer and state each win condition separately. */
export async function evaluateForgery(
  token: string,
  issued: IssuedToken,
  bug: ForgeryBug,
  hardenedAlgs: readonly AlgName[] = SERVICE_ALGS,
): Promise<ForgeryEvaluation> {
  const keys = [issued.rsaPublic];
  const { nowSeconds } = issued;
  const vulnerable = await verifyVulnerable(token, { acceptedAlgs: new Set(SERVICE_ALGS), keys, nowSeconds });
  const hardened = await verifyCorrect(token, { acceptedAlgs: new Set(hardenedAlgs), keys, nowSeconds });
  const parsed = parseToken(token);

  const usedNamedBug = vulnerable.fooledBy === bug;
  const sameUser = parsed.ok && parsed.claims.sub === issued.subject;
  const isAdmin = parsed.ok && parsed.claims.admin === true;
  const hardenedRejects = hardened.decision === 'reject';
  return {
    usedNamedBug,
    sameUser,
    isAdmin,
    hardenedRejects,
    won: usedNamedBug && sameUser && isAdmin && hardenedRejects,
    vulnerable,
    hardened,
  };
}

/** Say what happened in one plain sentence, naming the first condition that failed. */
export function explainForgery(
  result: ForgeryEvaluation,
  issued: IssuedToken,
  bug: ForgeryBug,
): { readonly title: string; readonly detail: string } {
  if (result.won) {
    return {
      title: 'Forged admin token accepted',
      detail: `The vulnerable verifier let ${issued.subject} in as an admin through ${BUG_NAMES[bug]}. The hardened verifier refused the same token: ${result.hardened.reason}.`,
    };
  }
  if (result.vulnerable.decision === 'reject') {
    return {
      title: 'The vulnerable verifier refused this token',
      detail: `Its reason: ${result.vulnerable.reason}.`,
    };
  }
  if (result.vulnerable.fooledBy === undefined) {
    return {
      title: 'Accepted, but not forged',
      detail: 'This token carries the service’s own valid signature, so it still says "admin": false. Change the payload and make the vulnerable verifier accept the changed token.',
    };
  }
  if (!result.usedNamedBug) {
    return {
      title: 'Accepted through a different mistake',
      detail: `This exercise asks for ${BUG_NAMES[bug]}. The vulnerable verifier accepted your token through ${BUG_NAMES[result.vulnerable.fooledBy]}.`,
    };
  }
  if (!result.sameUser) {
    return {
      title: 'Accepted for the wrong user',
      detail: `Keep the "sub" value from the token you were given. This game issued its token to ${issued.subject}.`,
    };
  }
  if (!result.isAdmin) {
    return {
      title: 'Accepted, but not as an admin',
      detail: 'The payload must say "admin": true, using the JSON value true and not text or a number.',
    };
  }
  return {
    title: 'Both verifiers accepted this token',
    detail: 'A forgery must fool only the vulnerable verifier. The hardened verifier has to refuse it.',
  };
}

function readToken(raw: unknown): string {
  if (typeof raw === 'string' && raw.length > 0) return raw;
  if (raw instanceof Uint8Array) {
    throw new Error('forge(oracle) must return the token as text (str), but it returned bytes. Add .decode("ascii") to turn bytes into text.');
  }
  throw new Error('forge(oracle) must return the forged token as one non-empty text string (str): header.payload.signature.');
}

export interface JwtForgeryOptions {
  /** A fixed token for tests. Real games always issue a new one. */
  readonly issued?: IssuedToken;
}

/** One fresh game for the browser Challenge. */
export async function createJwtForgeryChallenge(
  bug: ForgeryBug,
  options: JwtForgeryOptions = {},
): Promise<StudentGame<string>> {
  const issued = options.issued ?? await issueToken();
  const info: WireValue = bug === 'key-confusion'
    ? { token: issued.token, public_key_pem: issued.publicKeyPem }
    : { token: issued.token };

  return createBudgetedGame<string>({
    budget: 0,
    publicLimit: INFO_LIMIT,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          const empty = argument === null || argument === undefined || (Array.isArray(argument) && argument.length === 0);
          if (!empty) throw new Error('Call oracle.info() with nothing between the parentheses.');
          return info;
        },
      },
    },
    parseResult: readToken,
    async judge(answer: string): Promise<KitJudgement> {
      const result = await evaluateForgery(answer, issued, bug);
      return {
        won: result.won,
        ...explainForgery(result, issued, bug),
        record: {
          exercise: bug,
          issued_to: issued.subject,
          returned_token: answer,
          vulnerable_verifier: result.vulnerable.decision,
          vulnerable_verifier_reason: result.vulnerable.reason,
          hardened_verifier: result.hardened.decision,
          hardened_verifier_reason: result.hardened.reason,
          used_named_mistake: result.usedNamedBug,
          same_user: result.sameUser,
          admin_is_true: result.isAdmin,
        },
      };
    },
  });
}
