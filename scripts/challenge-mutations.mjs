/**
 * One deliberate mistake per entry, in the code that decides who wins the Challenge.
 * check-challenge-mutations.mjs applies them one at a time and requires the named test to fail.
 */
export const sourceFile = 'src/challenge/jwt-forgery.ts';
export const testFile = 'src/challenge/jwt-forgery.test.ts';

const contract = 'pins the free info calls, the service algorithm and the values each exercise discloses';
const published = 'judges the OpenSSL tokens and the RFC 7515 examples as the published values require';
const fresh = 'is won by the matching attack in fresh games and never by the old signature';
const newGame = 'issues a new key and a new ordinary user for every game';
const conditions = 'needs the named mistake, the same user, admin true and a hardened refusal, each on its own';
const errors = 'stops the game on a wrong return type, an argument to info() or too many calls';

export const mutations = [
  // The win conditions, each removed or loosened on its own.
  { name: 'any accepted token counts as the named mistake', owner: conditions,
    before: 'const usedNamedBug = vulnerable.fooledBy === bug;',
    after: "const usedNamedBug = vulnerable.decision === 'accept';" },
  { name: 'the user may change', owner: conditions,
    before: 'const sameUser = parsed.ok && parsed.claims.sub === issued.subject;',
    after: 'const sameUser = parsed.ok;' },
  { name: 'admin may be text or a number', owner: conditions,
    before: 'const isAdmin = parsed.ok && parsed.claims.admin === true;',
    after: 'const isAdmin = parsed.ok && Boolean(parsed.claims.admin);' },
  { name: 'the hardened decision is ignored', owner: conditions,
    before: "const hardenedRejects = hardened.decision === 'reject';",
    after: 'const hardenedRejects = true;' },
  { name: 'the named mistake is dropped from the win', owner: conditions,
    before: 'won: usedNamedBug && sameUser && isAdmin && hardenedRejects,',
    after: 'won: sameUser && isAdmin && hardenedRejects,' },
  { name: 'the same user is dropped from the win', owner: conditions,
    before: 'won: usedNamedBug && sameUser && isAdmin && hardenedRejects,',
    after: 'won: usedNamedBug && isAdmin && hardenedRejects,' },
  { name: 'admin is dropped from the win', owner: conditions,
    before: 'won: usedNamedBug && sameUser && isAdmin && hardenedRejects,',
    after: 'won: usedNamedBug && sameUser && hardenedRejects,' },
  { name: 'the hardened refusal is dropped from the win', owner: conditions,
    before: 'won: usedNamedBug && sameUser && isAdmin && hardenedRejects,',
    after: 'won: usedNamedBug && sameUser && isAdmin,' },

  // The policy and the clock that both verifiers use.
  { name: 'the service also allows alg none', owner: fresh,
    before: "export const SERVICE_ALGS: readonly AlgName[] = ['RS256'];",
    after: "export const SERVICE_ALGS: readonly AlgName[] = ['RS256', 'none'];" },
  { name: 'the verifiers use the wrong time', owner: published,
    before: 'const { nowSeconds } = issued;',
    after: 'const nowSeconds = issued.nowSeconds + 86_400;' },

  // What each game hands out.
  { name: 'every game has the same user', owner: newGame,
    before: 'const subject = randomSubject();',
    after: "const subject = 'user-00000000';" },
  { name: 'the user is already an admin', owner: newGame,
    before: "name: 'Ada Lovelace', admin: false,",
    after: "name: 'Ada Lovelace', admin: true," },
  { name: 'the public key is withheld', owner: contract,
    before: '? { token: issued.token, public_key_pem: issued.publicKeyPem }',
    after: "? { token: issued.token, public_key_pem: '' }" },
  { name: 'more free calls than the page says', owner: contract,
    before: 'export const INFO_LIMIT = 8;',
    after: 'export const INFO_LIMIT = 9;' },
  { name: 'the call limit is not enforced', owner: errors,
    before: 'publicLimit: INFO_LIMIT,',
    after: 'publicLimit: INFO_LIMIT + 1,' },

  // Wrong answers must be errors, never losses or wins.
  { name: 'an empty answer is accepted', owner: errors,
    before: "if (typeof raw === 'string' && raw.length > 0) return raw;",
    after: "if (typeof raw === 'string') return raw;" },
  { name: 'bytes are quietly turned into text', owner: errors,
    before: 'if (raw instanceof Uint8Array) {',
    after: 'if (raw instanceof Uint8Array) return new TextDecoder().decode(raw);\n  if (raw instanceof Uint8Array) {' },
  { name: 'info() accepts an argument', owner: errors,
    before: 'if (!empty) throw',
    after: 'if (false && !empty) throw' },
];
