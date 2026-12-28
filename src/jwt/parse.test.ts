import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { base64urlEncodeString } from './base64url.ts';
import { parseToken } from './parse.ts';

const parseHeader = (header: Record<string, unknown>) => {
  const encodedHeader = base64urlEncodeString(JSON.stringify({ alg: 'RS256', ...header }));
  const encodedPayload = base64urlEncodeString('{"label":"Classroom sample"}');
  return parseToken(`${encodedHeader}.${encodedPayload}.`);
};

describe('ordinary compact JWT payload profile', () => {
  it('parses the default encoded payload', () => {
    expect(parseHeader({})).toMatchObject({ ok: true, claims: { label: 'Classroom sample' } });
  });

  it.each([false, true, 'false'])('rejects an explicit b64 value %s', (b64) => {
    expect(parseHeader({ b64 })).toMatchObject({
      ok: false,
      invariantTriggered: 'unsupported payload-encoding extension',
    });
  });

  it.each([[[]], [['']], [[7]], [[{}]], ['label']])('refuses malformed critical header metadata: %j', (crit) => {
    expect(parseHeader({ crit })).toMatchObject({
      ok: false,
      reason: "The 'crit' header must be a non-empty list of parameter names.",
    });
  });

  it('reports an unsupported critical extension before proceeding', () => {
    expect(parseHeader({ b64: true, crit: ['b64'] })).toMatchObject({
      ok: false,
      invariantTriggered: 'crit must be understood (RFC 7515 §4.1.11)',
      reason: 'This JWT profile implements no critical header extensions.',
    });
  });

  // RFC 7797 §§3 and 6 define b64 for JWS in general and never mention JWTs. The rule that
  // JWTs must not use b64 false is in §7, so the README has to send readers there for it.
  it('cites RFC 7797 §7 in the README for the rule against unencoded payloads in JWTs', () => {
    const readme = readFileSync(new URL('../../README.md', import.meta.url), 'utf8').replace(/\s+/g, ' ');
    const [before, ...rest] = readme.split('unencoded payloads in JWTs');
    expect(rest, 'the README states the rule once').toHaveLength(1);
    expect([...before!.matchAll(/\[([^\]]+)\]\(([^)]+)\)/g)].at(-1)?.slice(1)).toEqual([
      '§7',
      'https://www.rfc-editor.org/rfc/rfc7797.html#section-7',
    ]);
  });
});
