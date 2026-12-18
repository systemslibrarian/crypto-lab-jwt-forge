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
});
