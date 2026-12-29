import type { StudentHints } from 'crypto-lab-hidden-bit/experiments';

/**
 * Three hints per Challenge exercise, by exercise id. The shared panel opens them
 * one at a time, above the worked solution, and only when the student asks.
 * `look` only points at something, `idea` names the property, and `outline` gives
 * the method in words. No hint is code.
 */
export const HINTS = {
  'jwt-alg-none': {
    look: 'Decode the header of the token. Which field tells the verifier how to check the signature, and who can change that field?',
    idea: 'The vulnerable verifier believes the header, and the JWT standard has a method name for a token without a signature: none.',
    outline: 'Decode the payload, change admin to true, and encode it again. Write a new header whose alg is none. Join the header, the payload and an empty signature with dots, so that the token ends in a dot.',
  },
  'jwt-key-confusion': {
    look: 'The vulnerable verifier holds one key, and the token’s header chooses the method. What happens if the header asks for HS256?',
    idea: 'HS256 checks a code made with a shared secret. The verifier uses the only key it has as that secret: the text of the public key. You have that text too.',
    outline: 'Change admin to true, and write a header whose alg is HS256. Compute HMAC-SHA256 over the encoded header, a dot and the encoded payload, with the exact text of the public key as the secret. Encode the result as base64url without the = signs, and add it as the third part.',
  },
} as const satisfies Readonly<Record<string, StudentHints>>;
