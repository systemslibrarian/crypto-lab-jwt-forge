# crypto-lab-jwt-forge

## What It Is

JWT Forge is a browser playground for **JWS signature verification**. It uses WebCrypto
for **HMAC-SHA256 (HS256)**, **RSASSA-PKCS1-v1_5 (RS256)** and **ECDSA P-256 (ES256)**.
It also illustrates unsecured JWS, whose **`none`** algorithm identifier means there
is no signature or MAC to verify. See [RFC 7515 Appendix A.5](https://www.rfc-editor.org/rfc/rfc7515.html#appendix-A.5)
and [RFC 7519 §6](https://www.rfc-editor.org/rfc/rfc7519.html#section-6). A verified signature
authenticates the token under the selected verification key. Its contents stay
readable by anyone. The security model is mixed: HS256 is symmetric (one shared secret),
while RS256 and ES256 are asymmetric (a private key signs, a public key verifies). This workbench uses one verification key selected in the policy controls. [RFC 7515 §4.1.4](https://www.rfc-editor.org/rfc/rfc7515.html#section-4.1.4) describes `kid` as a hint that applications may use among configured candidate keys. The application establishes the key’s binding to a trusted issuer separately. The workbench uses locally configured keys and ignores token-supplied key URLs (`jku` and `x5u`). [RFC 8725 §3.10](https://www.rfc-editor.org/rfc/rfc8725.html#section-3.10) gives deployed applications guidance for untrusted key-location hints. The demo
exists to make two classic structural verification bugs — `alg:none` and HS/RS key
confusion — concrete, by running the same forged token against a *hardened demo* verifier and a
deliberately *vulnerable* one. In the **Challenge**, students write both forgeries themselves
in Python and measure how often they work.

> **Scope.** Not production crypto — a teaching demo. The signature operations are real, but the lab deliberately includes vulnerable verification paths and does not implement a complete authentication or authorization system. Use invented data and a maintained, reviewed JWT library for deployments.

The raw view shows the complete input being inspected, even when its segment count is invalid. The decoded view requires the three compact segments and a JSON object for each of the header and payload. An empty third segment alone does not declare an unsecured JWS. Read the header algorithm and the verification trace together.

## When to Use It

- **Stateless service-to-service auth** — a resource server can check a signature without a session lookup. Its application profile must also bind the verification key to a trusted issuer and check the intended audience and token type. See [RFC 8725 §§3.8–3.12](https://www.rfc-editor.org/rfc/rfc8725.html#section-3.8).
- **Asymmetric signing (RS256 / ES256) when verifiers do not need to mint tokens** —
  the issuer keeps the private signing key. Verifiers use the public key to check signatures
  without acquiring signing authority.
- **Symmetric signing (HS256) inside a single trust domain** — every holder of the shared
  HMAC key can create and verify MACs. Treat each holder as capable of minting a token
  that passes the MAC check. See [RFC 7518 §3.2](https://www.rfc-editor.org/rfc/rfc7518.html#section-3.2).
- **Signature size** — ES256 uses 64 signature bytes in JWS. RS256 with a 2048-bit key uses 256 bytes. Performance depends on the implementation, operation and hardware.
- **Confidentiality and verification policy** — use an encryption format such as JWE to keep
  claims confidential. For ordinary authentication, disable unsecured JWS (`none`). The
  application defines the permitted algorithms and checks the token's header against that policy.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-jwt-forge](https://systemslibrarian.github.io/crypto-lab-jwt-forge/)**

Decode and inspect a token, mutate its header and claims, swap its algorithm, and launch
three scripted attacks (`alg:none`, RS/HS key confusion, and a silent-tamper control). A
**verifier-policy** panel lets you set the accepted-algorithm allowlist, choose which key the
verifier holds, and flip between a **Hardened demo** and a **Vulnerable** verifier — with a
side-by-side comparison, a step-by-step decision trace, a guided tour, and shareable scenario
links. The default verifier checks the signature policy and present time claims. It does
not encrypt or decrypt anything. Demo keys are generated in your browser for the session.
The result and copied summary show the clock value captured for that check. Run verification
again to check the token against the current clock. If the browser cannot complete a check,
the result panel explains how to retry and clears any previous verdict.
A copied link for a pasted or re-signed token contains the complete token, including
readable claims. Share only invented data. The signing key stays in its original session,
so the recipient's verifier will generally reject that token's signature.

The verifier accepts compact JWS with three dot-separated segments and an inline
base64url-encoded UTF-8 JSON payload. JWS JSON serialization, detached payloads, and
the unencoded payload option are outside this lab. The lab rejects any `crit` header
and explicit `b64` header, including when an unsupported encoding is declared without
`crit`. [RFC 7797 §§3 and 6](https://www.rfc-editor.org/rfc/rfc7797.html#section-3)
define `b64`, and [§7](https://www.rfc-editor.org/rfc/rfc7797.html#section-7) prohibits
unencoded payloads in JWTs. [RFC 7515 §4.1.11](https://www.rfc-editor.org/rfc/rfc7515.html#section-4.1.11)
requires a verifier to understand and process every extension listed there. Re-sign requires a JSON object for
both the header and the claims, and an algorithm with a classroom signing key. Header
parameters and claim names
must be unique. The lab uses JavaScript's `JSON.parse`, which retains the last value
for a repeated name rather than rejecting it. See [RFC 7515 §4](https://www.rfc-editor.org/rfc/rfc7515.html#section-4)
and [RFC 7519 §4](https://www.rfc-editor.org/rfc/rfc7519.html#section-4).

**JOSE status (November 6, 2026):** The IESG [approved draft-ietf-jose-deprecate-none-rsa15](https://datatracker.ietf.org/doc/draft-ietf-jose-deprecate-none-rsa15/), which is awaiting RFC publication. [Draft-08 §5](https://datatracker.ietf.org/doc/html/draft-ietf-jose-deprecate-none-rsa15-08#section-5) calls for JWS `none` to be disabled by default; any necessary exception must be limited to specific objects or operations, not a global setting. The `none` checkbox here is a teaching control and cannot express such a scoped exception. The draft also addresses JWE `RSA1_5` encryption, which this JWS-only lab does not implement; it does not deprecate RS256 signatures. The forged-token exercise remains intentionally available.

## Challenge: Write the Forgeries in Python

The [Challenge panel](https://systemslibrarian.github.io/crypto-lab-jwt-forge/#challenge) lets
students write and run Python in the page. It has two exercises, both at the lab’s Intermediate level.

| Exercise | What the program receives | What it must return |
| --- | --- | --- |
| No signature (`alg: none`) | the signed token of a normal user | an admin token that needs no signature |
| Key confusion | the same kind of token and the service's public key | an admin token signed with HS256, using the public key as the secret |

Every game makes a new RSA key and a new user who is not an admin. A game is won only when
all of these are true:

1. The vulnerable verifier accepts the token through the mistake named in the exercise.
2. The token still belongs to the same user.
3. The token says `"admin": true`.
4. The hardened verifier refuses the same token.

The page counts wins over 10 to 20 fresh games and shows the success rate with a 95%
interval. The two worked solutions win every game. The starters win none, and neither does a
token whose payload was changed while the old signature was kept. An exception, a wrong return
type or a timeout stops the run as an error and is never counted as a win. The result is about
the two verifiers in this lab, not about a real JWT library.

The verifiers are the same ones the exhibits use, in `src/jwt/`. The rules of the game are in
`src/challenge/jwt-forgery.ts`. Python runs in the browser with Pyodide, which is served from
this site and is loaded only after the first run.

**Python kit.** The panel links to `jwt-forge-python-kit.zip`, which plays the same games on
your own computer. It needs Python 3.10 or newer and nothing else. Its source is in
[`python/`](python/), with its own [README](python/README.md).

Run only your own or trusted Python files. The native runner executes the selected file with your
local account’s permissions, including access to files and the network available to that account.

## What Can Go Wrong

- Trusting the token's own `alg` header lets an attacker set `alg:none` and strip the signature entirely.
- HS/RS key confusion: a verifier that handles all algorithms in one path can be tricked into verifying an HS256 token using the RSA *public* key as the HMAC secret, letting anyone forge tokens.
- Treating a signed JWT as confidential — JWS signs but does not encrypt, so the base64url payload is readable by anyone who holds the token.
- A valid signature is not authorization — skipping expiry, audience, or issuer claim checks lets stale or misdirected tokens through. This demo checks present `exp`/`nbf`/`iat` values as finite NumericDate numbers (fractional seconds permitted), requires `now < exp` and `now >= nbf` with zero leeway, and reports signature and claim validity separately. The lab permits `exp` and `nbf` to be absent and applies no token-age policy to `iat`. For example, a renewals service must reject a catalog-only token under its audience policy even if the signature is valid. The demo leaves that audience check to the relying service.

  For a protocol-specific example, Hosseyni, Küsters, and Würtele's
  [*Audience Injection Attacks*](https://doi.org/10.1109/SP63933.2026.00116)
  ([author copy, §§3 and 5](https://publ.sec.uni-stuttgart.de/hosseynikuesterswuertele-iacr-2025-629.pdf#page=8))
  studies signed client assertions in OAuth and OpenID Connect profiles. A genuine
  client signature can pass even when the receiving authorization server is not
  the one the client intended. The authors discuss using the authorization
  server's issuer identifier as the assertion audience in affected profiles.
  This lab does not model those profiles or validate their audiences.
- An HS256 secret with low entropy is vulnerable to offline guessing even when token verification works correctly. Use a securely generated key of at least 256 bits. Every party given the shared key can create MACs that the other holders accept, so keep the key within the intended trust domain. See [RFC 8725 §3.5](https://www.rfc-editor.org/rfc/rfc8725.html#section-3.5) and [RFC 7518 §3.2](https://www.rfc-editor.org/rfc/rfc7518.html#section-3.2).

## Real-World Usage

- **OAuth access tokens** are presented to resource servers. An OAuth deployment can
  issue JWT access tokens using a profile such as [RFC 9068 §4](https://www.rfc-editor.org/rfc/rfc9068.html#section-4).
- **OpenID Connect ID tokens** convey authentication claims to the client for which
  they were issued. The client validates that token for its own use under [OpenID Connect Core §2 and §3.1.3.7](https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation).
- An application that uses a signed JWT for session state needs its own token profile
  and rules for acceptance, lifetime and replay.
- Asymmetric signing (RS256/ES256) where one identity provider mints tokens and many resource servers verify them with the public key.
- The `alg:none` and key-confusion bugs are a real, repeatedly rediscovered class of vulnerability in JWT libraries and deployments.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-jwt-forge
cd crypto-lab-jwt-forge
npm install
npm run dev
```

## Build & Verify

```bash
npm test                          # unit tests and the Python kit tests
npm run build                     # type check and production build
npm run test:e2e                  # browser and accessibility tests on that build
npm run test:challenge-mutations  # proves that the Challenge tests notice a broken rule
```

- **115 unit tests**, 8 of them for the Challenge. They include the published examples in
  RFC 7515 appendices A.2 and A.5.
- **17 tests for the Python kit**, which has its own separate Python version of both verifiers.
- **71 browser tests**. They run real Python in the page, and they check the panel after
  a finished run and after an error for accessibility problems.
- **18 deliberate mistakes** in the rules of the Challenge, applied one at a time. Each one
  changes the production build and makes a named test fail. The measured hashes are in
  `mutation-evidence-challenge.json`.

`python/fixtures/jwt-forgery.json` holds the tokens that the page and the kit must both judge
in the same way. They were made with the OpenSSL command line, not with this lab's code.

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **JWS specification.** M. Jones, J. Bradley, N. Sakimura. JSON Web Signature (JWS). RFC 7515, 2015. [doi:10.17487/RFC7515](https://doi.org/10.17487/RFC7515). The signed-message format and verification specification.
- **JWT specification.** M. Jones, J. Bradley, N. Sakimura. JSON Web Token (JWT). RFC 7519, 2015. [doi:10.17487/RFC7519](https://doi.org/10.17487/RFC7519). The token claims and encoding specification.
- **JWA algorithm identifiers.** M. Jones. JSON Web Algorithms (JWA). RFC 7518, 2015. [doi:10.17487/RFC7518](https://doi.org/10.17487/RFC7518). Registers the algorithm identifiers that a JWS header can name, among them HS256, RS256, ES256 and none: the values that both of this lab’s verifiers read from the alg header.
- **Original HMAC paper.** Mihir Bellare, Ran Canetti, Hugo Krawczyk. Keying Hash Functions for Message Authentication. Advances in Cryptology — CRYPTO ’96, LNCS 1109, Springer, 1996, pp. 1-15. [doi:10.1007/3-540-68697-5_1](https://doi.org/10.1007/3-540-68697-5_1). The paper that introduced HMAC, the keyed-hash message authentication code that HS256 computes with SHA-256. A MAC proves something only while its key stays secret; the key-confusion exhibit and the second Challenge exercise make a verifier use the public RSA key as that key.
- **JWT implementation guidance.** Y. Sheffer, D. Hardt, M. Jones. JSON Web Token Best Current Practices. RFC 8725, 2020. [doi:10.17487/RFC8725](https://doi.org/10.17487/RFC8725). The published best current practices for JWT implementations.
- **Cryptographic flaws in JWT applications.** Bowen Xu, Shijie Jia, Jingqiang Lin, Fangyu Zheng, Yuan Ma, Limin Liu, Xiaozhuo Gu, Li Song. JWTKey: Automatic Cryptographic Vulnerability Detection in JWT Applications. Computer Security – ESORICS 2023, LNCS, Springer, 2024, pp. 263-282. [doi:10.1007/978-3-031-51479-1_14](https://doi.org/10.1007/978-3-031-51479-1_14). Presents JWTKey, a tool that uses static analysis to detect cryptographic vulnerabilities in applications that use JWTs. Where this lab shows two verifier mistakes by hand, the paper searches JWT applications for cryptographic mistakes automatically.
- **Audience injection attacks.** Pedram Hosseyni, Ralf Küsters, Tim Würtele. Audience Injection Attacks: A New Class of Attacks on Web-Based Authorization and Authentication Standards. 2026 IEEE Symposium on Security and Privacy (SP), IEEE, 2026, pp. 4054-4071. [doi:10.1109/SP63933.2026.00116](https://doi.org/10.1109/SP63933.2026.00116). Introduces audience injection attacks on OAuth 2.0, OpenID Connect, FAPI and related standards: when signature-based client authentication is used with two or more server endpoints, the way it handles audiences lets an attacker impersonate users. A research example of this lab’s warning that a valid signature is not authorization, which the audience example in the Verifier policy panel and the README make.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [ECDSA Forge](https://systemslibrarian.github.io/crypto-lab-ecdsa-forge/)
- [RSA Forge](https://systemslibrarian.github.io/crypto-lab-rsa-forge/)
- [Ed25519 Forge](https://systemslibrarian.github.io/crypto-lab-ed25519-forge/)
- [Timing Oracle](https://systemslibrarian.github.io/crypto-lab-timing-oracle/)
- [Padding Oracle](https://systemslibrarian.github.io/crypto-lab-padding-oracle/)

<!-- END GENERATED RELATED DEMOS -->

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
