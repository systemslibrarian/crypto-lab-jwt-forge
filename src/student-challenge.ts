import { addNativeKitNotice } from './native-kit-notice';
import 'crypto-lab-hidden-bit/experiments/style.css';
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

import algNoneSolution from '../python/solutions/alg_none.py?raw';
import keyConfusionSolution from '../python/solutions/key_confusion.py?raw';
import algNoneStarter from '../python/starters/alg_none.py?raw';
import keyConfusionStarter from '../python/starters/key_confusion.py?raw';
import { HINTS } from './challenge-hints.ts';
import { INFO_LIMIT, createJwtForgeryChallenge } from './challenge/jwt-forgery.ts';

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = 'async function attack() { return ""; }';

const FORGERY_SUCCESS = 'Success is the share of fresh games you won. A game counts as won only when the vulnerable verifier accepts your token as an admin token for the same user, through the mistake this exercise names, and the hardened verifier refuses the same token. The result is about these two demo verifiers. It says nothing about a real JWT library.';

const READING = [
  { href: 'https://doi.org/10.17487/RFC8725', label: 'RFC 8725, section 2.1: both attacks, and section 3.1: the defence' },
];

export const algNone: StudentExercise<string> = {
  id: 'jwt-alg-none',
  label: 'Forge a token with no signature (alg: none)',
  description:
    'A token’s header names the method used to check it. One of the names means that there is no signature at all.',
  inputHint:
    'Return the whole token as one text string: header, payload and signature, joined by dots. A token always has three parts, even when one of them is empty.',
  apiHint:
    'def forge(oracle) -> str. Call oracle.info() with nothing between the parentheses. It returns a dictionary with "token", the genuine token of a normal user.',
  metric: { kind: 'forgery', explanation: FORGERY_SUCCESS },
  card: {
    construction:
      'The service signs its tokens with RS256, using a private RSA key that you never see. The vulnerable verifier reads the method from the token’s own header. The hardened verifier accepts RS256 and nothing else.',
    game:
      'You receive the signed token of a normal user, whose payload says "admin": false. Return a token for the same user that says "admin": true and that the vulnerable verifier accepts without checking a signature.',
    budget: `Reading the token is free, and you may do it up to ${INFO_LIMIT} times. You get one answer per game.`,
    predict:
      'Before you run anything, decide how often this can work against the vulnerable verifier: never, sometimes or always.',
    links: READING,
  },
  starter: UNUSED_JAVASCRIPT,
  python: {
    starter: algNoneStarter,
    apiHint:
      'def forge(oracle) -> str. Call oracle.info() with nothing between the parentheses. It returns a dictionary with "token", the genuine token of a normal user.',
  },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: algNoneSolution,
    title: 'Say "none" and leave the signature out',
    prediction: 'Every fresh game is won: 100% success.',
    explanation:
      'The program keeps the user’s claims, changes admin to true, writes a header that says alg is none, and leaves the signature part empty. The vulnerable verifier reads that header and skips the signature check. The hardened verifier refuses the token because none is not on its list. No key was needed at any point.',
  },
  hints: HINTS['jwt-alg-none'],
  createGame: () => createJwtForgeryChallenge('alg-none'),
};

export const keyConfusion: StudentExercise<string> = {
  id: 'jwt-key-confusion',
  label: 'Forge a signature with the public key (key confusion)',
  description:
    'RS256 uses two keys, one private and one public. HS256 uses a single shared secret. The vulnerable verifier can be made to mix them up.',
  inputHint:
    'Return the whole token as one text string: header, payload and signature, joined by dots. This time the signature part must contain a real HS256 value.',
  apiHint:
    'def forge(oracle) -> str. oracle.info() returns a dictionary with "token", the genuine token of a normal user, and "public_key_pem", the service’s public key as text.',
  metric: { kind: 'forgery', explanation: FORGERY_SUCCESS },
  card: {
    construction:
      'The service signs with RS256 and publishes its public key so that anyone can check a token. That public key is the only key the verifiers hold. The vulnerable verifier reads the method from the token’s own header. The hardened verifier accepts RS256 and nothing else.',
    game:
      'You receive the signed token of a normal user and the service’s public key. Return a token for the same user that says "admin": true and carries an HS256 signature that the vulnerable verifier accepts.',
    budget: `Reading the token and the public key is free, and you may do it up to ${INFO_LIMIT} times. You get one answer per game.`,
    predict:
      'Before you run anything, decide whether knowing only a public key can be enough to sign a token for this service.',
    notes: ['Use the public key exactly as you receive it, with its first line, its last line and every line break.'],
    links: READING,
  },
  starter: UNUSED_JAVASCRIPT,
  python: {
    starter: keyConfusionStarter,
    apiHint:
      'def forge(oracle) -> str. oracle.info() returns a dictionary with "token", the genuine token of a normal user, and "public_key_pem", the service’s public key as text.',
  },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: keyConfusionSolution,
    title: 'Use the public key as the HS256 secret',
    prediction: 'Every fresh game is won: 100% success.',
    explanation:
      'HS256 checks a code made with a shared secret. When a token asks for HS256, the vulnerable verifier uses the only key it holds as that secret, and that key is public. Your program can read it too, so it makes the same code. The RSA signature was never broken. The hardened verifier refuses the token because HS256 is not on its list.',
  },
  hints: HINTS['jwt-key-confusion'],
  createGame: () => createJwtForgeryChallenge('key-confusion'),
};

export function mountJwtForgeChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  return mountStudentWorkspace(panel, {
    exercises: [algNone, keyConfusion],
    kind: 'Forge',
    level: 'Intermediate',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Turn a normal user’s token into an admin token that the vulnerable verifier accepts.',
    intro:
      'The launchers above run two forgeries for you. Now you write them yourself in Python and measure how often they work. Your program receives one user’s signed token and returns a changed one. The vulnerable verifier can be fooled because it lets the token choose how the token is checked, and the hardened verifier refuses the same token because the service makes that choice.',
    rules:
      'Every game creates a new RSA key and a new user who is not an admin. You win a game when the vulnerable verifier accepts your token through the mistake named in the exercise, the token still belongs to the same user and says that admin is true, and the hardened verifier refuses it. An exception, a wrong return type or a timeout stops the run as an error. It is never counted as a win.',
    runtimeHint:
      'Every game starts your program again from the beginning, with a new key and a new user. Your Python runs inside this page, in a separate worker. A program that needs more than 4 seconds is stopped, and the next run starts clean.',
    traceHint:
      'This shows what your program received and what the verifiers decided about your token. The service’s private key is never shown to your program.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Write down how often you think each forgery will work.',
        'Run the starter without changing it. The vulnerable verifier accepts the token, but you do not win. Explain why.',
        'Change admin to true and keep the old signature. Explain why both verifiers refuse this token.',
        'Write both forgeries and compare your measured success with your prediction.',
        'A genuine signature is not enough. In the token panel above, open “decoded” and press “Reset”. Add "aud": "catalog" to the payload and press “Re-sign with the demo key”. Then verify the token with the hardened demo verifier. If the result says that the token expired, put a larger number after "exp" and sign it again. Explain why it is accepted here, and which check a renewals service must add to refuse a token that was made for the catalog.',
        'Name the one decision that the vulnerable verifier leaves to the token and the hardened verifier keeps for the service.',
      ],
      handIn: 'Hand in your two programs, the exported results and one sentence that answers the last step.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: { href: 'jwt-forge-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'jwt-forge-challenge.json',
    onMount: (mounted) => { addNativeKitNotice(mounted); },
  });
}
