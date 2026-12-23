import './ui/styles.css';
import { mountApp } from './ui/app.ts';
import { mountJwtForgeChallenge } from './student-challenge.ts';

const app = document.getElementById('app');
const drawn = app ? mountApp(app) : Promise.resolve();

const challenge = document.getElementById('challenge');
if (challenge) {
  mountJwtForgeChallenge(challenge);

  // Earlier Challenge links in the Crypto Lab catalog used these two names.
  const openOldLinks = (): void => {
    if (location.hash !== '#student-adversary' && location.hash !== '#attack-challenge') return;
    history.replaceState(null, '', `${location.pathname}${location.search}#challenge`);
    challenge.scrollIntoView({ block: 'start' });
  };
  openOldLinks();
  window.addEventListener('hashchange', openOldLinks);
}

// The exhibit strip: a link to every exhibit and the Challenge. The panels fill in only after the session keys
// exist, which moves everything below them, so a link such as #policy-panel that opened the page is followed again
// once they are drawn. The link of the part being read is marked aria-current.
const stripLinks = [...document.querySelectorAll<HTMLAnchorElement>('nav.exhibit-strip a.exhibit-strip-item')];
const stripTargets = stripLinks.map((link) => document.getElementById(link.hash.slice(1)));
void drawn.then(() => {
  const linked = stripTargets.find((target) => target && `#${target.id}` === location.hash);
  linked?.scrollIntoView({ block: 'start' });
});
const markCurrent = (): void => {
  // A part is current from the moment its top reaches the line just under the sticky top bar. Above the first
  // exhibit, where the strip itself is in view, no part is marked.
  let current = -1;
  stripTargets.forEach((target, i) => {
    if (target && target.getBoundingClientRect().top <= 100) current = i;
  });
  stripLinks.forEach((link, i) => {
    if (i === current) link.setAttribute('aria-current', 'true');
    else link.removeAttribute('aria-current');
  });
};
markCurrent();
window.addEventListener('scroll', markCurrent, { passive: true });
