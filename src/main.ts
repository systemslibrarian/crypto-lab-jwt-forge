import './ui/styles.css';
import { mountApp } from './ui/app.ts';
import { mountJwtForgeChallenge } from './student-challenge.ts';

const app = document.getElementById('app');
if (app) {
  void mountApp(app);
}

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
