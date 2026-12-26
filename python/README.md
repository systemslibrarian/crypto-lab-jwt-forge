# JWT Forge Python kit

This kit plays the same games as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-jwt-forge/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

Run only your own or trusted Python files. The native runner executes the selected file with your
local account’s permissions, including access to files and the network available to that account.

## Start here

1. Open `starters/alg_none.py` and read it. It already splits a token into its parts for you.
2. Run it. It returns your own token, so it wins no games yet.

   ```sh
   python3 run_game.py starters/alg_none.py
   ```

3. Change the program until it wins. Then do the same with `starters/key_confusion.py`.

On Windows, type `py` instead of `python3`.

## The two exercises

| File | Your program receives | It must return |
| --- | --- | --- |
| `alg_none.py` | `oracle.info()["token"]` | an admin token that needs no signature |
| `key_confusion.py` | the token and `oracle.info()["public_key_pem"]` | an admin token signed with HS256 |

Every game makes a new key and a new user who is not an admin. You win when the vulnerable verifier
accepts your token as an admin token for the same user, through the mistake named in the
exercise, and the hardened verifier refuses it. You may call `oracle.info()` up to 8 times per
game, and you return one token as text.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

Your program runs in a separate Python process. The runner keeps the game state and exposes the
oracle methods through the classroom interface. The file you select still runs with your local
account’s permissions, including its access to files and the network. Run only your own or
trusted Python files.

Your program may use 4 seconds for each game. An error, a broken rule or more time than that ends
the whole run. Stopped games are excluded from the win and loss counts.

## What is in the kit

- `starters/`: programs for you to finish.
- `solutions/`: one worked answer for each exercise. Try it yourself first.
- `oracle.py`: the login service, the two verifiers and the rules of the game.
- `run_game.py`: plays the games and counts the wins.
- `labkit/`: the RSA code, small helper functions and the code that runs your program in its own
  process. You do not need to read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

The verifiers here are small teaching programs. Real services should use a maintained and
reviewed JWT library, and tell it which algorithm to accept.
