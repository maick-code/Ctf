# Congo mempool CTF — outils de résolution

`solve.py` remet d’abord les 100 transactions dans l’ordre, puis permet d’essayer le déchiffrement AES-256-CTR avec une clé, une phrase de passe ou une wordlist.

## Installation

```bash
python -m pip install -r requirements.txt
```

## Vérifier/reconstruire la chaîne

```bash
python solve.py --file "mempool (1).json" --show-order
```

L’ordre est reconstruit à partir de `SHA256("congo-mempool-genesis")`, puis en recalculant le hash de chaque transaction avec le JSON trié par clés.

## Déchiffrer

Tester rapidement les dérivations PBKDF2 courantes construites uniquement à partir des champs publics :

```bash
python solve.py --probe-public
```

Avec une clé AES de 32 octets (64 caractères hexadécimaux) :

Remplacez l’exemple ci-dessous par votre clé hexadécimale de 64 caractères :

```bash
python solve.py --key 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef --dump
```

Avec une phrase de passe et PBKDF2-HMAC-SHA256 :

```bash
python solve.py --passphrase 'mot-de-passe' --kdf pbkdf2-sha256 --iterations 3 --salt-field prev_hash --scope per-tx --dump
```

Avec une wordlist locale :

```bash
python solve.py --wordlist /chemin/vers/wordlist.txt --kdf pbkdf2-sha256 --iterations 3 --salt-field prev_hash --scope per-tx
```

`--scope both` (valeur par défaut) essaie une clé commune puis une clé dérivée par transaction. `--password-field nonce` permet aussi de dériver le mot de passe d’un champ public. `--salt-field` accepte `prev_hash`, `nonce`, `iv` ou `gas_price`. `--field-encoding auto` interprète les champs hexadécimaux comme des octets et `gas_price` comme du texte décimal ; les options `hex`, `ascii`, `decimal`, `be` et `le` permettent d’essayer d’autres encodages. `--kdf all` essaie PBKDF2-HMAC-SHA256, SHA1 et SHA512. Le texte déchiffré peut être enregistré avec `--out plaintext.bin`.

## Limite importante

Le fichier donne l’algorithme AES, les IV et `kdf_iterations`, mais pas de clé, de phrase de passe ni de définition certaine du KDF/salt. La valeur `kdf_iterations: 3` ne suffit pas à récupérer une clé AES-256 arbitraire. Si la recherche avec votre wordlist ne trouve rien, il faudra une indication sur la phrase de passe ou sur la dérivation exacte de la clé. Le script signale cette situation au lieu d’inventer un flag.
