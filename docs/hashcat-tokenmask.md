# Token Mask Attack (-a 13)

The token mask attack is a mask attack whose custom charsets are sets of *strings* rather than
sets of *bytes*. A built-in charset such as `?l` is still the 26 lowercase letters, one byte each,
but the custom charsets `?1` through `?8` can each use a file with one token per line. Thus `?1?1`
over a file holding the single line `test` spells the candidate `testtest`.

This is what lets one mask position carry a multibyte character, a whole word, a syllable, or any
other string a byte charset cannot hold. It reaches foreign-language characters and other arbitrary
constructions that a normal mask cannot.

## Basic usage

```
./hashcat -a 13 -m 0 hashes.txt ?1?1 -1 tokens.txt
```

The mask uses the same syntax as a normal mask: `?l ?u ?d ?s ?a ?b ?h ?H` are the built-ins, `?1`
through `?8` are the custom charsets, `??` is a literal question mark, and every other byte is a
literal. The custom charsets are given with `-1` through `-8` exactly as a brute-force attack gives
them, or with the feed's own `c1=` through `c8=` settings.

`-a 13` is a front-end alias. It runs the `tokenmask` feed under the generic attack mode, so the two
commands below are the same attack:

```
./hashcat -a 13 -m 0 hashes.txt ?1?1 -1 tokens.txt
./hashcat -a 8  -m 0 hashes.txt tokenmask ?1?1 -1 tokens.txt
```

## --increment

`--increment` runs a mask at every length rather than only its own, where a length is a number of
token positions, not a number of bytes, because a token mask's positions are not one byte each. So
`?1?1?1` under `--increment` runs `?1`, then `?1?1`, then `?1?1?1`. `--increment-min` and
`--increment-max` bound the position count:

```
./hashcat -a 13 -m 0 hashes.txt ?1?1?1?1 -1 tokens.txt --increment --increment-min 2 --increment-max 3
```

`--increment-inverse` shortens from the left rather than the right, so a length of k keeps the last k
positions of the mask instead of the first k, the same as it does for `-a 3`.

Give one mask on the command line per run. Multiple masks and mask files are not supported.

## --debug-mode

With `--debug-mode` and no rules, the feed writes the tokens used to make each cracked candidate,
separated by a space to show their boundaries. For example, a crack of `testab` from `?1?1` writes
`test ab`. With rules, `--debug-mode` writes the rule as usual.

## Custom charsets

A custom charset value is read as a file when a file of that name exists, and its lines are the
tokens. A blank line is not a token. Otherwise the value is an inline charset read the same way a
normal mask reads one: `?l` through `?H` and `?1` through `?8` expand, `??` is a literal question
mark, and every other run is treated as bytes. A `?N` inside an inline charset pulls in that
charset's tokens, so an inline set can name a file's multibyte tokens as well as its own bytes.

```
-1 words.txt           a file: every line is one token
-1 ?d?s                inline: the digits and the symbols, one byte each
-1 abc                 inline: the three bytes a, b and c
```

## Prebuilt token sets

The `tokensets/` folder ships ready-made token files. Each line contains one token as UTF-8 bytes,
so a file can be used directly as a custom charset. The files group multibyte characters outside
plain ASCII by language or script, with a separate emoji file:

- `emoji.tokenset` - every fully-qualified emoji.
- `cyrillic.tokenset`, `greek.tokenset`, `hebrew.tokenset`, `arabic.tokenset` - those alphabets.
- `hiragana.tokenset`, `katakana.tokenset` - the Japanese kana.
- `french.tokenset`, `german.tokenset`, `spanish.tokenset`, `portuguese.tokenset`, `italian.tokenset`,
  `polish.tokenset`, `czech.tokenset`, `turkish.tokenset`, `swedish.tokenset`, `danish-norwegian.tokenset`,
  `icelandic.tokenset`, `romanian.tokenset`, `hungarian.tokenset` - the accented letters each language
  adds beyond A-Z.

A script file is used on its own:

```
./hashcat -a 13 -m 0 hashes.txt ?1?1?1 -1 tokensets/cyrillic.tokenset
```

A Latin language file holds only the accented letters. To form the language's full alphabet, combine
those letters with `?l` and `?u` in another custom charset:

```
./hashcat -a 13 -m 0 hashes.txt ?2?2?2?2 -1 tokensets/french.tokenset -2 ?l?u?1
```

If tokens may contain a newline, carriage return or null byte, store them in hexadecimal and add
`--hex-charset` to the run. The shipped sets do not need it: a multibyte UTF-8 character never
contains those bytes.

## Settings

A setting is written `key=value` among the arguments. Settings are part of the attack: they are
recorded in the restore file and hashed into the brain, so two runs that differ only in a setting are
two attacks.

| Setting | Default | Meaning |
|---|---|---|
| `pw-min` | the hash mode's own minimum | shortest candidate to keep |
| `pw-max` | the hash mode's own maximum | longest candidate to keep |
| `c1` .. `c8` | the `-1` .. `-8` option | token charset for `?1` .. `?8`, a file or an inline set |

## Candidate length

Unlike a normal mask candidate, a token mask candidate does not have a fixed length: two tokens in
the same position can differ in length. A candidate whose length falls outside the hash mode's
`pw_min` and `pw_max` is skipped, so the mask's position in the keyspace stays the same on every run
and `--skip`, `--limit` and `--restore` keep working.

A single token can be up to 256 bytes, the maximum candidate length. Several tokens can exceed that
limit when combined. If even the shortest candidate exceeds it, the mask is refused when read rather
than silently skipping every candidate it makes.

## --hex-charset

With `--hex-charset`, a token is given in hexadecimal, two hex digits to a byte, the same format the
option has everywhere else. A file line is one hex string and decodes to one token. This allows a
token to contain bytes that cannot appear directly in a line, including a newline or null byte. An
inline charset's literal bytes are read as hex pairs the same way.

```
./hashcat -a 13 -m 0 hashes.txt ?1 -1 hextokens.txt --hex-charset
```

## Rules

Rules apply to the candidates a token mask makes, the same as they do to a wordlist:

```
./hashcat -a 13 -m 0 hashes.txt ?1?1 -1 tokens.txt -r rules/best64.rule
```

## The two engines

On a fast hash the feed amplifies on the card through the PCFG device engine, the same infrastructure
the PCFG and table attacks use, so no candidate crosses the PCIe bus and the card is not starved. The
mask's trailing positions are walked in the kernel, and only the leading ones are produced on the
host. A token mask thus runs within a small factor of a brute-force mask of the same size, orders of
magnitude faster than generating every candidate on the host.

The host engine runs instead for `--stdout`, a rules pass, `--slow-candidates`, a slow hash mode, a
hash mode with no device-engine kernel, or a mask whose candidates are longer than the device's
candidate buffer (around 127 bytes) or could fall partly outside the `pw-min` to `pw-max` band. The
startup line reports which engine was selected.

The candidate set and order are the same on both engines. What differs is what each position counts:

- On the host engine, one position is one candidate, so `--keyspace`, `--skip`, `--limit` and the
  restore point count candidates.
- On the device engine, one position is one base word, the leading tokens the card expands into many
  candidates, so those four count base words instead. For `x?1?d` over six tokens, `--keyspace` reports
  1, the single base word that expands into 60 candidates.

The progress line counts candidates on either engine, and `--total-candidates` reports the exact
candidate count either way.

## Notes

- Candidate order is a plain odometer: the rightmost position runs fastest, each position a digit
  over its own token count, exactly as a byte mask counts. The candidate at position N can be
  calculated directly from N, so a seek is exact and a restore is reliable.
- The candidate count is the product of the per-position token counts, counted in 128 bits, so a mask
  over several large token files is counted exactly. A count past 2^128 is reported as unknown rather
  than miscounted.
- A charset is read once and shared by every position that names it.
