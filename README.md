# Fastest Log Secret Redactor: Mask PII & Keys

![make.fun bounty](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f.svg)
![rank](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/jepijepi44-star/log-secret-redactor-node/rank.svg)
![reward](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/jepijepi44-star/log-secret-redactor-node/reward.svg)

Entry for the make.fun bounty
[Fastest Log Secret Redactor: Mask PII & Keys](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f).

`main.ts` (Node.js 22, standard library only) reads the log from the
only file in `/input/` and writes the sanitized log to the matching
file in `/output/`, byte for byte apart from the replacements, applied
in the brief's order: API keys `/(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g`
become `[KEY]`, then email addresses
`/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g` become `[EMAIL]`,
then 16-digit card sequences `/\b(?:\d{4}[- ]?){3}\d{4}\b/g` become
`[CARD]`.

## Approach

The input is handled as a latin1 string, so each byte is one character:
every character the patterns name is ASCII and a match never contains
a non-ASCII character, so multi-byte UTF-8 text, CR LF line ends and a
missing final line end all pass through untouched, and writing back as
latin1 reproduces every other byte exactly.

The key and email passes are hand-written scanners that hop between
the rare anchor characters (`k_`, which every key prefix contains,
and `@`) with `indexOf` instead of trying a regex at every position —
the email regex rescans every word in the log, which is where nearly
all of the naive three-replace version's time goes. Each scanner
reproduces its regex's leftmost, greedy, non-overlapping matches
exactly, including keys starting inside a word, an email domain
backtracking to the rightmost usable dot, and matches left behind by
an earlier pass taking part in the later ones. The card pass keeps
the regex but spells `\d{4}` out as `\d\d\d\d`, which the engine runs
several times faster than the counted repetition. Output is built by
concatenation, so the large untouched stretches stay shared slices
until the final write.

## License

MIT — see [LICENSE](LICENSE).
