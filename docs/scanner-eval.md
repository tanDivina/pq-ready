# Scanner evaluation

Two separate things are measured here: how the scanner does on real open-source code, and a regression
check on harbor-pay, a demo repo we wrote ourselves. Only the first says anything about accuracy.

## Real open-source code (Dec 21 2026, rules 2026.12.21)

**The scanner still misses about half of the crypto in real code.** On projects that were not used to
tune the rules it found 146 of 281 labelled uses (52%). What it reports is usually right: 163 of 166
scored findings were correct.

### Step 1: first test, then tuning

The old rules (2026.12.10) were first run on a labelled set of real open-source code:

| Part | Uses found | Scored findings correct |
|---|---|---|
| JavaScript and Python | 39 of 149 | 44 of 54 |
| Go, Java, Ruby, PHP and config | 46 of 61 | 46 of 70 |
| PEM keys and certificates | 39 of 39 | 40 of 44 |

The rules were then changed to fix the misses and false alarms in this set. Scores of the new rules on
the same set are therefore not evidence of accuracy, and we do not quote them.

### Step 2: separate held-out set

23 other projects, 281 labelled uses. The labels were frozen before any scanner run on them, and the
set was not used to tune the rules. Both rule versions were scored against the same labels.

| Metric | Old rules (2026.12.10) | New rules (2026.12.21) |
|---|---|---|
| Uses found, all | 110 of 281 (39%) | 146 of 281 (52%) |
| JavaScript and Python | 65 of 141 | 84 of 141 |
| Go, Java, Ruby, PHP and config | 45 of 140 | 62 of 140 |
| Actual calls | 88 of 188 | 111 of 188 |
| Lists of algorithm names | 1 of 69 | 14 of 69 |
| Key material | 21 of 24 | 21 of 24 |
| Scored findings correct | 114 of 121 (94.2%) | 163 of 166 (98.2%) |
| Ambiguous findings, left out of the row above | 14 | 18 |
| Correct if every ambiguous finding counts as wrong | 84.4% | 88.6% |

### Limits of this test

- An AI agent made the labels. There was no independent second labeller.
- The projects were picked because they use crypto. How often the scanner raises a false alarm on an
  ordinary repo is not measured.
- One of the 23 packages had been scanned earlier by an author of the rules, to look for noise. Without
  it, the counts are 101 of 266 before and 135 of 266 after.
- 281 uses in 23 projects is a small sample. Results on your code can be better or worse.
- The project names and the list of misses are kept private, so the set stays usable for later
  versions. This also means that outsiders cannot reproduce these numbers.

### One public repo you can check: atlassian-connect-express

At commit `5ca91b2`:

| Rules | Findings | Score |
|---|---|---|
| 2026.12.10 (shown in the demo video) | 7 | 84/100 |
| 2026.12.21 | 9 | 82/100 |

The two new findings are an MD5 import in `lib/internal/oauth2.js` line 4 (medium) and an RS256 test
key in `test/forge-end-to-end_helper.js` line 65 (low). The code did not change, only the rules did.

### Demo repo and tests

harbor-pay gives the same result with both versions: 41 findings, 40 of 40 required rows, score
32/100, and the pull request takes the score of its changed files from 93 to 68. The test suite now has 316 passing tests.

# Demo repo (harbor-pay)

Measured Dec 10 2026 against the answer key in `demo-repo/EXPECTED.md`. Rechecked Dec 21 2026 with rules
2026.12.21: same results.
Reproduce with:

```sh
cd app
node scripts/eval-demo.js --verbose
```

`app/test/demo-eval.test.js` runs the same script inside `npm test`, so a rule change that
drops recall, flags a trap or breaks the PR diff fails the suite.

## Read this first

harbor-pay was written by a teammate who knew the scanner existed, and the six rules added after
the first run (table below) were written for misses in this repo. These numbers are a regression
gate, not evidence that the scanner generalises. Any copy that quotes them must call the set
self-authored. For real code, see the first section.

## Method

As EXPECTED.md describes, with a stricter match than the first version of this script:

- Scan all of demo-repo except `README.md`, `EXPECTED.md` and `pr-change/` (47 files).
- Recall: a planted row (E01 to E41) counts as found when a finding sits in the same file within
  2 lines **and** its algorithm family overlaps the row's (RSA, ECDSA, ECDH, DH, DSA, 3DES, SHA-1,
  MD5, AES-128, Ed25519; ECDHE counts as ECDH, a bare EC key as ECDSA or ECDH) **and** its primitive
  is compatible. Compatible means equal, or a key-generation row (`key-material`) matched by the
  primitive the key is used for, or a cipher-list `protocol` row matched by the key-exchange
  finding EXPECTED.md lets it merge into. Exact primitive matches are counted separately. An
  `unknown` algorithm only matches rows whose notes say "'unknown' is fine" (E39).
  Rows whose notes say "may be merged with" also count when a finding of the same family and a
  compatible primitive sits elsewhere in the same file. E26 (dependency signal) is OPTIONAL and
  left out: 40 required rows.
- Precision is computed over **labelled** findings only: a finding that satisfies an E row is a
  true positive; any finding in a must-not-flag file (N01 to N10), or any high or critical finding
  on an already-migrated line (P1 to P4), is a false positive. For the three N rows that name files
  with real findings, only the trap itself counts: AES-128 in `envelope.go` (N08), the `logs` key
  in `kms.tf` (N09) and anything above low in `merkle.go` (N04).
- Findings that match no row and hit no trap are reported as **unlabelled**. They are not counted
  as correct.

## Results (Dec 10 2026, after the review fixes)

| Metric | Value |
|---|---|
| Recall (required rows, family + primitive match) | 40 / 40 |
| Exact primitive match among found rows | 35 / 40 |
| Severity matches the key | 38 / 40 |
| False positives on traps | 0 |
| Precision over labelled findings | 37 / 37 |
| Unlabelled findings (not in the key, not counted as correct) | 4 |
| Total findings | 41 |
| PQ positive signals (P1 to P4) | 4 / 4 |
| Readiness score | 32 |
| Rules that hit the per-file match cap | 0 |

The first version of this file reported "Precision 41 / 41". That counted every finding not on a
trap as correct and accepted any finding within 2 lines whatever its algorithm. The stricter match
above found the same 40 rows, but only 37 of the 41 findings are confirmed by the key.

The 4 unlabelled findings: RS256 sign and verify calls in `services/api-gateway/test/jwt.test.ts`
(lines 16, 17) and RSA sign and verify calls in `tests/integration/test_webhook_signature.py`
(lines 28, 36). They are real usages, in test code, reported as low.

The 5 primitive differences are by design: E02, E14 and E30 are cipher-list rows merged into a
key-exchange finding (EXPECTED.md allows that merge), and E10 and E22 are key-generation rows
reported with the primitive the key is used for (RSA encryption). The 2 severity differences are
E02 and E30: the merged key-exchange finding is critical because it is the HNDL exposure.

## Misses fixed in `app/src/scanner/rules.js`

| Row | What was missed | Fix |
|---|---|---|
| E09 | `"RSA/ECB/OAEPWithSHA-256AndMGF1Padding"` held in a Java constant, passed to `Cipher.getInstance(TRANSFORMATION)` | New `jca-constant` rule: JCA transformation and `SHA256withRSA`-style names in string constants (files that declare `static final String` or Kotlin `val`), skipped when inline in `getInstance` so nothing is counted twice |
| E11 | `"SHA256withRSA"` in a Java constant | Same `jca-constant` rule |
| E14 | Spring Boot `server.ssl.ciphers` with ECDHE and DHE suites and no named groups | New YAML/properties `tls-classical-kex` variant, only when the file sets no groups, curves or PQ group |
| E19 | Go `CipherSuites: []uint16{ tls.TLS_ECDHE_... }` | New `tls-classical-suites` rule for Go, capped at high, names AES-128 when present |
| E21 | paramiko `disabled_algorithms={"pubkeys": ["rsa-sha2-256", "rsa-sha2-512"]}` forcing SHA-1 ssh-rsa | New Python `ssh-legacy-hostkey` variant |
| E35 | Android `KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")` | `jca-keypairgen` now accepts `KeyProperties.KEY_ALGORITHM_EC` and `_RSA` |
| P4 | `*mlkem.EncapsulationKey768` in Go | `pq-ml-kem` signal now matches the Go key type names |

The 79 tests that existed before (including the fixture precision test that fails on any
unexpected finding) still pass, so the new rules add no noise to the 32-file fixture repo.

## PR branch (merge-check logic)

`diffFindings(base, head)` with `pr-change/services/api-gateway/src/auth/keys.ts` swapped in:

- added: `keys.ts:37 rsa-keygen RSA-4096 critical` and `keys.ts:46 rsa-encrypt RSA critical`
- removed: none
- the existing finding at line 24 keeps the same id in base and head

That matches A1 and A2 in EXPECTED.md exactly.

## Limits

- Self-authored set (see "Read this first"). For accuracy, quote the held-out numbers in the first
  section, with their limits.
- Line-oriented static analysis: algorithm names built at runtime, or keys defined in another
  file, are not resolved. Python names are resolved through the imports of the same file, and Java
  constants within the same file.
