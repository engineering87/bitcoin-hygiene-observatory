# Ethics and responsible use

The Bitcoin Hygiene Observatory studies weaknesses in how Bitcoin keys and signatures are used. Some of those weaknesses put real funds at risk. This document states what the project does, what it refuses to do, and what we expect from people who use it.

## Purpose

The project exists to measure and reduce key hygiene problems across the ecosystem: to show wallet developers, auditors, researchers, and policy makers how often these problems occur, whether they are still occurring, and how much value they affect.

## Red lines

The project does not and will not:

1. Compute signature message digests (sighashes).
2. Perform secret key arithmetic or output private keys.
3. Implement lattice attacks, biased nonce attacks, or any other key recovery technique.
4. Move, sweep, or attempt to spend funds.
5. Produce target lists ranked by value at risk for individual keys.

Pull requests that cross these lines will be closed. Forks that add such capabilities must not use the project name.

## Known values

KH-NR-004 and KH-KEY-003 compare published nonces and keys with `x(kG)` for small public scalars. The table is built from public arithmetic on the generator point and contains nothing derived from the chain. These rules identify keys whose secrets are already public knowledge; they do not compute any private key.

## Why detection is acceptable

A repeated nonce commitment is a public fact visible to anyone who indexes the chain, and the technique to exploit it has been documented since at least 2013. Attackers already run their own indexes. Defenders and researchers generally do not, which leaves the problem unmeasured. The Observatory closes that gap without adding exploitation capability.

## Default redaction

Reports redact nonce findings by default: they show a stable group label, counts, and the calendar years of each finding, but not the nonce value, the affected inputs, or the block heights. Rare nonce findings (repeated nonces, known nonces, trivial keys) are counted per year only, not per month, so a report never narrows the search to a few blocks. `scripts/check_results.py` rejects bundles that break these rules. Redaction raises the effort needed to act on a report. It does not hide public data, because anyone who indexes the blockchain obtains the same information.

## Using full evidence

Use `--evidence full` for research and coordinated disclosure only.

- Do not publish full evidence reports or input lists for findings whose keys still control unspent funds.
- When findings point to a specific wallet, library, or device, notify the vendor privately and give them reasonable time to respond before publishing details.
- Publish aggregate statistics, trends, and affected software families rather than individual keys.

## Legal note

See [DISCLAIMER.md](DISCLAIMER.md) for the terms of use, the warranty disclaimer, and the limitation of liability.

Accessing funds that belong to someone else is a crime in most jurisdictions, regardless of how the key was obtained or what the intent was. Public blockchain data can still be personal data under data protection law, including the GDPR in the European Union. Assess your obligations before processing or publishing analysis at the level of individual addresses.
