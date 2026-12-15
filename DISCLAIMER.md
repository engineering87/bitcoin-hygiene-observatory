# Disclaimer and terms of use

This notice applies to the Bitcoin Hygiene Observatory software, its documentation, and the results published from it. It supplements, and does not replace, the [Apache License 2.0](LICENSE) that governs the software and the [Creative Commons Attribution 4.0 International License](results/LICENSE.md) that governs published results. Where this notice and a license differ, the license prevails.

This notice is not legal advice. It does not create an attorney-client or any other professional relationship.

## 1. Purpose

The software measures how Bitcoin keys and signatures are used, from data that is already public on the Bitcoin blockchain. It is built for research, auditing, wallet and library development, coordinated vulnerability disclosure, education, and public policy analysis.

## 2. What the software does not do

By design, the software does not and is not intended to:

- compute signature message digests, private keys, or any other secret;
- implement key recovery, lattice, biased nonce, or other attacks;
- create, sign, broadcast, or otherwise move any transaction or funds;
- access any system, wallet, or account other than the Bitcoin Core node that the user operates or is authorized to use;
- produce lists of individual keys or addresses ranked by the value they control.

These limits are recorded in [ETHICS.md](ETHICS.md). Contributions that remove them are not accepted.

## 3. Prohibited use

You must not use the software, its output, or published results to:

- obtain, move, or attempt to move funds that you do not own or are not authorized to control;
- compute or attempt to compute another person's private key;
- identify, profile, track, or target individuals, or link on-chain data to real persons without a lawful basis;
- support any activity that is unlawful in your jurisdiction or in the jurisdiction of the persons affected.

Taking another person's funds is unlawful in most jurisdictions, whatever the technical means, and whether or not the key was weak or publicly derivable. A weakness in a key does not transfer ownership of the funds it controls.

## 4. Your responsibility

You are solely responsible for how you obtain the data you analyze, how you run the software, and what you do with its output, including compliance with every law and regulation that applies to you. Laws on computer misuse, fraud, data protection, and the disclosure of security weaknesses differ between countries and may change.

Public blockchain data can be personal data. The European Data Protection Board states that on-chain identifiers such as public keys and addresses may constitute personal data when they enable direct or indirect identification (Guidelines 02/2025, version 2.0, adopted 7 July 2026). If you process or publish analysis at the level of individual keys, addresses, or transactions, assess your obligations under data protection law first.

If you find a weakness that affects identifiable users, wallets, libraries, or devices, follow the coordinated disclosure process in [SECURITY.md](SECURITY.md). Do not publish full evidence for findings whose keys still control unspent funds.

## 5. Published results

Published reports and bundles contain aggregate statistics with redacted evidence. Redaction removes input locators and nonce values, reports the period of a finding as calendar years instead of block heights, and keeps rare nonce findings out of the monthly series. Redaction raises the effort needed to act on a report. It cannot hide data that is public on the blockchain, and anyone who indexes the blockchain can reach the same facts.

## 6. No warranty

The software and all results are provided "AS IS", without warranties or conditions of any kind, express or implied, including warranties of accuracy, completeness, merchantability, fitness for a particular purpose, and non-infringement, as set out in Section 7 of the Apache License 2.0 and Section 5 of the Creative Commons Attribution 4.0 International License.

Results describe the scanned range of the blockchain at the time of the scan. They can contain errors, are subject to the limits stated in each report (for example lower bounds, upper bounds, and outputs created before the first scanned height), and can become outdated as the blockchain grows. Statements about quantum computing describe exposure under an assumption; they are not forecasts of when or whether a cryptographically relevant quantum computer will exist.

## 7. Limitation of liability

To the extent permitted by applicable law, the authors, contributors, and maintainers are not liable for any damages arising from the use of, or the inability to use, the software or the results, as set out in Section 8 of the Apache License 2.0 and Section 5 of the Creative Commons Attribution 4.0 International License. Nothing in this notice excludes or limits liability that cannot be excluded or limited under applicable law.

## 8. Not financial, investment, legal, or security advice

Nothing produced by the project is financial, investment, legal, tax, or professional security advice, or a recommendation to buy, sell, hold, or move any asset. Make decisions about funds with qualified advisers.

## 9. No affiliation

The project is independent. It is not affiliated with, endorsed by, or sponsored by the Bitcoin Core project, any wallet, exchange, or hardware vendor, or any standards body. Names of third-party projects and products are used only to identify them.

## 10. Reporting misuse

To report misuse of the software or of published results, use the private security advisory form of the repository described in [SECURITY.md](SECURITY.md).
