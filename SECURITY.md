# Security policy

## Reporting a vulnerability in the Bitcoin Hygiene Observatory

Report vulnerabilities in this project privately through the GitHub security advisory form of the repository ("Report a vulnerability"). Do not open public issues for security problems. Expect an acknowledgement within seven days.

Relevant issues include, for example, parsing bugs that crash a scan or corrupt the database on crafted transactions, and any code path that could leak secret material or credentials.

## Reporting a weakness found with the Bitcoin Hygiene Observatory

If a scan reveals a weakness in a specific wallet, library, or hardware device:

1. Do not publish the affected keys, nonces, or inputs.
2. Contact the vendor through its security contact or disclosure program.
3. Share full evidence privately with the vendor only.
4. Coordinate a publication date once users have had a reasonable chance to move funds.

If you cannot identify or reach the vendor, open a private security advisory in this repository and the maintainers will help route the report. See [ETHICS.md](ETHICS.md) for the full policy.

## Supported versions

Only the latest release receives fixes while the project is below version 1.0.
