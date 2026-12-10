# Security policy

## Repository vulnerabilities

Report a vulnerability in this repository through a GitHub security advisory
for `ikow/nemesiis-poc`. Do not include live credentials, customer data, or
third-party target details in a public issue.

## Third-party systems

This project does not accept reports containing data obtained from systems you
do not own or have explicit authorization to test. Report Microsoft product
issues through the Microsoft Security Response Center and notify the affected
asset owner through their designated security channel.

## Supported content

The latest `main` branch is the supported public PoC release. Detection content
requires local validation because logging and request normalization vary by
sensor, proxy, and IIS deployment. The active scripts intentionally cross a
code-execution boundary when their target meets the documented prerequisites.
