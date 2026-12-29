# Security policy

## Supported versions

| Version | Security fixes |
| --- | --- |
| 2.x | A release candidate. A pre-release is fixed by the next one |
| 1.4.x | Yes. After v2.0.0, for vulnerabilities of high and critical severity, for 6 months; the release notes and this table will give the date |
| Before 1.4 | No. Update to the latest 1.4 |

`contrib/sqlfilter` is a module of its own, and its latest version is supported. The programs in `examples/` are not released: they show how, and are fixed on the main branch.

## Reporting a vulnerability

**Please do not report vulnerabilities in public issues.** Use GitHub's private reporting:

1. Open the [Security tab](https://github.com/marcelom97/scimgateway/security).
2. Choose "Report a vulnerability".
3. Say what is affected, how to reproduce it, and what it allows. A request that shows it is the best description.

You can expect a first answer within 5 working days and a status within 7 days. How long a fix takes depends on the severity: critical as soon as possible, high within 30 days, medium within 90 days.

## What counts

In scope is what a client of the gateway can do that it should not be able to: get in without credentials, reach another tenant, read a password or another value that is never returned, change what is read-only, make the process stop, or keep it busy with one request beyond the limits of `scimgateway.Limits`. So is an error in `scimtest` that lets a backend pass which breaks one of these.

Not in scope is what an authenticated client may do by design, such as deleting users, and what a backend does with data the gateway handed to it correctly.

## How a fix is published

- One advisory for each vulnerability, on GitHub, with every affected module path and version.
- The release has the fix and its tests, and nothing else, so that it can be taken alone.
- When both v1 and v2 are affected, both are fixed and released together, for as long as v1 is supported.

What an application has to do itself is in the [README](README.md#run-it-in-production).
