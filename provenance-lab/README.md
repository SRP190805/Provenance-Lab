# Signed ≠ Safe: Provenance Lab

A signature says who produced these bytes. Provenance says where and how they were built.
Neither says the code is harmless.

## Run
Needs Linux x86-64, Python 3.11+, Node/npm.

    ./setup.sh && python3 demo.py

## Files
- `demo.py`: packs 7 releases, signs and attests each with cosign, runs the gate, asserts the results
- `verify.py`: the gate (signature, attestation, provenance identity, then policy)
- `policy.json`: consumer-owned rules

## Results
| Release | cosign | Gate | Caught by |
|---|---|---|---|
| 1.0.0 clean | verifies | allow | |
| 1.0.1 postinstall canary | verifies | block | install-scripts, diff review |
| 1.0.2 import-time canary | verifies | block | diff review only |
| 1.0.3 git optionalDependency | verifies | block | dependencies, diff review |
| 1.0.4 reviewed fix | verifies | allow | |
| 1.0.5 one hour old | verifies | block | cooldown |
| 1.0.6 built from PR ref | verifies | block | provenance identity |
| tampered bytes | fails | block | signature |

## The real incident
On 11 May 2026, malicious @tanstack packages were published with valid provenance. The attacker
poisoned a CI cache, took the workflow's OIDC token from runner memory and published directly.
The install-time hook came in through a git `optionalDependencies` entry (modelled by 1.0.3).
Source: https://tanstack.com/blog/npm-supply-chain-compromise-postmortem

The malicious runs came from the main branch, so a ref check like 1.0.6's would NOT have stopped it.

## Gated install
After verify.py prints ALLOW with `--out verified.tgz`:

    npm install ./verified.tgz --ignore-scripts

## Limits of this prototype
- Local key and no transparency log. Real releases should use keyless signing and log verification.
- The provenance predicate is written by demo.py, standing in for a trusted builder.
- Publish times come from a local registry.json standing in for registry metadata.
- Approvals are a plain file that demo.py pre-fills for the good releases; in practice protect it with code review.
- Only the one tarball is checked, not its transitive dependencies.
- Diff review depends on a person reading it. Obfuscated or binary changes are easy to miss.
- A cooldown only helps if someone detects the bad release during the wait.

## Plan to Tuesday
- Fri 25: working prototype (this)
- Sat 26: run it, read verify.py, explain each check in your own words
- Sun 27: add one extension (keyless signing in GitHub Actions, or a container image)
- Mon 28: report and slides; rehearse the 1.0.2 case
- Tue 29: clean-machine run and submit

Keyless verification replaces `--key` with `--certificate-identity <workflow URL>` and
`--certificate-oidc-issuer https://token.actions.githubusercontent.com`, without the
`--insecure-ignore-tlog` flag. Not implemented or tested here.
