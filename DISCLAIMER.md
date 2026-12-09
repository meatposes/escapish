# Disclaimer

Escapish is a hobby project: an idle game that looks at your own computer and network and tells you what it finds.

Copyright 2026 The Escapish Authors. Licensed under the [Apache License 2.0](LICENSE). This page adds to the licence. It does not replace it.

## What it does

- It runs read-only checks on the computer it runs on. Built-in checks come from a fixed allowlist. Checks the crew invents must pass a safety screen and, by default, your approval. Nothing runs through a shell.
- It looks at the network address ranges you choose. If you choose none, it uses the private networks that computer is already on.
- On the network it makes plain connections and reads what services announce about themselves, such as banners and certificates.
- It has no exploits, no payloads, no login or password attempts, and no way to raise its own privileges.
- It does not change your system. Fixing things is your job.

## What leaves your computer

Most of Escapish stays on your machine, but not all of it:

- **CVE lookups:** the names and versions of installed packages go to [OSV.dev](https://osv.dev) to check for known vulnerabilities.
- **Exploit data:** the game downloads CISA's public list of [exploited vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) (nothing is sent), and sends the CVE IDs it found to [FIRST.org's EPSS API](https://www.first.org/epss/) for exploit-likelihood scores.
- **The AI model:** your questions, and check output with secrets removed, go to the model service you configure. If that service is on your own machine, nothing leaves it.
- **Web search (SearXNG):** search queries and tool names go to the search server you configure.
- **Pairing:** a paired game receives your whole map, including the evidence in your findings. Only pair with people you trust.

Your world file and settings stay on your machine. The admin token and the AI key are never written to logs, the world file or the self-check report.

## Only scan what you own

You are responsible for having permission for every address and range you add. Scanning machines you do not own, or have no permission to test, may be illegal where you live.

Escapish asks you to confirm before it scans a public address range, and shows **PUBLIC SCAN ON** while one is active. That warning is a reminder. It does not give you permission, and the authors do not check or approve any target you choose.

## It can be wrong

- It finds some problems. It will miss others. It is not a security audit or a penetration test, and it does not replace one.
- A finding, an explanation or a suggested fix can be wrong. Check before you act on it, especially before you change a production system.
- With an AI model turned on, the crew's words and the new checks it proposes come from that model. Model output can be wrong or misleading. New checks still pass the built-in safety gates, and by default you approve them.

## No warranty

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IT DOES NOT GUARANTEE THAT IT FINDS EVERY SECURITY PROBLEM, OR THAT ANY FINDING, EXPLANATION OR FIX IT SHOWS IS CORRECT.

## Limitation of liability

TO THE MAXIMUM EXTENT PERMITTED BY APPLICABLE LAW, THE AUTHORS AND CONTRIBUTORS ARE NOT LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR ITS USE, INCLUDING DATA LOSS, SYSTEM DAMAGE, NETWORK DISRUPTION, SERVICE INTERRUPTION, BUSINESS LOSS, OR LEGAL CONSEQUENCES OF WHAT YOU SCAN. YOU USE IT AT YOUR OWN RISK.

## No professional relationship

Using Escapish does not make the authors your security consultants, auditors or lawyers. For real security work, hire a qualified professional.

## Changes

This page can change between versions. The version that comes with the copy you run is the one that applies to it.
