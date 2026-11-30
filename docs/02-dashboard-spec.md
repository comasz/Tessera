# Dashboard specification

> Part of Warrant, licensed under Apache-2.0. The dashboard reads results; it never scans. [AUTHORIZATION.md](../AUTHORIZATION.md) overrides this document.

## Purpose

One self-hosted web dashboard that shows the operator their attack surface and its security posture, lets them manage warrants, and shows the audit trail. It reads the API the scanner exposes and never contacts a target itself.

## Who it is for

A single operator assessing their own authorized infrastructure. Single-user login with two-factor authentication. Served by the Go binary, installable as a web app.

## Screens

- **Overview.** Counts of assets and findings by severity, posture at a glance (TLS health, post-quantum readiness, header hygiene), active warrants, and recent activity. Every number shows its "as of" time.
- **Attack surface.** The discovered assets (domains, hosts, services, endpoints) as a sortable list and as a graph, each tied to the warrant that authorized finding it, with its posture summary.
- **Findings.** Every finding with a severity, a plain-language explanation, the evidence behind it, its CVSS and compliance mapping, and a state (open, acknowledged, fixed, not applicable). A retest action re-runs the specific check through the enforced transport.
- **Warrants.** Create and edit warrants: scope, authority, permitted tier, time window, attestation. This is the only screen that can authorize anything, and it belongs to the operator alone. Starting an intrusive run is confirmed here, per run.
- **Audit trail.** The append-only log: every request and check with its warrant, target, tier, time and outcome. Exportable as evidence.
- **Settings.** Rate limits, port lists, check defaults, provider configuration (keys never shown).

## Visual rules

- Works on a phone. Dark theme by default.
- A severity scale with consistent colour, accessible in both themes (see the dataviz guidance when charts are added).
- Every jargon term has a hover or tap definition.
- Stale data is greyed and labelled.
- Every screen carries a short note that Warrant assesses posture and does not exploit.

## Tech stack and build phases

- **Front end:** Next.js and TypeScript, built to static assets and embedded in the Go binary, so the whole platform is one self-hosted artifact.
- **Back end API:** the Go service exposes a read-mostly API (assets, findings, warrants, audit, settings). Writes are limited to warrant management, finding state and settings. The API never accepts "scan this arbitrary host"; it only acts within existing warrants.
- **Auth:** single operator, password plus two-factor, HTTPS only.

**Build phases:** the dashboard is built after the findings model (phase 8 in [development.md](development.md)). Start with read-only views over seeded synthetic data, then warrant management, then finding state and retest, then the audit export.

## Acceptance checklist

- [ ] The dashboard renders assets, findings and the audit trail from the API over synthetic data.
- [ ] A warrant can be created, edited, expired and deleted, and the change is reflected in what the scanner will touch.
- [ ] No dashboard action can cause a request to a host outside an active warrant.
- [ ] Starting an intrusive run requires an explicit confirmation tied to one warrant and one run.
- [ ] Every value shows its "as of" time and stale data is marked.
- [ ] The audit trail exports and matches the stored records.
- [ ] Provider keys are never shown in the UI or the API responses.
