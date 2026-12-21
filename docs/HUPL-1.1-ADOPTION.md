# HUPL 1.1 Draft 1 · Author and adopter guide

This guide is separate from the [license](../LICENSE). The draft keeps the original author's attribution. It is a proposed revision for review and has no effect on an existing release until the relevant rights holders adopt it.

## Decide who qualifies

Apply each row independently. A positive exclusion overrides an ordinary customer relationship. An eligible user must still check the proposed activity.

| Situation | Result under this draft | Where to look |
| --- | --- | --- |
| Customer uses a graphics card, phone, browser or account | Customer relationship alone leaves the user eligible | 5.11–5.17 |
| Listed company, parent, subsidiary, controlled affiliate or qualifying successor | Excluded for every use | 5.1–5.5 and 7 |
| Business with a current representative, service or advisory mandate for a listed group | Excluded for the duration of the covered mandate | 5.6–5.8 |
| Employee, officer, director, assigned contractor or active insider | Excluded, including at home on personal equipment | 6.1–6.4 and 7.13 |
| Paid or unpaid ambassador with an active appointment | Excluded while appointed | 6.12–6.14 |
| Direct or beneficial owner of any share or fraction | Excluded while holding it, including through a broker | 6.5–6.8 |
| Investor owns only units of a pooled investment with company stock | Eligible on that fact alone. The vehicle owning shares is assessed separately | 6.9–6.11 |
| Former insider, spouse, housemate or independent reviewer | No exclusion on that fact alone | 6.14–6.18 |
| Eligible person runs a task for an excluded client | The task is prohibited | 7.8–7.10 and 24 |
| Excluded relationship ends | A fresh grant can cover future use. Prior violations remain subject to the reinstatement rules | 9.8–9.9 |

## How to adopt

1. Identify the copyright owners of the covered project files and the release to which this license will apply. Check earlier licenses, contributor authority and any existing customer agreements. Keep any rights you already granted separate from the proposed release.
2. Copy the entire LICENSE into the project. Keep the license author's credit. Replace the software copyright line for your own project as appropriate, preserving attribution owed to other contributors.
3. Put a private licensing contact and, if chosen, the governing jurisdiction in the release NOTICE. Record the included versions, outside components and applicable third-party licenses. Choose a place of law with counsel if the project has several owners.
4. Copy the [README License section](../README.md#license) into the repository and adjust the relative link if needed. Package the complete license even with binary copies. Use Schedule C for a short notice and include a change record with modified distributions.
5. Keep a copy of the actual terms alongside each release. The identifier `LicenseRef-HUPL-1.1-draft.1` refers to this text. If the terms change, use a distinct identifier. Check Article 23 before offering a different version.
6. Review hosting rights and data flows before publication. Check who can fork, retain, train on, execute or receive copies. Check the providers for continuous integration, backups, diagnostics and AI assistance as well as the public repository.

## Decisions introduced in this revision

- **Status and timing.** The ban is permanent as a rule of this version. Personal eligibility tracks present status. No family or historical ban remains. A former insider who still owns even a fraction of a share remains excluded on the ownership ground.
- **Corporate scope.** The affiliation test follows actual control, business succession and defined current mandates. The exclusion of a shareholder does not recursively turn every unrelated employer or investment into another principal. A directed task stays barred even through an intermediary.
- **AI tools.** A narrowly defined working session can qualify. A no-training setting alone cannot allow a listed provider to receive project contents. Ordinary local use of equipment from that manufacturer can qualify.
- **Commercial threshold.** Use the genuine principal place of business and the relevant current size test. The default of fewer than 250 employees and revenue below USD 10 million applies where Schedule B directs. Existing uses have a single transition period through 30 days after fiscal year-end. The ban takes effect immediately if eligibility is lost under Articles 5–7.
- **Fixed release terms.** A NOTICE edit cannot replace the schedule on an existing copy. The draft separates examples from binding rules and moves administrative material to this guide. The governing-law fallback, signed permissions, termination, claims and proportional indemnity should receive legal review.

## Commercial license request

Send the following information privately to the project's licensing contact. A request alone grants no permission.

- Legal name, authorised contact, principal place of business and billing entity
- Project, release, requested start date, duration and territories
- Relevant SME standard, measurement period, consolidated figures, group members and any transition deadline
- Products and services, deployment method, distribution channels and expected users
- Operators, contractors and providers that will handle the software
- Confirmation that the proposed use involves no excluded party
- Proposed commercial terms and any separate request for AI permission

## AI exception request

Describe the specific system and operators, exact material, collection method, purpose, model development or evaluation steps, data locations, retention, deletion, access controls, downstream recipients and proposed end date. List separate commercial rights needed. Article 4.12 requires a signed instrument before use. A prohibited party cannot receive an exception through HUPL.

## Release checklist

- [ ] Verify the identities and control relationships of the Schedule A principals for the intended release date.
- [ ] Confirm that the project has authority to issue HUPL and any separate commercial or AI permissions for outside contributions.
- [ ] Check the distribution and hosting agreements, bundle the notices and separate incompatible components.
- [ ] Record the applicable business-size measure, group totals and any reassessment date.
- [ ] Provide a private contact for permission requests, status corrections and breach reports.
- [ ] Obtain qualified legal review of assent, current-shareholder restrictions, enforcement, statutory exceptions, output conditions, jurisdiction and indemnity.

## Hosting and legal review

[GitHub's standard terms](https://docs.github.com/en/site-policy/github-terms/github-terms-of-service#4-license-grant-to-us) contain independent permissions for GitHub and affiliates in D.4 and for public repository users in D.5. Section J.3 distinguishes the AI input and output opt-out from repository permissions. Check the agreement that actually governs the account. A repository license cannot by itself take those permissions away.

The words “total ban” describe the scope of the HUPL grant. A public file cannot technically stop downloads or independently remove statutory exceptions, older grants or rights granted by others. For strict access control, evaluate authenticated distribution, eligible providers and an explicit acceptance process with counsel. This draft and guide are drafting assistance, not legal advice.
