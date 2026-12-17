# Support policy

Tamga is pre-1.0 and maintained by one person ([README, Project
status](../README.md#project-status); [SECURITY.md](../SECURITY.md)). This
page says what that means in practice. Every fact here comes from
`SECURITY.md`, `CHANGELOG.md`, the release workflow
(`.github/workflows/release.yml`) and the repository's history. It makes no
promise that those files do not already make.

## What there is, and what there is not

- **There is** the source, under AGPL-3.0 and nothing else
  ([agpl-for-companies.md](agpl-for-companies.md)), a changelog, public
  documentation, private vulnerability reporting, and a CI that runs on every
  change.
- **There is not** a commercial edition, a paid licence, a support contract
  or a hosted service. The v0.9.0 changelog says so for the licence:
  "open source only", no commercial licence and no paid edition.
- **There is not** a team. `SECURITY.md` says there is no security team and
  that the response targets (an acknowledgement within 48 hours, a fix on
  `main` within 14 days of confirming a critical issue) "are targets, not a
  service level or a guarantee".
- Questions and bug reports go to the repository's issues; a vulnerability
  goes through the private route in `SECURITY.md`, never a public issue.
  Nothing says how fast an issue is answered.

If your organisation needs a named supplier, an SLA or a person to call at
night, Tamga as published does not offer one. Plan for the case that you
carry it yourself: read the code you depend on, keep a tested way back to
the previous version, and decide who in your team can read Go and Python.

## Releases so far

The changelog's headings are the record:

| Version | Date | Note |
|---|---|---|
| v0.7.0 | 2026-06-20 | "Initial Public Release" |
| v0.8.0-rc1 | 2026-07-21 | A changelog entry. `SECURITY.md`: no tag or branch exists for it |
| v0.9.0 | 2026-10-18 | The one git tag in the repository, and the first release `SECURITY.md` names as built by the release workflow |
| Unreleased | to 2026-11-29 in this checkout | Changes on `main` after v0.9.0 |

That is three dated versions between June and October 2026, one of them a
tag. As of 2026-12-17, the date of this page, no release has followed
v0.9.0, and the last commit in this checkout is dated 2026-11-29. It is what
happened, not a schedule: no document in the repository promises a release
interval or a date, and one should not be inferred.

## Which version gets fixes

The latest only. `SECURITY.md`: fixes are made on `main` and go out in the
next release; nothing is backported to an older release.

| Version | Security fixes |
|---|---|
| `main` | yes |
| The latest release | until the next release |
| Anything older | no: update |

So a deployment that stays on v0.9.0 receives no fix once the next
release exists. `SECURITY.md` lists, under "Fixed on `main`
(unreleased)", what an internal review found and which versions it
affected; read it before you decide to stay on a tag.

## Reading the changelog

[CHANGELOG.md](../CHANGELOG.md) has a `## Unreleased` section at the top and
one section per version below it. The contribution rules say that a change a
user or operator would notice is entered there
([CONTRIBUTING.md](../CONTRIBUTING.md#pull-request-process)). Read it like
this before an upgrade:

1. Read every section between your version and the target, `Unreleased`
   included if you follow `main`.
2. Start with the headings that concern running a deployment: *Security*,
   *Deployment and operations*, *Fixed*, *Dependencies*, and *Licence* in
   v0.9.0.
3. In the entries, bold sentences mark what an existing setup will notice: a
   decision that changed, a setting that was removed, a field renamed. In
   v0.9.0, for example: the full Compose stack serves HTTPS and the old
   `http://localhost:8443` stops answering, and a policy that still has a
   `pricing:` section is refused at load. Nothing in the repository says
   that 0.x releases keep settings working; v0.9.0 shows they may not.
4. Check the database migrations
   ([Upgrading the database](operations.md#upgrading-the-database)). The
   Compose stack applies a migration only to an empty volume; an existing
   database needs the new files applied by hand, and the Helm chart `tamga`
   applies them in a Job ([Kubernetes](kubernetes.md#migrations)).
5. Back up first, upgrade a copy, repeat your own checks.

## Pinning a version and verifying it

- From source: `git fetch --tags && git checkout v0.9.0`. A tag can be moved;
  note the commit it names.
- Images: v0.9.0 has five images, pullable without logging in at the tag
  `v0.9.0` (`ghcr.io/yatuk/tamga` and four siblings,
  [Kubernetes](kubernetes.md#images)). Changes after it need your own build. A
  release made by the workflow names each image by digest in
  `image-digests_<version>.txt`; use the digest, not the tag. There is no
  `latest` tag, and the images are `linux/amd64` only. Helm values take
  `image.tag` and `image.digest` ([Kubernetes](kubernetes.md#images)).
- Release files: a release is a GitHub release made as a draft by the
  workflow and published by the maintainer. Its notes only point to the
  changelog section. Each file has a keyless Sigstore bundle, and
  `SHA256SUMS` is signed. [Verifying a release](verifying-a-release.md) has
  the commands and the identity to require (the workflow file and the tag).
  The repository holds no record of the commands run against v0.9.0; if
  one fails, it is a defect to report.
- Offline: [Air-gapped installation](air-gapped.md) packs a pinned set, and
  its `SHA256SUMS` shows that the bytes did not change, not who made them.
- Keep the previous archive or image so that you can go back. Database
  migrations are not rolled back by the chart or by the Compose stack.

## What to decide before depending on it

- Who in your team follows the repository, reads the changelog on each
  release and upgrades, and how soon after a security entry.
- What you do if the maintainer stops. The licence lets you keep and change
  your copy ([agpl-for-companies.md](agpl-for-companies.md)); the cost is
  yours.
- Which parts you will rely on that have no end-to-end test
  ([README, Project status](../README.md#project-status);
  [evaluation checklist](evaluation-checklist.md)).
