# Air-gapped installation

Tamga can be packed on a machine that reaches a registry and installed on a
machine that does not. `scripts/airgap/bundle.sh` writes one `.tar.gz`.
`scripts/airgap/install.sh` checks it and loads the images. The running
stack is still Compose, with `--pull never --no-build`, so nothing is fetched
at start.

The `SHA256SUMS` file inside the archive shows that the packed bytes still
match the hashes written when the archive was built. It does not show who
built them. Anyone who can rewrite the archive can rewrite `SHA256SUMS` as
well. How to check origin is [below](#checking-origin).

Both scripts need bash, Python 3.9 or later (the standard library only),
and, except for `--dry-run` and `--verify-only`, Docker Compose v2.
`bundle.sh` also needs `docker compose pull --ignore-buildable`.

## What the archive contains

| Path | What it is |
|---|---|
| `manifest.json` | One record per image: `image`, `tag`, `id`, `size`, and the `docker save` file |
| `SHA256SUMS` | GNU `sha256sum` text format for every regular file except itself |
| `images/*.tar` | The output of `docker save` for each image |
| `deploy/` | The Compose file, `edge/Caddyfile`, `deploy/migrations/`, and the rest of `deploy/`. From a git checkout, tracked files only |
| `scripts/airgap/` | `install.sh` and `tarlib.py`, the ones that install this archive |
| `proxy/tamga-policy.yaml` | The policy file the proxy mounts |
| `.env.example` | The template. A secret `.env` is never packed |
| `models/prompt-injection-guard-small/` | Only with `--classifier-model`: a model used in place of the one the classifier image carries |
| `models/mdeberta-nli/` | Only with `--topics-model` |
| `models/shadow/` | Only with `--shadow-model` |
| `attestations/sbom/` | Files passed with `--sbom` |
| `attestations/signatures/` | Files passed with `--signature` (sigstore bundles, a trusted root) |

Image names are whatever this prints, and nothing else:

```bash
docker compose --project-name tamga --profile full --profile classifier \
  -f deploy/docker-compose.yml config --images
```

The project name is pinned to `tamga` in the script and in the command it
prints. Built services in `deploy/docker-compose.yml` have no `image:` key,
so Compose names them `tamga-proxy`, `tamga-analyzer`, `tamga-classifier`,
`tamga-dashboard`, and `tamga-scanner-service`. Third-party services keep
the name in the file (Caddy, PostgreSQL, Redis, Jaeger, NATS).
`bundle.sh` builds the services that have a `build:` key and pulls the
others (`pull --ignore-buildable`). It does not keep a second copy of that
list.

Those built tags are not the release names in
[verifying-a-release.md](verifying-a-release.md). The Compose file builds
from this tree. A release image is packed only if you have already tagged
it with the name `config --images` prints. The connected machine needs
source, Docker, and a network for the build: base images, Go modules, pip,
npm, the spaCy model, the classifier's injection model (fetched at the
revision and SHA-256 pinned in `classifier/model/files.txt`), and, when the
build args are on, OCR models and the scanner health probe.

## On a connected machine

From the repository root:

```bash
scripts/airgap/bundle.sh --version v0.11.0 --output tamga-airgap-v0.11.0.tar.gz \
  --topics-model models/mdeberta-nli \
  --sbom tamga-image-proxy_v0.11.0.spdx.json \
  --signature SHA256SUMS.sigstore.json \
  --signature trusted_root.json
```

`--version` is the label stored in `manifest.json`. It is not looked up from
a registry. If it is a tag of this repository, the script stops unless that
tag is checked out without changes.

The console's address of the proxy is fixed when its image is built. Set
`NEXT_PUBLIC_API_URL` to the address the browsers on the disconnected network
will use before running the script (default `https://localhost:8443`):

```bash
NEXT_PUBLIC_API_URL=https://tamga.bank.example:8443 scripts/airgap/bundle.sh --version v0.11.0
```

The architecture is that of the machine that builds: pack on amd64 for amd64.

`--dry-run` prints the plan, including the `config --images`
command, and does not run Docker. Repeat `--sbom` and `--signature` for each
file. Model directories are copied to the paths Compose mounts by default
(`TAMGA_CLASSIFIER_MODEL_PATH` and the topics and shadow paths in
`deploy/docker-compose.yml`). If `.env` points those variables somewhere
else, point them back at these directories or the containers will mount
empty ones.

The classifier image carries its injection model, so the bundle needs no
model for it. `--classifier-model DIR` packs another one, which the
installed classifier uses in place of the built-in one; without it the
mounted directory is empty and the built-in one is used.

`.env`, `.env.local`, and any other `.env.*` except `.env.example` are
skipped. Symlinks are skipped.

## On the disconnected machine

Copy the `.tar.gz` across, with its SHA-256 and the two files in
`scripts/airgap/` by a way of their own: a script taken out of an archive
cannot vouch for that archive. With the `.tar.gz` checked against its
SHA-256, taking them out of it (`tar -xzf ... scripts/airgap`) is the same.
Then:

```bash
scripts/airgap/install.sh tamga-airgap-v0.11.0.tar.gz --dest /opt/tamga
```

The first thing the script does is check `SHA256SUMS`. A hash that does not
match, a member whose path contains `..` or is absolute, or a link whose
target resolves outside the archive, stops the script. Nothing is loaded
and the install directory is not changed. `--verify-only` does that check
and stops. `--dry-run` does the check, prints the plan, and does not run
Docker or write the directory.

After the check it `docker load`s each image and compares its `docker image
inspect` id with `ids` in `manifest.json`: the id on the machine that packed
it, and the one it has under Docker's other image store. A mismatch stops before files are
copied. The image files themselves are not copied: keep the archive for a
rollback. `--registry registry.example:5000` then `docker tag`s each loaded
name to `registry.example:5000/<image>` and pushes it. The tags Compose
uses stay the loaded names.

The script prints:

```bash
docker compose --project-name tamga --env-file .env \
  -f deploy/docker-compose.yml --profile full --profile classifier \
  up -d --pull never --no-build
```

Run that from the install directory. It does not create or overwrite `.env`.
If `.env` is already there, it is left as it is. If it is not, copy
`.env.example` to `.env` and fill it in. An `.env` smuggled into an archive
is not installed.

The classifier is off unless you turn it on, so `--profile classifier` is
only needed to use it: the classifier image carries its model, and the
service starts without a mounted one. To turn it on, see
[operations](operations.md#inline-classifier), "Set it up".

## Updating

Build a new archive with the new version tag and run `install.sh` into the
same directory. Files from the archive replace what is there. `.env` is not
one of them. Then run the same Compose command. `docker load` replaces the
tags (`tamga-proxy` and the third-party names) with the images in the new
archive.

## Rolling back

Keep the previous `.tar.gz`. Run `install.sh` on it again. That loads the
previous image ids back onto the same tags. Then run the same Compose
command.

The Postgres volume is not rolled back. The SQL under
`deploy/migrations/` is mounted into `docker-entrypoint-initdb.d`, which
runs only when the data directory is empty. A later migration applied by
hand stays applied. Use [deploy/backup](../deploy/backup/README.md) if you
need the previous database. Do not delete the volume to force the init
scripts to run again unless you mean to discard the data.

## What still needs a network

The proxy forwards requests to the provider named in the route.
`proxy/internal/proxy/handler.go` sends OpenAI traffic to
`https://api.openai.com` and Anthropic traffic to `https://api.anthropic.com`
unless the policy pool sets another URL. On a host with no route to those
networks the call fails.

Two ways to answer without that route:

- `TAMGA_MOCK_UPSTREAM=true` (`proxy/internal/proxy/handler.go`) returns
  a canned response. Scanning and policy still run. Nothing is sent to a
  provider. This is for a demonstration, not for a real model.
- `ROUTE` to an internal pool ([operations](operations.md#routing-to-an-internal-model))
  sends the request, as written, to a model server you run. List that
  address in `TAMGA_UPSTREAM_ALLOW`. The caller does not reach the provider
  they named.

These also call out, and only when configured:

| What | Where | Without a network |
|---|---|---|
| LLM judge | `analyzer/app/scanners/injection_llm.py` calls Anthropic when `TAMGA_LLM_JUDGE=anthropic` | Leave `TAMGA_LLM_JUDGE` empty. That is the default. A key alone does not turn it on |
| GitHub sign-in | `proxy/internal/auth/github.go` | Leave the GitHub OAuth variables empty. Keys still work |
| Clerk user lookup | `proxy/internal/users/clerk.go` | Leave `TAMGA_CLERK_SECRET_KEY` empty. The console shows the local user id |
| A public certificate | `deploy/edge/Caddyfile` | `https://localhost` uses Caddy's local CA, stored in the `edgedata` volume. An `http://` site address serves plain HTTP. A public DNS name asks Let's Encrypt and needs port 80 |
| Alert webhooks | The URLs you configured | Point them at a host you can reach, or configure none |

Jaeger and NATS stay on the Compose network. They do not download feeds.

## Checking origin

Check the release on the connected machine first, with the identity and
issuer in [verifying-a-release.md](verifying-a-release.md). Every release is
signed; that page says what is and is not recorded as run. Cosign v3 still fetches the Sigstore
trust root from TUF unless you pass one. `--offline` is the old flag and
does not stop that fetch. On the connected machine:

```bash
cosign initialize
# Copy the trust root out of the TUF cache. The whole cache is not enough:
# verification refreshes it.
cp ~/.sigstore/root/tuf-repo-cdn.sigstore.dev/targets/trusted_root.json .
```

Pack `trusted_root.json` and each `*.sigstore.json` with `--signature`. On
the disconnected machine, from the install directory:

```bash
VERSION=v0.11.0
IDENTITY="https://github.com/yatuk/tamga/.github/workflows/release.yml@refs/tags/${VERSION}"
ISSUER="https://token.actions.githubusercontent.com"
cosign verify-blob "attestations/signatures/SHA256SUMS" \
  --bundle attestations/signatures/SHA256SUMS.sigstore.json \
  --trusted-root attestations/signatures/trusted_root.json \
  --certificate-identity "$IDENTITY" \
  --certificate-oidc-issuer "$ISSUER"
```

Use the real file names you packed. That checks the release file, not the
archive's own `SHA256SUMS`. The archive hash file is unsigned unless you
sign it yourself (`cosign sign-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json`
on the connected machine, then `cosign verify-blob --key` or `--trusted-root`
on the other side).

Image signatures from a release apply to the digest in
`image-digests_<version>.txt`, not to a tag `bundle.sh` built locally.
`cosign verify` of an image needs the image in a registry or a layout you
carried. The manifest `id` is the local image id after `docker save` /
`docker load`. It is the check that the loaded image is the one that was
packed. It is not a Sigstore identity.

## Runtime downloads

"Runtime" here means a process in the installed stack, as distinct from
`docker compose build` on the connected machine. The build does download.
After the images are loaded, the paths below do not.

| Code | Without a network | Preload or turn off |
|---|---|---|
| `analyzer/Dockerfile`, `python -m spacy download en_core_web_sm` | Build time only. The image contains the model | The Dockerfile line is the preload. Do not set `TAMGA_SPACY_MODEL` to a model that is not installed |
| `analyzer/app/scanners/pii_deep.py` (`_spacy_model_name`) and `_init_presidio_worker` | Presidio is given that model name. Its own default is `en_core_web_lg`, which its spaCy engine would download on first use (`pii_deep.py`). This code does not use that default. A model that is not installed fails the worker; it is not fetched when the host cannot open a connection | Keep `en_core_web_sm` in the image. There is no switch that turns Presidio off while the analyzer is up; a failed worker fails the PII scan |
| `analyzer/scripts/fetch_ocr_models.py` and `analyzer/app/ocr/model_pins.py` | The fetch runs at image build when `OCR_RAPIDOCR=true` (`analyzer/Dockerfile`). URLs are pinned there | Run the fetch script while online, or pass the build arg. The files land in `TAMGA_OCR_MODEL_DIR` |
| `analyzer/app/ocr/rapid.py` | The engine does not download. A missing or altered file makes it unavailable. Paths are passed in so RapidOCR's own download-on-first-use stays off (`rapid.py`) | Leave `TAMGA_OCR_ENGINE` unset (the default is off). Tesseract is the Debian packages in `analyzer/Dockerfile`, also build time, and is off unless `TAMGA_OCR_ENGINE=tesseract` |
| `classifier/Dockerfile` and `classifier/model/fetch.py` | Build time only. The injection model is fetched at the revision and SHA-256 that `classifier/model/files.txt` pins, and the image contains it; a wrong hash fails the build | Build on the connected machine (`bundle.sh` does). `--build-arg TAMGA_CLASSIFIER_MODEL=none` builds without it |
| `classifier/app/classifier.py` and `classifier/app/topics.py` | Load `onnx/model_quantized.onnx` and `tokenizer.json` from the mounted directory, and for injection, when that holds none, from the one in the image. Nothing is downloaded. An empty directory marks the topics and shadow models unavailable; a broken one marks any model unavailable | `--classifier-model` (in place of the built-in model), `--topics-model`, and `--shadow-model` on `bundle.sh`. Off unless the policy says `scan.classifier.enabled: true` and the `classifier` profile and `TAMGA_CLASSIFIER_ADDR` are used ([operations](operations.md#inline-classifier)) |
| `classifier/finetune/finetune.py` and `classifier/finetune/export.py` | Not the service. `from_pretrained` downloads when the argument is a hub id | Pass a local directory. Compose does not run these |
| `proxy/internal/scanner/bindata/embed.go` and `proxy/cmd/tamga/main.go` (the scanner service does the same at `proxy/cmd/scanner-service/main.go`) | The BIN list is compiled into the binary. `TAMGA_BIN_DB_PATH` is read only when that embedded load fails, and then it is a local file, not a URL | A new list means a new proxy image. There is no feed to disable. Card detection still runs if the list is missing; issuer fields are then empty |
| `proxy/internal/scanner/linkscan/hosts.go` | The protected-host list is the slice in that file. The comment says nothing is downloaded. Operator hosts come from the policy | Add names under `output_rules.links` in the policy, or change the slice and rebuild. There is no remote feed |
| `proxy/internal/scanner/langid/langid.go` | lingua-go models are compiled in (`WithPreloadedLanguageModels`). `proxy/internal/scanner/language.go` loads them into memory when the policy turns the check on. No download | Leave the language section off and they are not loaded. They still do not need a network when they are |
| `dashboard/app/layout.tsx` | `next/font` downloads the faces at image build and serves them from the console image | Nothing to preload at run time |
| `proxy/Dockerfile` and `proxy/cmd/scanner-service/Dockerfile` | `go mod download`, and `wget` of `grpc_health_probe`, run at image build | Both are inside the image after `bundle.sh` |
| `scripts/bench/compare.py` | A benchmark tool. `hf_hub_download` runs only when someone runs that script | Not started by Compose |

Pricing is the list compiled into the proxy (`proxy/internal/api/billing.go`
uses `internal/pricing`). It is not fetched.
