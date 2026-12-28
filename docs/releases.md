# Check a release

Each release has signed container images for `amd64` and `arm64`, a Python package, and a software bill of
materials (SBOM, in SPDX format) for each. They are built on GitHub from the tagged commit. There is no
signing key that could be stolen: the signature names the workflow that made it.

In these commands, replace `v0.4.0` with the version that you check.

## Images

With [cosign](https://docs.sigstore.dev/cosign/system_config/installation/):

```bash
cosign verify ghcr.io/gabrielstonedelza/gatehold:v0.4.0 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/gabrielstonedelza/[^/]+/\.github/workflows/release\.yml@refs/tags/v'
```

The console is `ghcr.io/gabrielstonedelza/gatehold-web`. This shows what an image contains:

```bash
docker buildx imagetools inspect ghcr.io/gabrielstonedelza/gatehold:v0.4.0 --format '{{ json .SBOM }}'
```

## Python package

Download the `.whl` file from the release, check it with the [GitHub CLI](https://cli.github.com), and
install it:

```bash
gh attestation verify gatehold-0.4.0-py3-none-any.whl --owner gabrielstonedelza
pipx install ./gatehold-0.4.0-py3-none-any.whl
```
