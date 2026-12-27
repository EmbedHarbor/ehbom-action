# Release verification

## Review the CLI pins

The current action pins [ehbom v0.1.1](https://github.com/EmbedHarbor/ehbom/releases/tag/v0.1.1) at source commit `b7f8b9b19c20d2a4fdc3497568887ea401a8a7fd`. Verify this commit against the reviewed source and release tag before trusting a new manifest. Use a fresh temporary directory outside the checkout, GitHub CLI with attestation support and Bash on macOS or Linux.

```bash
set -euo pipefail
dist=$(mktemp -d)
repo=EmbedHarbor/ehbom
commit=b7f8b9b19c20d2a4fdc3497568887ea401a8a7fd
gh release download v0.1.1 --repo "$repo" --dir "$dist" \
  --pattern '*.tar.gz' --pattern '*.zip' --pattern 'SHA256SUMS' \
  --pattern 'provenance.sigstore.json'
gh attestation trusted-root > "$dist/trusted-root.jsonl"
for file in "$dist"/SHA256SUMS "$dist"/*.tar.gz "$dist"/*.zip; do
  gh attestation verify "$file" --repo "$repo" \
    --bundle "$dist/provenance.sigstore.json" \
    --custom-trusted-root "$dist/trusted-root.jsonl" \
    --signer-workflow "$repo/.github/workflows/packages.yml" \
    --source-ref refs/heads/main --source-digest "$commit" \
    --deny-self-hosted-runners
done
(cd "$dist" && shasum -a 256 -c SHA256SUMS)
cmp SHA256SUMS "$dist/SHA256SUMS"
TEST_RELEASE_DIRECTORY="$dist" python3 -B -m unittest discover -s tests -v
```

Stop on any unexpected mismatch. Confirm the manifest contains exactly six archives for Linux, macOS and Windows on x64 and ARM64. When deliberately updating the CLI, replace the pins with the independently verified manifest and update the version in `action.py`, tests, README, NOTICE and these instructions. Review any changes to profile coverage, gate decisions, exit codes, reporting fields or archive structure. See the [CLI release guide](https://github.com/EmbedHarbor/ehbom/blob/main/docs/releasing.md) for additional signature checks.

## Test and publish

1. Review the release diff for accidental user data, new permissions, mutable dependencies and changes to default behavior. Keep public examples synthetic.
2. Wait for **Validate action** on the exact commit. The workflow checks both Linux and Windows architectures and macOS Intel. Run it with the optional macOS ARM64 input enabled when available. If hosted capacity is unavailable, run the archive integration test on an Apple Silicon Mac and record that separately.
3. Test a consumer workflow with the full action commit SHA in a separate repository. Confirm format ALLOW, enforced BLOCK, advisory BLOCK and the JSON and optional SARIF outputs.
4. Publish a new immutable version tag, such as `v1.0.0`, for the tested commit. Use the corresponding major alias, such as `v1`, for compatible releases. Check both references and publish release notes with the pinned CLI version, behavior, supported platforms and any test gaps.
5. If a release is defective, warn users, recommend the prior reviewed commit and publish a corrected patch. Preserve published version tags and old release assets.
