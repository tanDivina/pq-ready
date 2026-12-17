# PR branch: feature/partner-encryption

This folder is the second branch for the merge-check demo. It holds one modified file
at the same relative path as in the base repo, plus the diff.

- Base file: `services/api-gateway/src/auth/keys.ts`
- Head file: `pr-change/services/api-gateway/src/auth/keys.ts`
- Diff: `pr-change/feature-partner-encryption.diff`

The change (ticket PAY-1093, invented) adds per-partner RSA-4096 keys and RSA-OAEP
encryption of card-on-file updates. That is new quantum-vulnerable crypto protecting
long-lived card data, so the PQ Ready merge check should block it and the PR card
should suggest ML-KEM-768 (FIPS 203) with a hybrid X25519 combiner instead.

## Make it a real branch in Bitbucket

From a copy of `demo-repo` that has been pushed to Bitbucket as its own repository
(do not include `pr-change/` in the pushed copy):

```sh
git checkout -b feature/partner-encryption
cp /path/to/demo-repo/pr-change/services/api-gateway/src/auth/keys.ts services/api-gateway/src/auth/keys.ts
git commit -am "PAY-1093: encrypt partner card-on-file updates"
git push -u origin feature/partner-encryption
```

Or apply the diff: `git apply /path/to/demo-repo/pr-change/feature-partner-encryption.diff`.

Expected merge-check result: two added findings (lines 37 and 46 of the head file),
zero removed. See the "PR branch" table in `EXPECTED.md`.
