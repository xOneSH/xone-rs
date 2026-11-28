# Branch protection for `main` (#593)

The repository already:

- checks commit identity and the three B7 trailers in CI (`ci/check-commits.sh`, fixtures in `ci/test-check-commits.sh`)
- ships `.github/PULL_REQUEST_TEMPLATE.md` with consensus evidence rows
- states B7, scope and conduct in `CONTRIBUTING.md`

A person with admin rights on `XDCIndia/xOneRS` still has to turn protection on. Until that is done, `ci/check-branch-protection.sh` exits 1.

## Checklist (human)

1. Protect `main` with **required** checks `check` and `assurance` (the two jobs in `.github/workflows/ci.yml`).
2. Disallow direct pushes and force pushes. Require a pull request.
3. Confirm:

```
gh api repos/XDCIndia/xOneRS/branches/main --jq .protected
# true
gh api repos/XDCIndia/xOneRS/branches/main/protection --jq '.required_status_checks.contexts'
# ["check","assurance"]  (names as GitHub reports them)
```

4. Merge a deliberately failing check once on a throwaway branch and confirm GitHub blocks the merge.
