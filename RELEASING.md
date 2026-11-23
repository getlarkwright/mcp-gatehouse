# Releasing

npm publishing runs from GitHub Actions (`.github/workflows/publish.yml`) through npm trusted
publishing. No npm token is stored in the repo or in GitHub secrets.

## Each release

1. Bump `version` in `package.json` (and the version in the README install line), then commit and push to `main`.
2. Wait for CI to pass.
3. Publish a GitHub release whose tag is `v` plus that version, for example `v0.2.1`.
   The publish workflow runs the tests, checks that the tag matches `package.json`, and runs `npm publish`.
   Prereleases are skipped.
4. Check it: `npm view mcp-gatehouse version` and `npx -y mcp-gatehouse@<version> --version` from an empty folder.

## One-time npm setup

On npmjs.com, open the package's **Settings → Trusted Publisher**, choose **GitHub Actions**, and enter:

| Field | Value |
| --- | --- |
| Organization or user | `getlarkwright` |
| Repository | `mcp-gatehouse` |
| Workflow filename | `publish.yml` |
| Environment | (leave empty) |

Allow direct `npm publish`. The fields are case-sensitive, and npm does not check them when you save;
a mistake shows up only as an `ENEEDAUTH` error at publish time.

npm expires a new trusted publisher that has not published within 2 days, so add it shortly before a release.
Once one release has gone out this way, set **Publishing access** to
"Require two-factor authentication and disallow tokens". Trusted publishing keeps working with that setting.
