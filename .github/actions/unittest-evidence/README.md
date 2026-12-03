# Offline unittest evidence

This action discovers the checked-out caller repository's `tests` directory
by default. Set `test-directory` to a relative path inside the checkout for a
caller whose unittest suite lives in a subdirectory. It
runs its offline Python unittest suite, and publishes JUnit and
`provenance.json` for the selected run and Python version.

Check out the caller's event revision at the workspace root with credentials
persistence disabled. Select Python before calling the action. Keep the
caller's job permissions read-only and use ordinary push or pull request
events for these tests. The action checks the commit and the tracked files
before discovery. By default the selected revision is the workflow event SHA.
If a caller explicitly checks out the pull request head to test that revision,
pass the same full commit SHA as `checkout-revision`. The receipt names the
tested commit and the workflow run separately.

If a fixture writes a job summary, set `suppress-step-summary: "true"` to
keep the summary variable out of the unittest process and its child processes.
Other workflow steps retain their own summary access.

```yaml
- uses: SAAF-Project/data-not-instructions/.github/actions/unittest-evidence@FULL_COMMIT_SHA
  with:
    python-version: ${{ matrix.python }}
```

Pin the full reviewed commit of this action. The matrix value is the selected
major and minor Python version. The optional `artifact-prefix` keeps artifact
names distinct if a workflow uses several suites. The default name is
`unittest-evidence-python-<version>`.

New artifacts are kept for 14 days by default. To retain future artifacts for
90 days, pass `artifact-retention-days: "90"` when the caller's GitHub policy
permits that duration. The input accepts whole days from 1 to 400. GitHub applies
the repository and organization limits, including the 90-day public repository
maximum. Existing artifacts keep the expiry date assigned when they were created.

The archive records named test outcomes, without error traces or captured
output. A test failure keeps its failing process status. An empty or entirely
skipped suite supplies no passing evidence. Check the actual job outcome and the
receipt together, including the repository, revision, run, attempt and XML
checksum. A missing or skipped test leaves any criterion that requires it
unassessed. Apply criterion mappings in the caller repository.

AI assisted with extracting this action for the SAAF symposium on 8 December 2026.
