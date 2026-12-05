# Releasing

Releases are published to PyPI through GitHub Actions OIDC trusted publishing.
No PyPI password or long-lived API token is stored in the repository.

## One-time PyPI setup

In the PyPI project settings for `pwrot`, add a GitHub trusted publisher:

```text
Owner:          abhishekkgarala
Repository:     pwrot
Workflow name:  publish.yml
Environment:    (leave blank)
```

The workflow file is `.github/workflows/publish.yml`. The PyPI workflow name
must match `publish.yml` exactly.

## Release flow

1. Update `version` in `pyproject.toml`.
2. Update `__version__` in `src/pwrot/__init__.py`.
3. Add a dated section to `CHANGELOG.md`.
4. Run the local release checks:

   ```bash
   ruff check src tests
   python -m unittest discover -s tests
   python -m build
   twine check dist/*
   ```

5. Commit and push `main`.
6. Create an annotated tag and push it.
7. Publish a GitHub Release for the tag.

Publishing the GitHub Release triggers `.github/workflows/publish.yml`, which:

- checks out the release tag
- runs lint and tests
- builds the wheel and sdist
- validates both with `twine check`
- publishes to PyPI using a short-lived OIDC token

A manual `workflow_dispatch` run is also available. A version that already
exists on PyPI cannot be uploaded again, so configure and test trusted
publishing with the next version.
