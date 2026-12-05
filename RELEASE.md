# PyPI release guide

Run commands from the repository root (the directory containing pyproject.toml).
This archive contains packaging and documentation files only. Copy them into the
existing repository root, preserving your Git history, audited source and tests.
Review the diff and commit the intended files. Keep local test.py private if it
contains real credentials. Remove obsolete precautionary attribution files from
the previous packaging draft only after confirming source provenance.

## 1. Approve the release metadata and terms

- `0.1.0rc1` is a proposed release-candidate version. Confirm the name `leoauth`
  is available or belongs to your account on both indexes. It has not been reserved.
- LICENSE contains proposed personal/noncommercial use terms and requires a
  separate written agreement for commercial use, including internal business use.
  Redistribution of proprietary code requires permission. Confirm the actual
  legal rights holder (LeoManage may be a trading name), copyright, terms and
  commercial agreement with qualified counsel before any public upload.
- Confirm that the distributed code is independently written, or retain any
  legally required third-party notices and update the license metadata as needed.
  This packaging draft assumes no third-party source is incorporated.
- For commercial licensing details, contact https://leomanage.com or
  hello@leomanage.com.
- Confirm the private vulnerability-reporting contact and support policy.
- Resolve the audit's release gates for production, including independent RAK
  review and actual client integration tests. Test supported Python versions
  (source requires 3.10+, only 3.13.5 was tested here). Do not claim certification.

## 2. Test and build locally (Linux/macOS)

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip build twine
python -m unittest discover -s tests -v
python -m compileall -q leoauth
rm -rf build dist leoauth.egg-info
python -m build
python -m twine check --strict dist/*
```

On Windows use `py -m venv .venv`, activate with `.venv\Scripts\Activate.ps1`,
and remove stale build directories using the equivalent PowerShell commands.
Build tools are developer-only; the SDK has no runtime dependencies.

Expected output for the proposed version:

- `dist/leoauth-0.1.0rc1-py3-none-any.whl`
- `dist/leoauth-0.1.0rc1.tar.gz`

Inspect both archives for expected package modules and license notices and for
absence of private keys, local tests, tokens and real credentials.

## 3. Install and test the wheel in a clean environment

```bash
python -m venv /tmp/leoauth-wheel-check
/tmp/leoauth-wheel-check/bin/python -m pip install --no-deps dist/leoauth-0.1.0rc1-py3-none-any.whl
(cd /tmp && /tmp/leoauth-wheel-check/bin/python -I -c 'import leoauth; from importlib.metadata import version; s=leoauth.otp.generate_secret(); assert leoauth.otp.verify(s, leoauth.otp.at(s, 59), timestamp=59); print(version("leoauth"))')
```

Repeat the tests across all Python versions you intend to support. Build the
wheel from the source distribution as well and exercise it in a clean environment.

## 4. TestPyPI (after licensing approval)

Create an account at https://test.pypi.org/ and enable account security including
2FA. Create an API token. Use Twine's interactive prompt rather than putting a
token in the command or repository. TestPyPI is public and separate from PyPI.

```bash
python -m twine upload --repository testpypi -u __token__ dist/*
```

In a fresh virtual environment, verify the uploaded distribution:

```bash
python -m pip install --index-url https://test.pypi.org/simple/ --no-deps --pre leoauth==0.1.0rc1
```

## 5. Publish to PyPI (after approval and release gates)

Create or sign in to https://pypi.org/, enable 2FA, and generate a PyPI API token
(separate from TestPyPI). An account-scoped token may be needed for the first
upload; use a project-scoped token thereafter. If using CI, prefer PyPI Trusted
Publishing. Publish only the reviewed artifacts for the intended release:

```bash
python -m twine upload -u __token__ dist/*
```

If releasing a candidate, users must opt in with `pip install --pre leoauth` or
pin `leoauth==0.1.0rc1`. When ready for stable, change version in pyproject.toml
(e.g. `0.1.0`), update CHANGELOG.md and SECURITY.md, rebuild from a clean tree,
retest, check and upload. PyPI does not allow reusing an uploaded file name;
use a new version for corrections. For stable releases, `pip install leoauth`.

References:
- https://packaging.python.org/en/latest/tutorials/packaging-projects/
- https://packaging.python.org/en/latest/guides/using-testpypi/
- https://packaging.python.org/en/latest/specifications/license-expression/
