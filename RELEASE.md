# Release Guide

## 1. Update the Version

Update the version in `pyproject.toml` and document the changes in `CHANGELOG.md`.

## 2. Test and Build

```bash
python -m pip install --upgrade build twine
python -m unittest discover -s tests -v
python -m build
python -m twine check --strict dist/*
```

## 3. Publish to PyPI

Ensure the `dist` directory contains only the intended release artifacts.

```bash
python -m twine upload -u __token__ dist/*
```

## 4. Verify the Release

```bash
python -m pip install --upgrade leoauth
```