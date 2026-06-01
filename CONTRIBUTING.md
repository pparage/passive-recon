# Contributing

Thanks for your interest in improving passive-recon! Contributions are welcome.

## Getting started

1. Fork the repository and create a feature branch off `main`.
2. Install the development dependencies:
   ```bash
   pip install -r requirements-dev.txt
   ```
3. Make your change. Keep it focused and well scoped.

## Tests

Run the test suite before opening a pull request:

```bash
pytest -v
```

Some checks shell out to system tools (`dig`, `whois`, `curl`, `openssl`,
`nmap`). Tests use fixtures and do not require live network access, but please
add or update tests for any new parsing or detection logic.

## Style

- Target Python 3.10+.
- Follow the existing code style; see `.editorconfig`.
- Keep functions small and prefer pure, testable parsers.

## Pull requests

- Describe what changed and why.
- Reference any related issue.
- Ensure CI passes.

## Responsible use

This is a security assessment tool. Do not submit features designed to facilitate
unauthorized access or scanning of systems you do not own or control. See
`SECURITY.md` and the "Authorized use only" section of the README.
