# Contributing to ClipVault

Thank you for your interest in contributing to **ClipVault**! All contributions, from bug reports and tests to documentation and features, are welcome.

## Local Setup

```bash
git clone https://github.com/Shubham-Mohite7/ClipVault.git
cd ClipVault
npm ci
```

Copy `.env.example` to `.env` if you need to test Google OAuth or Drive features locally. Never commit `.env` files, tokens, or credentials.

## Running Tests

```bash
npm test
```

Tests use Node's built-in test runner (`node --test`) and cover files under `test/`.

## Pull Request Guidelines

1. Check open issues (including #3) and comment before starting so efforts do not overlap.
2. Keep each pull request focused on a single fix, feature, or test improvement.
3. Run `npm test` locally and include the result in your PR description.
4. Match the existing code style and avoid unrelated formatting changes.

## Questions & Ideas

Feel free to open a thread in [Discussions](https://github.com/Shubham-Mohite7/ClipVault/discussions) or comment on an existing issue.
