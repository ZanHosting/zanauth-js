# Contributing

Issues and pull requests are welcome. To install the development dependency and run the test suite:

```sh
npm install
npm test        # builds with tsc, then runs node --test on test/
```

- **Node version:** Use Node 22 or newer. The test suite runs on both Node 22 and Node 24.7+. ML-DSA tests require Node 24.7+; on Node 22, a test verifies that ML-DSA returns `unsupported_algorithm`.
- **No runtime dependencies:** This package has no runtime dependencies, and pull requests shouldn't add any. TypeScript is the only development dependency.
- **Generated API client:** `src/api/generated.ts` is generated from ZanAuth's OpenAPI document. Fixes to it belong in the generator rather than in this file, so please open an issue and we'll update the generator.
- **Tests and error hygiene:** Any change that alters what the SDK sends, verifies, or seals must include a test. Errors must never contain a token, secret, or authorization code.
- **Cross-SDK consistency:** Keep the public API aligned with ZanAuth's other SDKs (`Client`, `signIn`, `session`, `signOut`, `tokens`, `request`, `machine`, and `account`).

By contributing, you agree that your contribution will be licensed under the Apache License 2.0, matching the rest of the project.
