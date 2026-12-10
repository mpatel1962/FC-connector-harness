# Contributing

Thank you for helping. This project has one hard rule.

Everyone who takes part follows the [code of conduct](CODE_OF_CONDUCT.md).

## Read-only only

Pull requests that add any of the following are rejected, whatever the reason:

- writing values, tags, registers, coils, signals or variables;
- forcing or unforcing points;
- downloading, uploading-and-replacing, or deleting programs, blocks or files;
- changing controller, robot or server modes (run, stop, start, reset, operating mode);
- calling methods, services or functions on a device other than reads;
- options that turn off certificate verification or follow redirects.

The test suite scans the package source for write calls and fails the build when it finds
one. Do not weaken that scan, a timeout, the poll floor or the safety wording to make a test
pass.

## How to contribute

1. Open an issue first for anything larger than a small fix.
2. Use synthetic test data only: loopback or documentation (TEST-NET) addresses, made-up tag
   names, no credentials, no captures from real sites.
3. Add tests that use the standard library `unittest` module. Run them with:

   ```
   PYTHONPATH=src python -m unittest discover -s tests -t .
   ```

4. Keep the record contract and the address grammars stable. A change to either needs an issue
   and a clear reason.

By contributing you agree that your contribution is licensed under the Apache License 2.0.
