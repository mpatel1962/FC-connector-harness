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

The read-only tests hold an exact list of the attribute names, imports and builtin calls
each package file may use; a list of write operation names that fails the tests wherever one
appears in package code; recording doubles that see every name the package reads, sets or
deletes on a protocol library or a socket, and every Modbus frame and HTTP request it sends;
and a pin for every function, class and module body. A change to the code of any package .py
file changes a pin, and the pull request shows it. Do not weaken these tests, a timeout, the
poll floor or the safety wording to make a test pass.

## Protected paths

The `protected-paths` check fails a pull request that changes, adds, removes or renames any
file other than a top-level `.md` file or a `.py` file in `src/connector_harness/`, until a
maintainer adds the `maintainer-approved` label. Any later change to the pull request fails the check
again until a maintainer removes and re-adds the label.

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
