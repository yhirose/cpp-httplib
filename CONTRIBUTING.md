# Contributing

Pull requests from outside contributors are not being accepted for now. Please [open an issue](https://github.com/yhirose/cpp-httplib/issues) instead. Bug reports are as welcome as ever.

Please use the issue forms. An issue that does not follow them, or a bug reported through the feature request form, may be closed with a request to file it again. Accounts that knowingly give false answers in the forms, by hand or through an agent, will be blocked.

A good bug report has:

- the smallest program that shows the problem, and the request or response that triggers it
- what you expected, and what happened
- the version or commit, and whether the latest `master` has the problem too
- the OS, the compiler, the TLS library and its version, and the `CPPHTTPLIB_*` macros you define
- how you found it: while using the library, or by reviewing, fuzzing or AI analysis
- where it matters in practice: who runs into it, doing what

If you already have a fix in mind, describe the idea in the issue, or link to a branch that has it.

## What gets fixed

A fix adds code that has to be maintained, so it has to be worth its cost. A problem is likely to be fixed if it comes up in ordinary use, or if a remote peer can cause it. One that needs unusual use by the application, and that the application can easily avoid, may be documented as a limitation or closed, even if it can be reproduced.

## Security

Please report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).
