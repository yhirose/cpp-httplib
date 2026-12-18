# Security Policy

## Reporting a vulnerability

Please report vulnerabilities privately through
[GitHub's private vulnerability reporting](https://github.com/yhirose/cpp-httplib/security/advisories/new),
not in a public issue.

Before you report:

- Reproduce the problem on the latest `master`. Fixes land often, and a
  problem found in an older release may already be fixed.
- Include a minimal program, the steps to run it, and the build options you
  used (TLS backend, `CPPHTTPLIB_*` macros, compiler flags).
- Say who the attacker is and what they gain, in the terms of the principles
  below.
- If a tool or an LLM found the problem, check its findings yourself before
  you send them, and keep the report short.

## Supported versions

Security fixes go into the next release. Older releases are not patched.

## What counts as a vulnerability

cpp-httplib is a library: the application decides where to listen, which
hosts to connect to, and how to configure it. We judge every report by the
principles below, in order. The examples under them are not a complete list;
a case that no example covers is decided by the principles. A report that
does not pass them may still be a bug, and is welcome as a regular issue or
pull request.

### 1. The attacker holds one of these positions

- A client of a `Server`, unauthenticated, sending arbitrary bytes.
- A server or proxy that a `Client` connects to, including one reached by a
  redirect.
- A network attacker between the two ends of a TLS connection. On the client
  side, this assumes certificate verification is on.

### 2. The documentation decides first

Where the documentation promises a security property, a way around it is a
vulnerability. For example, the static file server promises to reject a
symlink that leads outside its mount point.

Where the documentation states a limit of the design, that limit is not a
vulnerability. For example, a connection holds a worker thread while it is
served, so enough slow connections can occupy every thread
([Default thread pool support](README.md#default-thread-pool-support)).

### 3. The application's part is the application's

Harm that follows from a choice the application made is not a vulnerability:
turning off certificate verification, raising or removing a limit, choosing
the hosts to connect to and how to route to them, or writing a route pattern.
Neither is harm from a duty the library leaves to the application, such as
authenticating requests, escaping values before logging or displaying them,
or deciding which hosts an attacker may name.

A choice covers only what it obviously implies. Building with
`CPPHTTPLIB_NO_EXCEPTIONS`, for example, does not make a crash acceptable.

Bugs inside a dependency, such as a TLS backend or a compression library,
belong upstream. How cpp-httplib uses it is ours.

### 4. The attacker gains something they could not already do

Each position can already do a great deal:

- A client can open connections, send requests as fast as the network allows,
  keep a connection open until the timeouts end it, and make the server do the
  work its handlers do for any request.
- A server or proxy can send anything or nothing, as slowly as it likes, see
  everything the client sends it, and keep the client busy for as long as it
  likes.
- A host name can point wherever its DNS points.
- A network attacker can drop, delay, or reset a connection.

A report is a vulnerability when it lets the attacker go beyond that. For
example: crash the process or corrupt its memory, make memory grow without
bound past the documented limits, make a `Server` do work far out of
proportion to the request, change how another request is read, learn
credentials meant for another origin, read files outside a mount point, or
get past certificate verification.

### 5. It can hurt real users

The harm must be reasonably likely in the way applications actually use the
library. A scenario that only shows that a bug could matter, or that needs an
unusual chain of conditions to come together, is not enough.

A change that would only help after another protection has already failed is
defense in depth, not a vulnerability fix. We may still make it.

## Severity

The same harm weighs more from some positions than from others. A `Server`
crashed by any client that can reach it is more severe than a `Client` crashed
by a server it chose to connect to; both are vulnerabilities.
