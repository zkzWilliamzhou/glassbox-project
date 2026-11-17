# Security policy and acceptable use

## The boundary

Glassbox observes CPython audit events inside one interpreter. It is a development-time evidence tool. It is not a sandbox, not an intrusion detector, and not a malware analysis environment.

CPython documents that hooks added with `sys.addaudithook` are unsuitable for implementing a sandbox. Malicious code can bypass them through native extensions, `ctypes`, `os.fork`, `exec`, or by starting another interpreter. Do not run untrusted code under Glassbox on a host that holds credentials you care about.

## What the manifest may contain

Even after redaction, a manifest can reveal environment variable names, file paths, command names, installed module names, and stable hashes of hosts. Treat it as sensitive. The default output directory is created with mode 0700 and files with mode 0600.

Glassbox never writes environment variable values, file contents, request bodies, headers, URLs, or full command argument vectors into a manifest. Non-loopback hosts become `host:<sha8>` unless you pass `--show-hosts`.

## Fail-closed rules

`glassbox check` refuses a run when any of these hold:

- the manifest has no end marker or its checksum does not match;
- the hook installation probe failed;
- the target used `-E`, `-I`, or `-S`, or the launcher could not confirm it ran first;
- the event budget was exceeded and events were truncated;
- the run recorded an uninstrumented process transition, a native library load, a fork, or a late hook registration;
- an observed capability has no resolved attribution and the policy does not allow that;
- the schema version, interpreter, or platform changed while the policy pins them.

## Dual use

You can use Glassbox to fingerprint a host, enumerate installed packages, or profile a third-party package. Do not do that without authorization. Glassbox does not contact remote endpoints, does not upload manifests, and does not read policy files from the target's repository or from a URL.

## Reporting a problem

Open an issue with the manifest schema version, your interpreter version, and a minimal reproducer. Do not attach a manifest that contains real hostnames or paths from a private system.
