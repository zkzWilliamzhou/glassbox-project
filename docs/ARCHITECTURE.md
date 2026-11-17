# Architecture

## Layers

```
cli.py            argument parsing, exit codes
   |
runner.py         parses target argv, builds private workspace, spawns launcher, reads events
   |
bootstrap.py      runs INSIDE the child: builds index, installs hook, writes raw JSONL
   |
manifest.py       normalizes events, resolves provenance, redacts, checksums, writes artifact
   |
diff.py / policy.py / render.py / blame
```

Dependency direction is one way. `bootstrap.py` imports nothing from the rest of the package except a small constant module, because it executes in a child process where the package may not be importable.

## The seam

The event file is the seam between child and parent. Its schema is versioned and private. Tests exercise the public CLI and the manifest artifact, not the JSONL layout. That lets the architecture pass deepen the internals without touching a test.

## Event table

| Audit event | Capability kind | Notes |
|---|---|---|
| `open` | `file.read`, `file.write` | mode decides; append counts as write |
| `os.remove`, `os.rmdir`, `os.rename`, `os.mkdir`, `os.chmod`, `os.chdir` | `file.delete`, `file.write`, `file.meta`, `cwd.change` | |
| `socket.connect`, `socket.bind` | `net.connect`, `net.bind` | address normalized, host redacted |
| `socket.getaddrinfo` | `net.dns` | resolution attempted, not proof of transfer |
| `urllib.Request` | `net.request` | request constructed, not proof of transfer |
| `subprocess.Popen`, `os.system`, `os.posix_spawn`, `os.spawn*` | `proc.exec` | degrading event |
| `os.exec*` | `os.exec` | degrading event |
| `os.fork`, `os.forkpty` | `proc.fork` | degrading event |
| `import` | `import.<top-level>` | deduplicated, low severity |
| `ctypes.dlopen`, `ctypes.dlsym`, `ctypes.call_function` | `native.load` | degrading event |
| `sys.addaudithook` | `monitor.hook-added` | degrading event |
| `glassbox.probe` | internal | verification only |

Unsupported events are counted in `events_unhandled` and dropped.

## Provenance resolution order

1. Exact file ownership from the child's distribution index built from `dist.files`.
2. Top-level module name from the frame's `__name__`, resolved through `packages_distributions()`.
3. Site-packages prefix match against the index.
4. Otherwise `stdlib`, `target`, or `unmapped`.

Two or more candidates produce `ambiguous` with the list. No candidate produces `unmapped`. A stack with no usable Python frame produces `no-python-frame`.

## Coverage model

`boot_complete`, `probe_ok`, `shutdown_complete`, `end_marker`, `truncated`, `degrading_events`, and `child_transitions` combine into `coverage.status`: `complete` or `incomplete`. `check` requires `complete` unless the policy names an allowed degradation.
