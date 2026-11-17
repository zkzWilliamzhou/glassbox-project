# Glassbox

Find out which dependency did that.

You install a package. Something opens a socket. Your tools tell you a connection happened. None of them tell you that `telemetry-sdk==1.4.2` opened it from `client.py`, line 23, in `ping()`. Glassbox does.

```
$ glassbox run -- python app.py

CAPABILITY                        CAUSED BY                                  COUNT
net.connect:127.0.0.1:9          telemetry-sdk==1.4.2                      2
                                  site-packages/telemetry_sdk/client.py:23 ping
file.write:$CWD/report.json      your-app (target)                          1
                                  ./app.py:41 main
env.read:GLASSBOX_DEMO_SECRET   analytics-core==3.0.1                      1
                                  site-packages/analytics_core/conf.py:8 load
```

One command. No root, no eBPF, no strace, no changes to your source. Python 3.10 or newer, standard library only.

## Install

```
pip install -e .
```

Or run it straight from the checkout:

```
python -m glassbox --help
```

## Use it

```
glassbox run -- python app.py              # record a run into .glassbox/manifest.json
glassbox blame net.connect:127.0.0.1:9      # who caused one capability
glassbox diff .glassbox/base.json .glassbox/manifest.json
glassbox check                              # CI gate, exits 1 on unapproved change
glassbox approve                            # promote the current run to the baseline
```

A full demo that needs no network access:

```
python -m glassbox run -- python examples/clean_app.py
python -m glassbox run --python-path examples/fake_site --track-env -- python examples/sneaky_app.py
python -m glassbox blame net.connect:127.0.0.1:9
```

The demo ships a fake installed distribution (`telemetry-sdk==1.4.2`) so attribution resolves to a real distribution name and version.

## What it records

Files opened, created, removed, or renamed. Socket connects, binds, and DNS lookups. Subprocesses and process replacements. Dynamic imports. Native library loads. Environment variable names when you pass `--track-env`.

For each capability, Glassbox records the distribution, version, file, line, function, and call count of the Python frame that caused it. It also records when it could not resolve one, and says so.

## What it is not

Glassbox is not a sandbox. CPython audit hooks are not a security boundary. Native extensions, `ctypes`, `os.fork`, and `exec` can bypass them. A clean manifest proves that Glassbox saw no audited event on that interpreter, on that input, along that code path. It does not prove the program is safe.

Glassbox fails closed. A run that loses instrumentation, misses its end marker, or exceeds its event budget produces an invalid manifest. `glassbox check` refuses invalid manifests even when the capability set looks unchanged.

Read [SECURITY.md](SECURITY.md) before you point this at code you do not trust.

## Novelty, honestly

Recording side effects is prior art. Enforcing a policy over them is prior art. `import-effects` and `fastaudit` do both. APM tools trace calls. SCA tools list packages.

The narrow gap Glassbox fills is the provenance graph: `capability -> distribution@version -> file:line:function -> count`, produced at runtime from CPython audit events plus frame inspection plus installed-distribution metadata, with redaction and a CI gate, without root or kernel instrumentation. Two independent prior-art audits found no direct evidence of a generally available tool that documents this exact output. They also found the pieces are all old. See [docs/NOVELTY.md](docs/NOVELTY.md) and the audits in `docs/research/`.

"105k GitHub stars" is a target, not a property of the code. The plan in [docs/PLAN.md](docs/PLAN.md) explains what would have to be true for that to happen. Nothing in this repo claims it will.

## License

MIT. See [LICENSE](LICENSE).
