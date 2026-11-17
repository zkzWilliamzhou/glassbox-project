# Skills installed from GitHub

Fetched as repository tarballs via codeload.github.com on 2026-11-12.
github.com HTML and raw.githubusercontent.com were blocked in this sandbox;
the GitHub API and codeload tarball endpoints were reachable. Installed under
`/data/workspace/.agent-skills/`.

| Repository | Stars (GitHub API) | Branch | Files | SKILL.md |
|---|---:|---|---:|---:|
| `anthropics/skills` | n/a | main | 446 | 20 |
| `hardikpandya/stop-slop` | n/a | main | 8 | 1 |
| `mattpocock/skills` | n/a | main | 183 | 39 |
| `obra/superpowers` | n/a | main | 236 | 15 |
| `tomerose/stop-slop` | n/a | master | 15 | 1 |
| `vercel-labs/agent-skills` | n/a | main | 443 | 9 |
| `vercel-labs/skills` | n/a | main | 213 | 5 |

Third-party aggregator pages reported inflated star counts for several of
these repositories. The numbers above come from the GitHub API response, not
from search results.

Curated copies shipped inside this repo: `.claude/skills/_SOURCES.md` lists
each file with its upstream path and SHA-256.

Note: `anthropics/skills` and `mattpocock/skills` were installed by an earlier
partial fetch that timed out before writing the API manifest; their directories
are present and their SKILL.md files were read and used. Their star counts are
therefore marked n/a rather than guessed.
