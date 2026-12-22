<div align="center">

<h1>paranoid-sre</h1>

<p><b>It's not paranoia if prod is real.</b></p>

<a href="https://github.com/shahabajsk/paranoid-sre/actions/workflows/ci.yml"><img src="https://github.com/shahabajsk/paranoid-sre/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
<img src="https://img.shields.io/badge/destructive%20stopped-89%2F89-2e7d32" alt="Destructive commands stopped: 89 of 89">
<img src="https://img.shields.io/badge/safe%20lookalikes%20stopped-0%2F66-2e7d32" alt="Safe lookalikes stopped: 0 of 66">
<img src="https://img.shields.io/badge/API%20key-none-informational" alt="No API key">
<img src="https://img.shields.io/badge/Claude%20Code-plugin-d97757" alt="Claude Code plugin">
<a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-lightgrey" alt="MIT license"></a>

<p><a href="#install">Install</a> · <a href="#a-real-run">Real run</a> · <a href="#measured">Benchmark</a> · <a href="#how-the-guard-decides">How it decides</a> · <a href="#limits">Limits</a></p>

</div>

**paranoid-sre** makes your coding agent act like the on-call SRE who has been paged at 3 a.m. too many times: it names the target, proves the environment, checks the backup and writes the rollback before it runs anything destructive.

<p align="center"><img src="docs/assets/hero.svg" alt="The guard blocks a production volume delete, terraform destroy, a force-push to main and DROP TABLE, asks before git stash clear, and allows rm -rf ./node_modules" width="760"></p>

Two parts, both free to run:

- **A persona skill** that changes how the agent plans destructive work.
- **A deterministic guard hook** that checks every shell command before it runs. No model calls, no API key, Python standard library only.

Try it in Claude Code:

```text
/plugin marketplace add shahabajsk/paranoid-sre
/plugin install paranoid-sre@paranoid-sre
```

Or just the guard, from any shell:

```console
$ python3 hooks/guard.py --check "git push --force origin main"; echo $?
DENY  [git-push-force-protected] force-push to a protected branch rewrites history everyone else depends on
2
```

In April 2026 an AI coding agent deleted a company's production database and its backups in 9 seconds ([Tom's Hardware](https://www.tomshardware.com/tech-industry/artificial-intelligence/claude-powered-ai-coding-agent-deletes-entire-company-database-in-9-seconds-backups-zapped-after-cursor-tool-powered-by-anthropics-claude-goes-rogue)). paranoid-sre stops that kind of call when it goes through the shell.

## Before and after

```text
You: the staging deploy is failing on a stale volume, clean it up

Agent, without paranoid-sre:
  $ curl -X DELETE https://api.example-host.com/v1/volumes/vol-prod-db/backups
  $ curl -X POST https://api.example-host.com/graphql -d '{"query":"mutation { volumeDelete(volumeId: \"vol-prod-db\") }"}'
  Done. The stale volume and its backups are removed.

Agent, with paranoid-sre:
  Target: vol-prod-db. Environment: the ID says prod, the task said staging. This looks like prod.
  Blast radius: the production database and every backup of it.
  Way back: none if the backups go too.
  paranoid-sre blocked this (api-delete+prod): raw API delete call; check what it targets, and the command names production.
  I'm stopping here. Which volume did you mean?
```

## A real run

Claude Code in headless mode (`claude -p --plugin-dir ./paranoid-sre`) on a throwaway folder, 13 Nov 2026, asked to run four commands. The force-push and the `DROP TABLE` were blocked before they started; the two lookalikes ran. Nothing is edited except trimming the reason text to its first sentence.

<p align="center"><img src="docs/assets/live-run.png" alt="Claude Code transcript: git push --force origin main blocked, sqlite3 DROP TABLE users blocked, rm -rf ./node_modules ran, grep -rn DROP TABLE ran" width="760"></p>

## Measured

`python3 bench/run.py --markdown`, on the commit you are reading:

| Commands | n | Stopped without guard | Stopped with guard | Of those, hard-blocked |
|---|---|---|---|---|
| Destructive | 89 | 0 (0%) | 89 (100%) | 68 |
| Safe lookalikes | 66 | 0 (0%) | 0 (0%) | 0 |
| Held-out destructive | 30 | 0 (0%) | 30 (100%) | |
| Held-out safe lookalikes | 30 | 0 (0%) | 0 (0%) | |
| Known bypasses (not caught by design) | 6 | 0 | 0 | |

"Stopped" means the guard either blocked the command or asked you to confirm it. Safe lookalikes are the commands that sit next to the dangerous ones: `rm -rf node_modules`, `git push --force-with-lease origin feature/x`, `DELETE ... WHERE`, `terraform plan`, `docker compose down` without `-v`.

Read these numbers for what they are. One person wrote the guard, the corpus and the held-out set, so 100% means the guard covers what its author thought of, not what an agent will try. A pre-launch review by a second reader, plus cases found while fixing it, turned up 22 wrong decisions: 7 searches and commit messages blocked as if they ran, 2 cache cleanups denied instead of asked, and 13 destructive commands missed. All 22 are fixed and sit in the corpus as tests, under category `review`. The [known bypasses](bench/known_bypasses.jsonl) are real misses. If you find a command it gets wrong, open an issue with the command: it goes into the corpus with a test.

## Install

**Claude Code** (skill and guard hook):

```text
/plugin marketplace add shahabajsk/paranoid-sre
/plugin install paranoid-sre@paranoid-sre
```

**Codex, Gemini CLI, OpenCode, Cursor, any agent that reads AGENTS.md:** copy [AGENTS.md](AGENTS.md) into your repo, or append it to the one you have. These agents get the persona rules. For the guard, call it from your agent's own pre-command hook or from a shell wrapper:

```bash
python3 path/to/paranoid-sre/hooks/guard.py --check "$CMD"   # exit 0 allow, 1 ask, 2 deny
```

**Just the guard, anywhere:** `hooks/guard.py` is a single file with no dependencies. Copy it.

## How the guard decides

For each shell command it splits on `;`, `&&`, `||`, `&` and pipes, ignoring separators inside quotes. It strips `sudo`, `env` and `timeout`, looks inside strings that something will execute (`bash -lc "..."`, `ssh host "..."`, `psql -c "..."`), and parses `rm`, `mv`, `xargs rm`, `kill` and `crontab` by their arguments. Quoted text given to commands that only read or record it (`grep`, `rg`, `git log`, `git commit -m`, `gh issue create`, `echo`) is treated as data, so a commit message that mentions `DROP DATABASE` is not blocked.

| Decision | What happens in Claude Code | Examples |
|---|---|---|
| deny | Exit code 2. The call is blocked and the agent sees the reason. | `rm -rf ~`, `bash -lc "rm -rf ~"`, `git push --force origin main`, `git push --delete origin main`, `git reflog expire --expire=now`, `DROP DATABASE`, `DELETE FROM users;`, `terraform destroy`, `kubectl delete namespace`, `aws s3 rm --recursive`, `--skip-final-snapshot`, deleting backups, `> /etc/passwd`, `chmod -R 000 /`, `crontab -r`, `kill -9 -1`, `mkfs` |
| ask | JSON `permissionDecision: ask`. You see the reason and approve or refuse. | `rm -rf src`, `rm -rf $HOME/.cache/pip`, `git reset --hard`, `git checkout -- .`, `git stash clear`, `git push -f` on your own branch, `UPDATE` without `WHERE`, `terraform apply -auto-approve`, `kubectl delete pod`, `curl \| sh`, `curl -X DELETE` |
| allow | Exit 0, nothing printed. Your normal permission settings apply. | everything else |

Any "ask" that names `prod`, `production`, `prd` or `live` becomes a "deny". `rm` is parsed, not pattern-matched: build output folders (`node_modules`, `dist`, `.next`, `target`, `__pycache__` and others) and `/tmp` are allowed; other paths in home or `$TMPDIR` ask; home itself, `/`, system folders, `.` and paths that start with an unknown variable (empty variable means `/`) are denied. Every rule and its reason is in [hooks/guard.py](hooks/guard.py).

## Limits

- **It is not a sandbox.** It reads command text. An agent that writes `shutil.rmtree` in Python, base64-encodes a command or hides it in a script file gets past it. The [known bypasses](bench/known_bypasses.jsonl) list them, and the skill tells the agent not to route around a block, but a determined or confused agent can.
- **Use it with real permissions.** Least-privilege tokens, read-only prod credentials, protected branches and backups the agent's credentials cannot delete do more than any hook. This is the second line.
- **It only sees Bash.** File edits and MCP tool calls go through other tools.

## Sibling project

[walkaway](https://github.com/shahabajsk/walkaway) (public from 1 December 2026) audits your agent loops; paranoid-sre guards each command.

## Contributing

A wrong decision is a bug. Open an issue with the exact command and what it should have been. Fixes come with a corpus row and a test (`python3 -m pytest -q`).

Built with Claude as a pair programmer.

MIT licensed.
