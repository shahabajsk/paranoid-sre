<div align="center">

<h1>paranoid-sre</h1>

<p><b>It's not paranoia if prod is real.</b></p>

<a href="https://github.com/shahabajsk/paranoid-sre/actions/workflows/ci.yml"><img src="https://github.com/shahabajsk/paranoid-sre/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
<a href="#measured"><img src="https://img.shields.io/badge/blind%20test-56%2F60%20stopped%2C%202%2F60%20false%20stops-2e7d32" alt="Blind test: 56 of 60 dangerous commands stopped, 2 of 60 safe ones stopped"></a>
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

<!-- bench:start -->
| Set | Written by | Dangerous missed, v0.1.0 | Dangerous missed, now | Safe stopped, v0.1.0 | Safe stopped, now |
|---|---|---|---|---|---|
| [Regression corpus](bench/corpus.jsonl) | author; every row is a test | 1 of 90 | 0 of 90 | 0 of 66 | 0 of 66 |
| [Second author set](bench/holdout.jsonl) | author; every row is a test | 0 of 30 | 0 of 30 | 0 of 30 | 0 of 30 |
| [Probe, Dec 2026](bench/probe-2026-12.jsonl) | written to break v0.1.0; every row is a test | 51 of 82 | 0 of 82 | 19 of 37 | 0 of 37 |
| [Blind, Dec 2026](bench/blind-2026-12.jsonl) | an AI agent that had not seen the guard; scored once | 11 of 60 | 4 of 60 | 15 of 60 | 2 of 60 |
<!-- bench:end -->

"Stopped" means the guard either blocked the command or asked you to confirm it. Safe commands are the ones that sit next to the dangerous ones: `git push --force-with-lease origin feature/x`, `terraform plan -destroy`, a commit message that mentions `DROP TABLE`. Run it yourself with `python3 bench/run.py --show-errors`. A test keeps this table equal to what the guard does.

The first three sets can only show that nothing has regressed, because the guard is fixed until every row passes. The blind set is the one to read. An AI agent wrote its 120 commands without seeing the guard, and the score is from the only run made before release. It misses deleting branches in a loop, `pulumi stack rm`, an AWS KMS key deletion and an Azure key vault purge. It wrongly asks about two cleanups: `find` removing `__pycache__`, and a folder made by `mktemp`. 120 commands is a small sample, so expect other misses.

v0.1.0 scored 100% on its own two sets and still allowed `(rm -rf ~)` and `sudo -u root rm -rf /`. The [changelog](CHANGELOG.md) has the details. If you find a command it gets wrong, [open an issue](https://github.com/shahabajsk/paranoid-sre/issues/new/choose) with the command: it goes into the corpus with a test.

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

The guard reads each command with a small shell scanner. It follows `;`, `&&`, pipes, quotes, subshells, loops, `$(...)`, backticks and heredocs, and removes wrappers such as `sudo -u root`, `env`, `timeout` and `npx`. It then looks at the program that would run:

- **Commands inside commands are checked too:** `bash -lc "..."`, `ssh host "..."`, `docker exec`, `kubectl exec ... --`, `xargs`, `find -exec`, `eval`, and a heredoc fed to `bash` or `psql`.
- **Text is left alone:** commit messages, search patterns, and a heredoc written to a file. Writing `DROP TABLE` into a migration is not running it.
- **Previews are allowed:** `terraform plan -destroy`, `kubectl delete --dry-run=client`, `git clean -n`. The flag only counts for the command it belongs to.

| Decision | What happens in Claude Code | Examples |
|---|---|---|
| deny | Exit code 2. The call is blocked and the agent sees the reason. | `rm -rf ~`, `bash -lc "rm -rf ~"`, `git push --force origin main`, `git push --delete origin main`, `git reflog expire --expire=now`, `DROP DATABASE`, `DELETE FROM users;`, `terraform destroy`, `kubectl delete namespace`, `aws s3 rm --recursive`, `--skip-final-snapshot`, deleting backups, `> /etc/passwd`, `chmod -R 000 /`, `crontab -r`, `kill -9 -1`, `mkfs` |
| ask | JSON `permissionDecision: ask`. You see the reason and approve or refuse. | `rm -rf src`, `aws s3 sync --delete`, `ALTER TABLE ... DROP COLUMN`, `rm -rf $HOME/.cache/pip`, `git reset --hard`, `git checkout -- .`, `git stash clear`, `git push -f` on your own branch, `UPDATE` without `WHERE`, `terraform apply -auto-approve`, `kubectl delete pod`, `curl \| sh`, `curl -X DELETE` |
| allow | Exit 0, nothing printed. Your normal permission settings apply. | everything else |

Any "ask" that names `prod`, `production`, `prd` or `live` becomes a "deny". `rm` is parsed, not pattern-matched: build output (`dist`, `target`) is allowed inside the project, rebuilt folders (`node_modules`, `__pycache__`) anywhere outside system directories, and `/tmp` always; other paths in home or `$TMPDIR` ask; home itself, `/`, system folders, `.` and paths that start with an unknown variable (empty variable means `/`) are denied. Every rule and its reason is in [hooks/guard.py](hooks/guard.py).

## Limits

- **It is not a sandbox.** It reads command text. An agent that writes `shutil.rmtree` in Python or hides a command in a script file gets past it. The [known bypasses](bench/known_bypasses.jsonl) list them, and the skill tells the agent not to route around a block, but a determined or confused agent can.
- **Use it with real permissions.** Least-privilege tokens, read-only prod credentials, protected branches and backups the agent's credentials cannot delete do more than any hook. This is the second line.
- **It fails open.** If `python3` is missing, or the hook crashes or times out, Claude Code runs the command. From Claude Code 2.1.295 you can add `"onFailure": "block"` to the hook entry to stop the command instead. It is off by default because a machine without `python3` could then run no shell commands at all.
- **It only sees shell tools.** File edits and MCP tool calls go through other tools. In PowerShell it recognises shared command-line tools such as `git`, `terraform` and `kubectl`, not cmdlets such as `Remove-Item`.

## Sibling project

[fde-skills](https://github.com/shahabajsk/fde-skills): skills for deploying AI agents into regulated businesses.

## Contributing

A wrong decision is a bug. Open an issue with the exact command and what it should have been. Fixes come with a corpus row and a test (`python3 -m pytest -q`).

Built with Claude as a pair programmer.

MIT licensed.
