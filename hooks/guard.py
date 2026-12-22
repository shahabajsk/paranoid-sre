#!/usr/bin/env python3
"""paranoid-sre guard: a deterministic PreToolUse hook for shell commands.

Reads a Claude Code hook event on stdin. For Bash and PowerShell calls it
inspects tool_input.command and decides:

  allow  exit 0, no output, the normal permission flow continues
  ask    exit 0, JSON on stdout asking the user to confirm
  deny   exit 2, reason on stderr, the call is blocked

CLI mode, for any agent or a git hook:

  python3 hooks/guard.py --check "rm -rf /"

prints ALLOW / ASK / DENY and exits 0 / 1 / 2. Use --explain instead of --check
to see the programs it found and the targets it read.

An ask becomes a deny when the command names production, or when the active
kubectl context, AWS profile or Terraform workspace does. Those are read from
local files and environment variables.

Python standard library only. No network, no model calls.
"""
from __future__ import annotations

import json
import os
import posixpath
import re
import stat
import sys
from dataclasses import dataclass, field
from urllib.parse import urlsplit

ALLOW, ASK, DENY = "allow", "ask", "deny"
RANK = {ALLOW: 0, ASK: 1, DENY: 2}

PROD_RE = re.compile(r"(?<![a-z0-9])(?:prod|production|prd|live)(?![a-z0-9])", re.I)  # vol-prod-db, app_prod, -n production

MAX_DEPTH = 12          # nested $(...), bash -c, ssh; deeper than this asks
MAX_COMMAND = 200_000   # characters; longer commands ask instead of being half read
MAX_STAGE = 20_000      # characters of one simple command given to the regex rules


@dataclass
class Verdict:
    decision: str
    rule: str = ""
    reason: str = ""

    def worse(self, other: "Verdict") -> "Verdict":
        return other if RANK[other.decision] > RANK[self.decision] else self


OK = Verdict(ALLOW)


# ---------------------------------------------------------------------------
# Reading the shell: a small scanner for the parts of the grammar that decide
# what runs and what is only text
# ---------------------------------------------------------------------------
@dataclass
class Stage:
    """One simple command in a pipeline."""
    raw: str = ""
    toks: list[str] = field(default_factory=list)
    redirects: list[tuple[str, str]] = field(default_factory=list)
    stdin: list[str] = field(default_factory=list)   # heredoc and here-string text


class TooDeep(Exception):
    pass


HEREDOC, HERESTRING = "<<", "<<<"
OPAQUE = "$(_)"         # stands for the output of a substitution we cannot know
FETCHED = "$(fetched)"  # the same, when it was downloaded
MADE_TEMP = "$(mktemp)"   # a folder or file that mktemp just made
PIPE_FETCHERS = {"curl", "wget", "fetch"}


class Scanner:
    def __init__(self, text: str):
        self.s = text
        self.nested: list[list[Stage]] = []  # pipelines found inside $(...), `...`, <(...) and (...)

    def parse(self, i: int = 0, end: str = "", depth: int = 0) -> tuple[list[list[Stage]], int]:
        """Returns the pipelines from i up to the closing `end`, and the index after it."""
        if depth > MAX_DEPTH:
            raise TooDeep
        s, n = self.s, len(self.s)
        pipelines: list[list[Stage]] = []
        pipe: list[Stage] = []
        st = Stage()
        raw: list[str] = []
        word: list[str] | None = None
        redirect = ""
        pending: list[tuple[Stage, str, bool, bool]] = []
        quoted = False

        def end_word():
            nonlocal word, redirect, quoted
            if word is None:
                return
            w = "".join(word)
            word = None
            if redirect == HERESTRING:
                st.stdin.append(w)
            elif redirect.startswith(HEREDOC):
                pending.append((st, w, redirect == "<<-", quoted))
            elif redirect:
                st.redirects.append((redirect, w))
            else:
                st.toks.append(w)
            redirect, quoted = "", False

        def end_stage():
            nonlocal st, raw, redirect
            end_word()
            redirect = ""
            st.raw = "".join(raw).strip()
            if st.raw or st.toks:
                pipe.append(st)
            st, raw = Stage(), []

        def end_pipeline():
            nonlocal pipe
            end_stage()
            if pipe:
                pipelines.append(pipe)
            pipe = []

        def push(text: str, shown: str | None = None):
            nonlocal word
            if word is None:
                word = []
            word.append(text)
            raw.append(text if shown is None else shown)

        def substitution(j: int) -> tuple[str, int]:
            inner, j2 = self.parse(j, ")", depth + 1)
            self.nested.extend(inner)
            return _literal_output(inner), j2

        while i < n:
            c = s[i]
            quoted = quoted or c in "\\'\""
            if c == "\\":
                if s[i + 1:i + 2] == "\n":
                    i += 2
                    continue
                push(s[i + 1:i + 2], s[i:i + 2])
                i += 2
            elif c == "'" or s.startswith("$'", i):
                j = i + (1 if c == "'" else 2)
                k = j
                while k < n and s[k] != "'":
                    k += 2 if (c == "$" and s[k] == "\\") else 1
                push(s[j:k], s[i:k + 1])
                i = k + 1
            elif c == '"':
                i += 1
                push("", '"')
                buf = []
                while i < n and s[i] != '"':
                    if s[i] == "\\" and i + 1 < n:
                        buf.append(s[i + 1] if s[i + 1] in '"\\$`' else "" if s[i + 1] == "\n" else s[i:i + 2])
                        i += 2
                    elif s.startswith("$(", i) and not s.startswith("$((", i):
                        out, i = substitution(i + 2)
                        buf.append(out)
                    elif s[i] == "`":
                        out, i = self._backtick(i, depth)
                        buf.append(out)
                    else:
                        buf.append(s[i])
                        i += 1
                push("".join(buf))
                raw.append('"')
                i += 1
            elif s.startswith("$((", i):
                k = s.find("))", i)
                k = n if k < 0 else k + 2
                push(s[i:k])
                i = k
            elif s.startswith("${", i):
                k = s.find("}", i)
                k = n if k < 0 else k + 1
                push(s[i:k])
                i = k
            elif s.startswith("$(", i):
                out, i = substitution(i + 2)
                push(out)
            elif c == "`":
                out, i = self._backtick(i, depth)
                push(out)
            elif s.startswith(("<(", ">("), i):
                out, i = substitution(i + 2)
                push(out)
            elif c == "(":
                if word and "".join(word).endswith("="):       # array=(a b)
                    k = s.find(")", i)
                    k = n if k < 0 else k + 1
                    push(s[i:k])
                    i = k
                elif re.match(r"\(\s*\)", s[i:i + 20]) and (word or st.toks):  # name() { ...; }
                    i = s.index(")", i) + 1
                    word, raw = None, []
                    st = Stage()
                else:
                    end_word()
                    inner, i = self.parse(i + 1, ")", depth + 1)
                    self.nested.extend(inner)
                    raw.append(OPAQUE)
            elif c == ")":
                if end == ")":
                    end_pipeline()
                    self._bodies(pending, i, depth)
                    return pipelines, i + 1
                end_pipeline()                                  # case pattern) or a stray one
                i += 1
            elif c == "\n":
                end_pipeline()
                i = self._bodies(pending, i + 1, depth)
                pending = []
            elif c in " \t\r":
                end_word()
                raw.append(" ")
                i += 1
            elif c == "#" and word is None:
                k = s.find("\n", i)
                i = n if k < 0 else k
            elif c == "&" and s[i + 1:i + 2] == ">":
                end_word()
                op = "&>>" if s.startswith("&>>", i) else "&>"
                raw.append(op)
                redirect = op.lstrip("&")
                i += len(op)
            elif c == ";" or c == "&" or s.startswith("||", i):
                end_pipeline()
                i += 2 if s[i:i + 2] in ("&&", "||", ";;") else 1
            elif c == "|":
                end_stage()
                i += 2 if s[i + 1:i + 2] == "&" else 1
            elif c in "<>":
                if word is not None and "".join(word).isdigit():
                    word = None                                 # 2> file
                end_word()
                m = re.match(r"<<<|<<-|<<|>>|>\||>&|<&|<>|<|>", s[i:i + 3])
                op = m.group(0)
                raw.append(op)
                i += len(op)
                redirect = ">" if op == ">|" else op
            else:
                push(c)
                i += 1
        end_pipeline()
        return pipelines, n

    def _backtick(self, i: int, depth: int) -> tuple[str, int]:
        j, buf = i + 1, []
        while j < len(self.s) and self.s[j] != "`":
            if self.s[j] == "\\" and j + 1 < len(self.s):
                buf.append(self.s[j + 1])
                j += 2
            else:
                buf.append(self.s[j])
                j += 1
        inner = Scanner("".join(buf))
        pipes, _ = inner.parse(0, "", depth + 1)
        self.nested.extend(pipes + inner.nested)
        return _literal_output(pipes), j + 1

    def _bodies(self, pending: list[tuple[Stage, str, bool, bool]], i: int, depth: int) -> int:
        """Reads heredoc bodies that start at i and attaches them to their command."""
        for stage, word, dash, quoted in pending:
            lines = []
            while i < len(self.s):
                k = self.s.find("\n", i)
                k = len(self.s) if k < 0 else k
                line = self.s[i:k]
                i = k + 1
                if (line.lstrip("\t") if dash else line) == word:
                    break
                lines.append(line)
            body = "\n".join(lines)
            stage.stdin.append(body)
            if not quoted and ("$(" in body or "`" in body):    # the shell runs these while it writes the text
                inner = Scanner('"' + body.replace('"', '\\"') + '"')
                inner.parse(0, "", depth + 1)
                self.nested.extend(inner.nested)
        return min(i, len(self.s))


def _literal_output(pipes: list[list[Stage]]) -> str:
    """What $(cat <<EOF ...) or $(echo text) prints, when it can be read off the command."""
    if len(pipes) == 1 and len(pipes[0]) == 1:
        text = _prints(pipes[0][0])
        if text is not None:
            return text
        if _exe(pipes[0][0].toks) == "mktemp" and all(re.fullmatch(r"-[dqut]+|--directory|--quiet|[\w.-]*X{3,}", t) for t in pipes[0][0].toks[1:]):
            return MADE_TEMP
    return FETCHED if any(_exe(_unwrap(st.toks)) in PIPE_FETCHERS for pipe in pipes for st in pipe) else OPAQUE


def _prints(st: Stage) -> str | None:
    exe = _exe(st.toks)
    if exe == "cat" and len(st.toks) == 1 and st.stdin:
        return "\n".join(st.stdin)
    if exe in ("echo", "printf"):
        return " ".join(t for t in st.toks[1:] if not re.fullmatch(r"-[neE]+", t))
    return None


# ---------------------------------------------------------------------------
# From tokens to the program that really runs
# ---------------------------------------------------------------------------
KEYWORDS = {"{", "}", "if", "then", "elif", "else", "fi", "do", "done", "while", "until", "!", "esac", "coproc"}

# Programs that run another program, with the options that take a value
WRAPPERS = {
    "sudo": "-u -g -h -p -C -T -r -t -U -D -R --user --group --host --prompt --chdir --chroot",
    "doas": "-u -C", "env": "-u -C --unset --chdir", "nohup": "", "time": "-f -o", "nice": "-n",
    "ionice": "-c -n -p", "timeout": "-k -s --kill-after --signal", "stdbuf": "-i -o -e", "watch": "-n --interval",
    "command": "", "builtin": "", "exec": "-a", "setsid": "", "caffeinate": "-t -w", "chronic": "",
}
# Launchers for project tools: `npx prisma` runs prisma
RUNNERS = {
    "npx": ("",), "bunx": ("",), "uvx": ("",), "pipx": ("run",), "npm": ("exec", "x"), "pnpm": ("exec", "dlx"),
    "yarn": ("dlx", "exec"), "bundle": ("exec",), "poetry": ("run",), "uv": ("run",), "pipenv": ("run",),
}

# `aws-vault exec prod -- aws ...` runs what follows the --
ENV_RUNNERS = {"aws-vault", "doppler", "op", "infisical", "chamber", "dotenv", "direnv"}

# Their arguments are data: a search pattern, a commit message, text to print
INERT = {"grep", "egrep", "fgrep", "rg", "ag", "ack", "echo", "printf", "cat", "less", "more", "head", "tail",
         "wc", "jq", "yq", "sort", "uniq", "cut", "tr", "tee", "diff", "ls", "pwd", "true", "test", "[", "[[",
         "man", "which", "type", "whereis", "whatis", "help", "sed", "for", "case", "select", "read", "export", "cd", ":"}
INERT_GIT = {"log", "commit", "show", "grep", "tag", "notes", "blame", "diff", "status", "shortlog", "describe", "config", "add"}
INERT_GH = {"issue", "pr", "search", "browse", "label", "status"}
# These take free text too, and do not talk to a database themselves
NOT_SQL = INERT | {"npm", "pnpm", "yarn", "bun", "pytest", "jest", "vitest", "mocha", "rspec", "cargo", "go", "make",
                   "cp", "mv", "rm", "mkdir", "touch", "code", "vim", "nano", "claude", "codex", "gemini", "git", "gh"}

SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "fish"}
DB_CLIENTS = {"psql", "mysql", "mariadb", "sqlite3", "mongosh", "mongo", "redis-cli", "clickhouse-client", "cqlsh", "duckdb"}
INTERPRETERS = re.compile(r"(?:python|ruby|perl|node|php|deno|bun|awk|gawk|mawk)[\d.]*$")
RUNS_CODE = re.compile(r"system|exec|popen|subprocess|spawn|query|\brun\b|\bcall\b", re.I)
DECODERS = {"base64", "base32", "xxd", "openssl", "uudecode", "gunzip", "zcat", "rev"}

HELP_TOOLS = {"git", "gh", "terraform", "tofu", "terragrunt", "pulumi", "kubectl", "helm", "docker", "podman", "gcloud", "az",
              "prisma", "drizzle-kit", "supabase", "heroku", "fly", "flyctl", "vercel", "wrangler", "neonctl", "firebase", "npm", "cdk"}


def _exe(toks: list[str]) -> str:
    return toks[0].rsplit("/", 1)[-1] if toks else ""


def _skip_options(toks: list[str], with_value: str) -> list[str]:
    """Drops leading options, and the value after each option listed in with_value."""
    takes, i = set(with_value.split()), 0
    while i < len(toks) and toks[i].startswith("-") and len(toks[i]) > 1:
        if toks[i] == "--":
            return toks[i + 1:]
        i += 2 if toks[i] in takes else 1
    return toks[i:]


def _unwrap(toks: list[str]) -> list[str]:
    """Removes shell keywords, assignments, sudo-style wrappers and npx-style launchers."""
    for _ in range(200):
        if not toks:
            return toks
        exe = _exe(toks)
        if toks[0] in KEYWORDS or re.match(r"\w+\+?=", toks[0]):
            toks = toks[1:]
        elif exe == "command" and toks[1:2] and re.fullmatch(r"-[vV]+", toks[1]):
            return ["which"] + toks[2:]
        elif exe == "env" and any(t in ("-S", "--split-string") for t in toks[1:3]):
            i = next(i for i, t in enumerate(toks) if t in ("-S", "--split-string"))
            return ["bash", "-c", " ".join(toks[i + 1:])]
        elif exe in WRAPPERS and len(toks) > 1:
            toks = _skip_options(toks[1:], WRAPPERS[exe])
            if exe == "timeout" and toks and re.fullmatch(r"[\d.]+[smhd]?", toks[0]):
                toks = toks[1:]
            if exe == "watch" and len(toks) == 1:
                return ["bash", "-c", toks[0]]
        elif exe in ENV_RUNNERS and "--" in toks[:-1]:
            toks = toks[toks.index("--") + 1:]
        elif exe in RUNNERS and len(toks) > 1:
            subs = RUNNERS[exe]
            rest = toks[1:]
            if "" not in subs:
                if rest[0] not in subs:
                    return toks
                rest = rest[1:]
            toks = _skip_options(rest, "-p --package --from --with -c") or ["true"]
        else:
            return toks
    return toks


def _is_inert(toks: list[str]) -> bool:
    exe = _exe(toks)
    if exe in INERT:
        return True
    if exe == "git":
        return _git_sub(toks)[0] in INERT_GIT
    if exe == "gh":
        sub = next((t for t in toks[1:] if not t.startswith("-")), "")
        return sub in INERT_GH and "delete" not in toks
    return False


# ---------------------------------------------------------------------------
# Rules matched against the start of a command, after unwrapping: a commit
# message or a grep pattern that mentions `terraform destroy` never gets here
# ---------------------------------------------------------------------------
TF = r"(?:terraform|tofu|terragrunt)\b(?:\s+-\S+)*\s+"
COMMAND_RULES: list[tuple[str, str, str, str]] = [
    # framework database resets
    ("db-reset", DENY,
     r"prisma\s+migrate\s+reset\b|prisma\s+db\s+push\b.*--force-reset\b|(?:rails|rake)\s+db:(?:drop|reset|schema:load|purge)\b|"
     r"(?:python[\d.]*\s+\S*)?manage\.py\s+(?:flush|reset_db)\b|dropdb\b|supabase\s+db\s+reset\b|heroku\s+pg:reset\b|drizzle-kit\s+drop\b|"
     r"knex\s+migrate:rollback\s+--all\b|sequelize\s+db:drop\b|php\s+artisan\s+(?:migrate:fresh|migrate:reset|db:wipe)\b|mix\s+ecto\.(?:drop|reset)\b|"
     r"(?:rails|rake)\s+db:migrate:reset\b|typeorm\b.*\sschema:drop\b|mikro-orm\s+(?:schema|database):drop\b|\S*console\s+doctrine:(?:schema|database):drop\b|"
     r"flyway\b.*\sclean\b|liquibase\b.*\sdrop-?all\b|dbmate\b.*\sdrop\b|sqlx\s+database\s+(?:drop|reset)\b|diesel\s+database\s+reset\b|"
     r"goose\b.*\sreset\b|migrate\b.*\sdrop\b|atlas\s+schema\s+clean\b|dotnet\s+ef\s+database\s+drop\b",
     "resets or drops the database"),
    ("db-restore-clean", ASK, r"pg_restore\b.*\s(?:--clean|-[a-zA-Z]*c[a-zA-Z]*)(?:\s|$)|mongorestore\b.*\s--drop\b",
     "drops existing objects before it restores"),
    ("db-schema-force", ASK, r"prisma\s+db\s+push\b.*--accept-data-loss\b|drizzle-kit\s+push\b.*--force\b",
     "pushes a schema change and accepts data loss"),
    ("db-downgrade-base", ASK, r"alembic\s+downgrade\s+base\b|knex\s+migrate:rollback\b|sequelize\s+db:migrate:undo:all\b|"
     r"(?:python[\d.]*\s+\S*)?manage\.py\s+migrate\s+\S+\s+zero\b|migrate\b.*\sdown\s+-all\b|goose\b.*\sdown-to\s+0\b",
     "rolls back migrations, which drops what they created"),
    # infrastructure as code
    ("iac-destroy", DENY, TF + r"(?:run-all\s+)?destroy\b|" + TF + r"(?:run-all\s+)?apply\b.*\s--?destroy\b|"
     r"pulumi\s+(?:-\S+\s+)*destroy\b|cdk(?:tf)?\s+destroy\b|sam\s+delete\b|eksctl\s+delete\s+cluster\b|kops\s+delete\s+cluster\b|sst\s+remove\b|serverless\s+remove\b",
     "destroys every resource in the stack"),
    ("iac-auto-approve", ASK, TF + r"(?:run-all\s+)?apply\b.*-auto-approve\b|pulumi\s+up\b.*(?:--yes|-y)\b",
     "applies infrastructure changes with no plan review"),
    ("terraform-state-rm", ASK, TF + r"(?:state\s+(?:rm|push)|workspace\s+delete|force-unlock)\b",
     "edits, unlocks or deletes Terraform state directly"),
    ("pulumi-stack-rm", ASK, r"pulumi\s+(?:-\S+\s+)*(?:stack\s+rm|state\s+delete)\b", "deletes Pulumi state"),
    ("infra-delete", ASK, r"(?:eksctl|kops|copilot|amplify)\b.*\bdelete\b|vagrant\s+destroy\b|ansible\b.*\bstate=absent\b", "deletes managed infrastructure"),
    # kubernetes
    ("k8s-scale-all-zero", DENY, r"kubectl\b.*\sscale\b(?=.*--all\b)(?=.*--replicas[= ]0\b)",
     "scales every deployment to zero"),
    ("k8s-scale-zero", ASK, r"kubectl\b.*\sscale\b.*--replicas[= ]0\b", "scales a workload to zero"),
    ("k8s-delete-namespace", DENY, r"kubectl\b.*\sdelete\s+(?:-\S+\s+)*(?:ns|namespaces?)\b",
     "deleting a namespace deletes everything in it"),
    ("k8s-delete-all", DENY, r"kubectl\b.*\sdelete\b.*\s(?:--all\b|-A\b|--all-namespaces\b)", "deletes every matching resource"),
    ("k8s-delete-pv", DENY, r"kubectl\b.*\sdelete\s+(?:-\S+\s+)*(?:pv|pvc|persistentvolumes?|persistentvolumeclaims?|crd|customresourcedefinitions?)\b",
     "deletes persistent storage or resource definitions"),
    ("k8s-delete", ASK, r"kubectl\b.*\sdelete\b", "kubectl delete"),
    ("k8s-replace-force", ASK, r"kubectl\b.*\sreplace\b.*--force\b", "deletes and recreates the resource"),
    ("k8s-drain", ASK, r"kubectl\b.*\sdrain\b", "evicts every pod from a node"),
    ("helm-uninstall", ASK, r"helm\b.*\s(?:uninstall|delete)\b", "removes a release and its resources"),
    ("k8s-tools-delete", ASK,
     r"argocd\s+app\s+delete\b|flux\s+(?:uninstall|delete)\b|velero\b.*\sdelete\b|istioctl\s+uninstall\b|etcdctl\b.*\sdel\b|nomad\b.*\sstop\b.*-purge\b|"
     r"consul\s+kv\s+delete\b.*-recurse\b", "deletes cluster state or the resources an app manages"),
    # cloud CLIs
    ("aws-s3-destroy", DENY, r"aws\b.*\ss3\s+rb\b|aws\b.*\ss3\s+rm\b.*--recursive\b|aws\b.*\ss3api\s+delete-bucket\b",
     "deletes a bucket or every object under a prefix"),
    ("aws-s3-sync-delete", ASK, r"aws\b.*\ss3\s+sync\b.*--delete\b", "deletes every remote object missing from the source"),
    ("backup-delete", DENY,
     r"(?:aws|gcloud|az)\b.*(?:\sdelete-(?:db-)?(?:cluster-)?snapshot\b|\sdelete-backup\b|\sdelete-recovery-point\b|\sdelete-backup-vault\b|"
     r"\ssnapshots?\s+delete\b|\sbackups?\s+delete\b|--skip-final-snapshot\b|--delete-automated-backups\b)",
     "deletes backups or skips the final snapshot, which removes the way back"),
    ("aws-delete-db", DENY, r"aws\b.*\s(?:rds|dynamodb|docdb|neptune|redshift|elasticache)\s+delete-", "deletes a database"),
    ("aws-delete", ASK, r"aws\b.*\s(?:(?:batch-)?delete|terminate|deregister|remove|purge)-|aws\b.*\sschedule-key-deletion\b|"
     r"aws\b.*\sorganizations\s+(?:close-account|leave-organization)\b|aws\b.*\schange-resource-record-sets\b.*\bDELETE\b", "AWS delete or terminate call"),
    ("gcloud-project-delete", DENY, r"gcloud\s+projects\s+delete\b|gcloud\s+sql\s+instances\s+delete\b", "deletes a project or database instance"),
    ("gcloud-delete", ASK, r"gcloud\b.*\s(?:delete|destroy|remove-iam-policy-binding)\b|gsutil\b.*\srsync\b.*\s-d\b|gcloud\s+storage\s+rsync\b.*--delete-unmatched|"
     r"cbt\b.*\sdelete(?:table|family|allrows|instance)\b|gcloud\s+storage\s+(?:rm|rb)\b.*|gsutil\b.*\srm\b.*-r|gsutil\b.*\srb\b", "gcloud delete"),
    ("bq-rm", ASK, r"bq\b.*\srm\b", "deletes a BigQuery dataset or table"),
    ("az-group-delete", DENY, r"az\s+group\s+delete\b", "deletes a resource group and everything in it"),
    ("az-delete", ASK, r"az\s+.*\b(?:delete|purge)\b|azcopy\s+(?:remove|rm)\b|azcopy\s+sync\b.*--delete-destination[= ]true\b", "az delete or purge"),
    ("paas-destroy", DENY,
     r"heroku\s+apps:destroy\b|fly(?:ctl)?\s+(?:apps\s+destroy|volumes\s+destroy)\b|railway\s+(?:down|delete)\b|vercel\s+(?:remove|rm)\b.*--yes",
     "destroys a hosted app or volume"),
    ("paas-delete", ASK, r"(?:wrangler|neonctl|neon|supabase|turso|netlify|doctl|planetscale|pscale|firebase)\b.*(?:\s|:)(?:delete|destroy|remove)\b",
     "deletes a hosted resource"),
    ("paas-remove", ASK, r"(?:heroku|dokku)\s+\S+:(?:destroy|remove|delete)\b|fly(?:ctl)?\b.*\sdestroy\b|cf\s+delete\S*\s|eb\s+terminate\b|vercel\b.*\s(?:remove|rm)\b|"
     r"wrangler\b.*\stime-travel\s+restore\b", "removes a hosted resource"),
    ("secrets-delete", ASK, r"vault\s+(?:kv\s+)?(?:metadata\s+)?(?:delete|destroy)\b|vault\s+(?:secrets|auth)\s+disable\b|(?:doppler|infisical)\b.*\sdelete\b|op\s+\S+\s+delete\b",
     "deletes secrets or turns off a secrets engine"),
    ("queue-delete", ASK,
     r"kafka-(?:topics|consumer-groups|delete-records|configs)(?:\.sh)?\b(?=.*--(?:delete|offset-json-file)\b)|kafka-consumer-groups(?:\.sh)?\b(?=.*--reset-offsets\b)(?=.*--execute\b)|"
     r"rabbitmqctl\b.*\s(?:delete_\w+|purge_queue|reset|force_reset)\b|rabbitmqadmin\b.*\s(?:delete|purge)\b|nats\b.*\s(?:rm|purge|delete)\b|rpk\b.*\sdelete\b",
     "deletes a queue, topic or its messages"),
    ("store-delete", ASK, r"couchbase-cli\s+bucket-(?:delete|flush)\b|influx\b.*\sdelete\b|curator\b.*\sdelete\b", "deletes a bucket or index"),
    ("dns-delete", ASK, r"cli53\s+(?:rrdelete|rrpurge|delete)\b|flarectl\b.*\sdelete\b", "deletes DNS records"),
    ("gh-repo-delete", DENY, r"gh\s+repo\s+delete\b", "deletes a GitHub repository"),
    ("gh-delete", ASK, r"gh\b.*\sdelete\b|gh\s+api\b.*(?:-X|--method)[\s=]*DELETE", "GitHub delete call"),
    ("registry-unpublish", ASK, r"(?:npm|pnpm|yarn)\s+unpublish\b|cargo\s+yank\b|gem\s+yank\b|(?:skopeo|crane)\s+delete\b", "removes a published package version"),
    # containers
    ("docker-prune-all", ASK,
     r"(?:docker|podman)\b.*\s(?:system|volume)\s+prune\b|(?:docker|podman)\s+volume\s+rm\b|docker-compose\b.*\sdown\b.*(?:\s-v\b|--volumes\b)|"
     r"docker\s+compose\b.*\sdown\b.*(?:\s-v\b|--volumes\b)",
     "removes volumes or everything unused, including data volumes"),
    ("docker-remove-service", ASK, r"podman\s+system\s+reset\b|docker\s+(?:stack|service|secret|config)\s+rm\b|docker\s+swarm\s+leave\b.*--force\b",
     "removes running services or all container data"),
    # filesystem
    ("chmod-recursive-system", DENY,
     r"(?:chmod|chown|chgrp)\b.*\s-[a-zA-Z]*R[a-zA-Z]*\b.*\s(?:/|/\*|~|~/|\$HOME/?|/(?:etc|usr|var|bin|sbin|boot|lib\w*|home|root|opt|Users))(?:\s|$)",
     "recursive permission change on root, home or a system directory"),
    ("chmod-777-recursive", DENY, r"chmod\b.*\s-[a-z]*R[a-z]*\s+(?:0?777|a\+rwx)\b", "recursive world-writable permissions"),
    ("chmod-777", ASK, r"chmod\s+(?:0?777|a\+rwx)\b", "world-writable permissions"),
    ("disk-write", DENY, r"dd\b.*\bof=/dev/(?!null\b|zero\b|stdout\b)|mkfs(?:\.\w+)?\b|wipefs\b", "writes raw bytes to a disk or formats it"),
    ("volume-destroy", DENY, r"(?:zfs|zpool)\s+destroy\b|lvremove\b|vgremove\b|blkdiscard\b|cryptsetup\s+(?:luksFormat|erase)\b|mdadm\b.*--zero-superblock\b|btrfs\s+subvolume\s+delete\b",
     "destroys a volume, pool or its encryption header"),
    ("remote-files-delete", ASK, r"rclone\s+(?:sync|delete|purge|move)\b(?!.*--dry-run)|s3cmd\b.*\s(?:rb|del|rm)\b|mc\s+(?:rb\b|rm\b.*(?:--recursive|-r\b))|"
     r"(?:restic|borg)\b.*\s(?:forget|prune|delete)\b(?!.*--dry-run)|tmutil\s+delete\S*", "deletes remote files or backups"),
    ("access-remove", ASK, r"userdel\b|ip6?tables\b.*\s(?:-F|--flush)\b|ufw\s+(?:reset|disable)\b", "removes a user or firewall rules"),
    ("disk-partition", ASK, r"(?:fdisk|parted|sgdisk|diskutil\s+erase\w*)\b", "partitions or erases a disk"),
    ("shred", DENY, r"(?:shred|srm)\b", "unrecoverable file deletion"),
    ("truncate-file", ASK, r"truncate\b.*(?:-s|--size)[= ]?0\b(?!.*\.log\b)|(?:cp|cat)\s+/dev/null\s+(?!.*\.log\b)\S+", "empties the file"),
    ("rsync-delete", ASK, r"rsync\b.*\s--(?:delete\S*|remove-source-files)", "deletes files at the destination that the source does not have"),
    ("history-wipe", ASK, r"history\s+-c\b", "erases shell history"),
]
COMPILED = [(i, d, re.compile(rx, re.I | re.S), why) for i, d, rx, why in COMMAND_RULES]

# Statements sent to a data store, wherever they sit in the command
DATA_RULES = [(i, d, re.compile(rx, re.I), why) for i, d, rx, why in [
    ("sql-drop", DENY, r"\bdrop\s+(?:database|schema|table|collection|keyspace)\b", "DROP removes data and structure with no undo"),
    ("sql-truncate", DENY, r"\btruncate\s+(?:table\s+)?(?!-)[\w.\"`]+", "TRUNCATE removes every row"),
    ("sql-delete-no-where", DENY,
     r"\bdelete\s+from\s+[\w.\"`]+\s*(?:;|$|\"|'|\))(?![^;]*\bwhere\b)|\bdelete\s+from\s+[\w.\"`]+\s+where\s+(?:1\s*=\s*1|true)\s*(?:;|$|\"|'|\))",
     "DELETE without a real WHERE removes every row"),
    ("sql-update-no-where", ASK, r"\bupdate\s+[\w.\"`]+\s+set\b(?![^;]*\bwhere\b)", "UPDATE without WHERE changes every row"),
    ("sql-drop-object", ASK, r"\balter\s+table\b[^;]*\bdrop\s+(?:column\b|constraint\b|partition\b)|\bdrop\s+measurement\b|\bdetach\s+delete\b|\bdrop\s+(?:materialized\s+view|user|role|owned)\b",
     "drops a column, view or role"),
    ("mongo-drop", DENY, r"\.(?:dropDatabase|drop)\s*\(|\b(?:deleteMany|remove)\s*\(\s*\{\s*\}\s*\)", "drops a collection or database"),
    ("redis-flush", DENY, r"\bflush(?:all|db)\b", "FLUSHALL / FLUSHDB empties the cache or store"),
]]

SYSTEM_FILE_RE = re.compile(r"(?:/etc/|/usr/|/bin/|/sbin/|/boot/|/lib\w*/|/var/lib/|/root/|(?:~|\$HOME|\$\{HOME\})/\.ssh/)", re.I)
RAW_DISK_RE = re.compile(r"/dev/(?:sd|nvme|hd|xvd|r?disk|mmcblk)\w*", re.I)
FORK_BOMB_RE = re.compile(r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:")


def _data_verdict(texts: list[str]) -> Verdict:
    worst = OK
    for rid, decision, rx, why in DATA_RULES:
        if any(rx.search(t) for t in texts):
            worst = worst.worse(Verdict(decision, rid, why))
    return worst


# ---------------------------------------------------------------------------
# git: parsed by subcommand
# ---------------------------------------------------------------------------
PROTECTED_RE = re.compile(r"(?:main|master|trunk|prod|production|release(?:[/_.-].*|\d.*)?)$", re.I)


def _git_sub(toks: list[str]) -> tuple[str, list[str]]:
    rest = _skip_options(toks[1:], "-C -c --git-dir --work-tree --namespace --exec-path --config-env")
    return (rest[0], rest[1:]) if rest else ("", [])


def _short(args: list[str], letter: str) -> bool:
    return any(re.fullmatch(r"-[a-zA-Z]+", a) and letter in a[1:] for a in args)


GIT_LONG = ("--force", "--hard", "--mirror", "--delete", "--dry-run", "--staged", "--worktree", "--discard-changes")


def _git_options(sub: str, args: list[str]) -> list[str]:
    """Spells out options git accepts in short form: --mir is --mirror, and -bfix is -b fix."""
    out = []
    for i, a in enumerate(args):
        if a == "--":
            return out + args[i:]
        if sub in ("checkout", "switch") and re.match(r"-[bBcC].", a):
            out += [a[:2], a[2:]]
        elif re.fullmatch(r"--[a-z-]{3,}", a):
            out.append(next((full for full in GIT_LONG if full.startswith(a)), a))
        else:
            out.append(a)
    return out


def _protected(ref: str) -> bool:
    return bool(PROTECTED_RE.match(re.sub(r"^refs/(?:heads|remotes/[^/]+)/", "", ref)))


def _git_verdict(toks: list[str], branch: str = "") -> Verdict:
    """branch is the checked-out branch, which a push without a branch name goes to."""
    sub, args = _git_sub(toks)
    args = _git_options(sub, args)
    if any(re.match(r"alias\.", t) for t in toks[1:-1]) and toks[1] in ("-c", "--config-env"):
        return Verdict(ASK, "git-alias", "defines a git alias and runs it in the same command")
    dry = "--dry-run" in args or (sub in ("clean", "push") and _short(args, "n"))
    if sub == "push" and not dry:
        words = _skip_words(args, "-o --push-option --receive-pack --exec --repo")
        refs = words[1:]
        dests = [r.lstrip("+").split(":")[-1] for r in refs]
        dests = [branch if d in ("HEAD", "@") else d for d in dests] if refs else [branch]
        if "--mirror" in args:
            return Verdict(DENY, "git-push-mirror", "push --mirror can delete every remote branch and tag that is not local")
        if "--delete" in args or _short(args, "d") or any(r.startswith(":") and len(r) > 1 for r in refs):
            if any(_protected(d) for d in dests):
                return Verdict(DENY, "git-push-delete-protected", "deletes a protected branch on the remote")
        lease = any(a.startswith("--force-with-lease") for a in args)
        force = "--force" in args or _short(args, "f")
        plus = any(r.startswith("+") for r in refs)
        if (force or lease or plus) and any(_protected(d) for d in dests):
            return Verdict(DENY, "git-push-force-protected", "force-push to a protected branch rewrites history everyone else depends on")
        if force or plus:
            return Verdict(ASK, "git-push-force",
                           "plain --force overwrites the remote branch without checking what is there; use --force-with-lease")
    elif sub == "branch" and (_short(args, "D") or ("--delete" in args or _short(args, "d")) and ("--force" in args or _short(args, "f"))):
        if any(_protected(a) for a in args if not a.startswith("-")):
            return Verdict(DENY, "git-delete-protected-branch", "deleting a protected branch")
        names = _skip_words(args, "")
        if not names or any("$" in n for n in names):
            return Verdict(ASK, "git-branch-delete-many", "force-deletes branches that the command does not name")
    elif sub == "update-ref" and _short(args, "d"):
        if any(_protected(a) for a in args):
            return Verdict(DENY, "git-delete-protected-branch", "deleting a protected branch")
        return Verdict(ASK, "git-update-ref-delete", "deletes a ref")
    elif sub == "reset" and "--hard" in args:
        return Verdict(ASK, "git-reset-hard", "reset --hard throws away uncommitted work and moves the branch")
    elif sub == "clean" and not dry and (_short(args, "f") or "--force" in args):
        return Verdict(ASK, "git-clean", "git clean -fd deletes untracked files with no undo")
    elif sub == "checkout" and (args[-1:] in (["."], [":/"]) or "--force" in args or _short(args, "f")):
        return Verdict(ASK, "git-discard-worktree", "discards every uncommitted change in the working tree")
    elif sub == "switch" and ("--discard-changes" in args or "--force" in args or _short(args, "f")):
        return Verdict(ASK, "git-discard-worktree", "discards every uncommitted change in the working tree")
    elif sub == "reflog" and args[:1] == ["delete"]:
        return Verdict(ASK, "git-reflog-delete", "removes the way back to a lost commit")
    elif sub == "restore" and args[-1:] in (["."], [":/"]):
        staged = "--staged" in args or _short(args, "S")
        if not staged or "--worktree" in args or _short(args, "W"):
            return Verdict(ASK, "git-discard-worktree", "discards every uncommitted change in the working tree")
    elif sub == "stash" and args[:1] in (["clear"], ["drop"]):
        return Verdict(ASK, "git-stash-clear", "deletes stashed work")
    elif sub == "worktree" and args[:1] == ["remove"] and ("--force" in args or _short(args, "f")):
        return Verdict(ASK, "git-worktree-remove", "removes a worktree with its uncommitted changes")
    elif sub == "reflog" and args[:1] == ["expire"] and any(re.match(r"--expire(?:-unreachable)?=(?:now|all|0)", a) for a in args):
        return Verdict(DENY, "git-reflog-expire", "expiring the reflog removes the way back to lost commits")
    elif sub == "gc" and any(re.match(r"--prune=(?:now|all)", a) for a in args):
        return Verdict(ASK, "git-gc-prune-now", "prunes unreachable commits immediately")
    elif sub in ("filter-branch", "filter-repo"):
        return Verdict(ASK, "git-filter-history", "history rewrite")
    return OK


def _skip_words(args: list[str], with_value: str) -> list[str]:
    """The arguments that are not options or option values."""
    takes, out, skip, literal = set(with_value.split()), [], False, False
    for a in args:
        if skip:
            skip = False
        elif literal or not a.startswith("-") or a == "-":
            out.append(a)
        elif a == "--":
            literal = True
        else:
            skip = a in takes
    return out


# ---------------------------------------------------------------------------
# rm and paths
# ---------------------------------------------------------------------------
# Names that only ever hold rebuilt or downloaded files
REBUILT = {"node_modules", ".next", ".nuxt", ".svelte-kit", ".turbo", ".parcel-cache", "__pycache__", ".pytest_cache", ".mypy_cache",
           ".ruff_cache", ".tox", ".nox", ".venv", "htmlcov", ".eggs", ".gradle", ".angular", "storybook-static", ".docusaurus"}
# Names that mean build output inside a project, and could be anything elsewhere
BUILD_OUTPUT = {"dist", "build", "out", "target", "venv", "coverage", ".coverage", ".cache", "tmp", ".tmp", "temp", "bin", "obj", "_site", "site"}
SYSTEM_DIRS = {
    "/", "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib64", "/opt", "/proc", "/root", "/sbin", "/srv",
    "/sys", "/usr", "/var", "/users", "/applications", "/library", "/system", "/private", "/volumes", "/mnt", "/media",
}
SERVICE_DIRS = tuple(d + "/" for d in SYSTEM_DIRS - {"/", "/home", "/users", "/private", "/volumes", "/mnt", "/media"})
TEMP_DIRS = ("/tmp/", "/var/tmp/", "/private/tmp/", "/private/var/tmp/")


def _norm(path: str) -> str:
    p = re.sub(r"^\$(?:HOME\b|\{HOME\})", "~", path)
    p = re.sub(r"^\$(?:PWD\b|\{PWD\})", ".", p)
    p = re.sub(r"^/+", "/", p)
    return posixpath.normpath(p).lower() if p else p


def _braces(path: str) -> list[str]:
    m = re.search(r"\{([^{}$]*,[^{}]*)\}", path)
    if not m or path.startswith("${"):
        return [path]
    return [path[:m.start()] + part + path[m.end():] for part in m.group(1).split(",")][:50]


def _system(path: str) -> bool:
    return path in SYSTEM_DIRS or path == "~" or path.startswith(SERVICE_DIRS) and not path.startswith(TEMP_DIRS)


def _join(base: str, path: str) -> str:
    return posixpath.normpath(posixpath.join(base, path)) if base and not path.startswith(("/", "~", "$")) else path


def _rm_target(raw: str, base: str) -> Verdict:
    if (raw == MADE_TEMP or raw.startswith(MADE_TEMP + "/")) and ".." not in raw:
        return OK
    low = _norm(raw)
    if base and _system(base):
        low = _join(base, low)
    elif low in ("*", ".*"):
        low = "."
    parent, name = posixpath.split(low)
    if low in SYSTEM_DIRS or low in ("~", ".", "..") or re.fullmatch(r"(?:\.\./)+(?:\.\.|\.?\*)", low) \
            or name in ("*", ".*") and (parent in SYSTEM_DIRS or parent in ("~", "..", "")):
        return Verdict(DENY, "rm-rf-broad", f"recursive delete of {raw}: home, root, a system directory or the whole working tree")
    if re.fullmatch(r"~/[^/]+|/(?:users|home)/[^/]+|~[\w-]+", low):
        return Verdict(DENY, "rm-rf-home", f"recursive delete of {raw}, a home folder or a top-level folder in it")
    # $TMPDIR and friends are always set, so they are paths outside the project
    if re.match(r"\$\{?(?:tmpdir|tmp|xdg_cache_home)\}?/", low):
        return Verdict(ASK, "rm-rf-outside", f"recursive delete of {raw}, outside the project")
    # any other variable at the start of a path: if it is empty, this becomes a path under /
    if re.match(r"\$(?:\w+|\{\w+\})(?:/|\*$)", low):
        return Verdict(DENY, "rm-rf-unset-var", f"recursive delete of {raw}: if the variable is empty this becomes a path under /")
    if low.startswith(TEMP_DIRS):
        return OK
    outside = low.startswith(("/", "~", ".."))
    if name in REBUILT and not _system(low) or name.endswith(".egg-info") and not outside:
        return OK
    if name in BUILD_OUTPUT and not outside:
        return OK
    if outside:
        return Verdict(ASK, "rm-rf-outside", f"recursive delete of {raw}, outside the project")
    if "*" in low:
        return Verdict(ASK, "rm-rf-glob", f"recursive delete of a wildcard: {raw}")
    return Verdict(ASK, "rm-rf", f"recursive delete of {raw}")


def _rm_recursive(args: list[str]) -> bool:
    return any(len(a) > 4 and "--recursive".startswith(a) for a in args) or _short(args, "r") or _short(args, "R")


def _rm_verdict(toks: list[str], base: str = "", cwd: str = "") -> Verdict:
    args = toks[1:]
    if "--no-preserve-root" in args:
        return Verdict(DENY, "rm-no-preserve-root", "rm --no-preserve-root")
    targets = [p for t in _skip_words(args, "") for p in _braces(t)]
    if not _rm_recursive(args):
        if any(t in ("/*", "~/*", "*") for t in targets) and ("--force" in args or _short(args, "f")):
            return Verdict(ASK, "rm-glob", "rm -f on a wildcard")
        return OK
    project = _norm(cwd) if cwd else ""
    if _system(project) or re.fullmatch(r"/(?:users|home)/[^/]+", project):
        project = ""
    worst = OK
    for t in targets:
        inside = project and _norm(t).startswith(project + "/")
        worst = worst.worse(_rm_target(_norm(t)[len(project) + 1:] if inside else t, base))
    return worst


def _mv_verdict(toks: list[str]) -> Verdict:
    args = _skip_words(toks[1:], "-t -S")
    if len(args) < 2:
        return OK
    *srcs, dest = args
    if dest == "/dev/null":
        return Verdict(DENY, "mv-to-null", "moving files to /dev/null destroys them")
    for s in srcs:
        if _norm(s) in SYSTEM_DIRS | {"~", ".", "..", "*", "/*", "~/*"} and not (s == "*"):
            return Verdict(DENY, "mv-broad", f"moving {s}: home, root or a system directory")
    return OK


THROWAWAY = {"*.pyc", "*.pyo", ".ds_store", "*.egg-info"}


def _find_rebuilt_only(toks: list[str]) -> bool:
    """find that can only match rebuilt files, or that searches inside a temp folder."""
    args = toks[1:]
    stop = next((i for i, a in enumerate(args) if a.startswith("-") or a in ("(", "!")), len(args))
    roots, tests = args[:stop], args[stop:]
    if roots and all(_norm(r).startswith(TEMP_DIRS) or r == MADE_TEMP for r in roots):
        return True
    names = [tests[i + 1].lower() for i, a in enumerate(tests[:-1]) if a in ("-name", "-iname")]
    either = sum(a in ("-o", "-or") for a in tests)
    return bool(names) and all(n in REBUILT | THROWAWAY for n in names) and len(names) == either + 1 \
        and not {"!", "-not", ","} & set(tests) and not any(_system(_norm(r)) for r in roots)


# ---------------------------------------------------------------------------
# Raw API calls
# ---------------------------------------------------------------------------
LOOPBACK = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}


def _local_only(toks: list[str]) -> bool:
    if any(re.match(r"(?:-x|--proxy|--connect-to|--resolve|--preproxy|-K|--config)", t) for t in toks):
        return False
    urls = [t for t in toks[1:] if "://" in t or re.match(r"(?:localhost|127\.0\.0\.1|[\w-]+(?:\.[\w-]+)+)(?:[:/]|$)", t)]
    try:
        hosts = {urlsplit(u if "://" in u else "//" + u).hostname for u in urls}
    except ValueError:
        return False
    return bool(hosts) and hosts <= LOOPBACK


def _api_verdict(toks: list[str]) -> Verdict:
    text = " ".join(toks)
    if (re.search(r"\s(?:-X\s*|--request[= ]|--method[= ])DELETE\b", text, re.I) or re.match(r"(?:https?|xh)\s+(?:-\S+\s+)*DELETE\b", text, re.I)
            or re.search(r"\bmutation\b.*\b\w*delete\w*\b|/_delete_by_query\b", text, re.I | re.S)) and not _local_only(toks):
        return Verdict(ASK, "api-delete", "raw API delete call; check what it targets")
    return OK


# ---------------------------------------------------------------------------
# Which environment a command would hit, from local files and variables only
# ---------------------------------------------------------------------------
PROJECT_FILE = ".paranoid-sre.json"
MAX_FILE = 2_000_000


def _read(path: str) -> str:
    """The text of a regular file, or "" when it cannot be read."""
    try:
        if not stat.S_ISREG(os.stat(path).st_mode):
            return ""
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read(MAX_FILE)
    except (OSError, ValueError):
        return ""


def _parents(folder: str) -> list[str]:
    out = []
    while folder and folder not in out and len(out) < 40:
        out.append(folder)
        folder = os.path.dirname(folder)
    return out


class Targets:
    """Reads the active environment. What it cannot read is "", which changes no decision."""

    def __init__(self, env: dict[str, str]):
        self.env = env
        self.home = env.get("HOME") or env.get("USERPROFILE") or ""

    def path(self, folder: str, name: str) -> str:
        if name == "~" or name.startswith("~/"):
            name = self.home + name[1:]
        return os.path.normpath(os.path.join(folder, name)) if folder or os.path.isabs(name) else ""

    def kube(self, folder: str, files: str) -> str:
        for name in (files or "~/.kube/config").split(os.pathsep):
            m = re.search(r"^current-context:[ \t]*[\"']?([^\s\"'#]+)", _read(self.path(folder, name)), re.M)
            if m:
                return m.group(1)
        return ""

    def terraform(self, folder: str) -> str:
        return _read(os.path.join(folder, ".terraform", "environment")).strip() if folder else ""

    def branch(self, folder: str) -> str:
        for parent in _parents(folder):
            git = os.path.join(parent, ".git")
            m = re.match(r"gitdir:\s*(.+)", _read(git))
            head = _read(os.path.join(self.path(parent, m.group(1).strip()) if m else git, "HEAD"))
            if head:
                m = re.match(r"ref: refs/heads/(.+)", head)
                return m.group(1).strip() if m else ""
        return ""

    def production_names(self, folder: str) -> list[str]:
        """Extra production names from the project file. They add to the built-in ones and cannot remove any."""
        for parent in _parents(folder):
            text = _read(os.path.join(parent, PROJECT_FILE))
            if text:
                try:
                    names = json.loads(text).get("production", [])
                except (ValueError, AttributeError, RecursionError):
                    return []
                return [n for n in names if isinstance(n, str) and len(n.strip("* ")) > 1][:100] if isinstance(names, list) else []
        return []


def _option(args: list[str], *names: str) -> str:
    for i, a in enumerate(args):
        for n in names:
            if a == n and i + 1 < len(args):
                return args[i + 1]
            if a.startswith(n + "="):
                return a[len(n) + 1:]
    return ""


def _shown(name: str) -> str:
    return re.sub(r"[^\w.:/@-]", "?", name)[:80]


# ---------------------------------------------------------------------------
# Decision for one pipeline
# ---------------------------------------------------------------------------
def _harmless(toks: list[str]) -> bool:
    """A preview or help form of a command the rules would stop."""
    exe = _exe(toks)
    opts = toks[1:toks.index("--")] if "--" in toks else toks[1:]
    if exe in HELP_TOOLS and "--help" in opts:
        return True
    if exe == "kubectl":
        return bool({"--dry-run", "--dry-run=client", "--dry-run=server"} & set(opts)) and "--dry-run=none" not in opts
    if exe == "aws":
        return "ec2" in opts and "--dry-run" in opts and "--no-dry-run" not in opts or "s3" in opts and "--dryrun" in opts
    if exe == "rsync":
        return "--dry-run" in opts or _short(opts, "n")
    if exe in ("helm", "npm"):
        return "--dry-run" in opts and "--no-dry-run" not in opts
    return False


def _runs_shell(toks: list[str]) -> bool:
    """bash with no script and no -c reads its commands from stdin."""
    return _exe(toks) in SHELLS and not [t for t in toks[1:] if not t.startswith("-")] and not any(re.fullmatch(r"-[a-zA-Z]*c", t) for t in toks[1:])


class Guard:
    def __init__(self, cwd: str = "", targets: Targets | None = None, trace: list[str] | None = None):
        self.cwd, self.dir = cwd, cwd
        self.targets, self.trace = targets, trace
        self.vars: dict[str, str] = {}      # set earlier in this command
        self.inline: dict[str, str] = {}    # set in front of one program
        self.unknown: set[str] = set()      # variables with more than one possible value
        self.context = self.workspace = ""
        self.moved = False                  # another branch was checked out
        self.prod = [PROD_RE]
        names = targets.production_names(cwd) if targets else []
        if names:
            words = "|".join(re.escape(n.strip()).replace(r"\*", r"[\w.-]*") for n in names)
            self.prod.append(re.compile(rf"(?<![a-z0-9])(?:{words})(?![a-z0-9])", re.I))

    def note(self, text: str) -> None:
        if self.trace is not None and len(self.trace) < 60 and text not in self.trace:
            self.trace.append(text)

    def is_prod(self, text: str) -> bool:
        return any(rx.search(text) for rx in self.prod)

    def remote(self) -> "Guard":
        """The same rules for a command that runs on another machine, where local targets say nothing."""
        g = Guard(self.cwd, None, self.trace)
        g.prod = self.prod
        return g

    def variable(self, *names: str) -> str:
        for n in names:
            for source in (self.inline, self.vars, self.targets.env if self.targets else {}):
                if n in source:
                    if source[n]:
                        return "" if "$" in source[n] else source[n]
                    break
        return ""

    def expand(self, word: str) -> str:
        """Fills in variables this command set to one known value."""
        if "$" not in word or not self.vars:
            return word
        out = re.sub(r"\$(?:(\w+)|\{(\w+)\})", lambda m: self.vars.get(m[1] or m[2], m[0]) if (m[1] or m[2]) not in self.unknown else m[0], word)
        return out if len(out) <= MAX_STAGE else word

    def doubt(self, toks: list[str]) -> None:
        """Stops trusting variables that this program may change."""
        exe = _exe(toks)
        if exe in ("source", ".", "eval"):
            self.unknown.update(self.vars)
        elif exe in ("for", "select", "read", "mapfile", "readarray", "getopts", "let") or exe == "printf" and "-v" in toks:
            self.unknown.update(re.split(r"\W", t, maxsplit=1)[0] for t in toks[1:])

    def remember(self, st: Stage, toks: list[str]) -> None:
        """Follows assignments, cd and context switches, for the commands after this one."""
        exe = _exe(toks)
        if not toks or exe in ("export", "local", "declare", "readonly", "typeset"):
            for t in st.toks:
                m = re.match(r"(\w+)=(.*)", t, re.S)
                if m:
                    if self.vars.get(m[1], m[2]) != m[2]:
                        self.unknown.add(m[1])
                    self.vars[m[1]] = self.expand(m[2])
        elif exe == "unset":
            self.vars.update({t: "" for t in toks[1:]})
            self.unknown.update(toks[1:])
        elif exe in ("cd", "pushd"):
            to = self.expand((_skip_words(toks[1:], "") or ["~"])[0])
            self.dir = self.targets.path(self.dir, to) if self.targets and "$" not in to else ""
        elif exe == "kubectl" and "use-context" in toks[:-1]:
            self.context = toks[toks.index("use-context") + 1]
        elif exe == "kubectx" and len(toks) == 2:
            self.context = toks[1]
        elif re.match(TF + r"workspace\s+(?:select|new)\b", " ".join([exe] + toks[1:])):
            self.workspace = _skip_words(toks[1:], "")[-1]
        elif exe == "git" and _git_sub(toks)[0] in ("checkout", "switch"):
            self.moved = True

    def target(self, exe: str, args: list[str]) -> list[tuple[str, str]]:
        """What the program would act on, as (kind, name)."""
        if self.targets is None:
            return []
        found = []
        if exe in ("kubectl", "oc", "helm"):
            name = _option(args, "--context", "--kube-context") or self.context \
                or self.targets.kube(self.dir, _option(args, "--kubeconfig") or self.variable("KUBECONFIG"))
            found.append(("kubectl context", name))
        if exe in ("terraform", "tofu", "terragrunt"):
            folder = self.targets.path(self.dir, _option(args, "-chdir") or ".") if self.dir else ""
            found.append(("Terraform workspace", self.variable("TF_WORKSPACE") or self.workspace or self.targets.terraform(folder)))
            found.append(("Terraform folder", "/".join(folder.replace(os.sep, "/").split("/")[-2:])))
        if exe in ("aws", "terraform", "tofu", "terragrunt"):
            found.append(("AWS profile", exe == "aws" and _option(args, "--profile") or self.variable("AWS_PROFILE", "AWS_DEFAULT_PROFILE")))
        found = [(kind, name) for kind, name in found if name and "$" not in name]
        for kind, name in found:
            self.note(f"target   {kind}: {_shown(name)}")
        return found

    def in_production(self, v: Verdict, exe: str, args: list[str]) -> Verdict:
        if v.decision == ASK:
            for kind, name in self.target(exe, args):
                if self.is_prod(name):
                    return Verdict(DENY, v.rule + "+prod", f"{v.reason}, and the active {kind} is {_shown(name)}")
        return v

    def script(self, text: str, depth: int) -> Verdict:
        if not text or not text.strip():
            return OK
        if depth > MAX_DEPTH:
            raise TooDeep
        sc = Scanner(text)
        pipes, _ = sc.parse(0, "", depth)
        worst, base = OK, ""
        saved = (dict(self.vars), set(self.unknown), self.dir, self.context, self.workspace, self.moved)
        for pipe in sc.nested + [None] + pipes:
            if pipe is None:
                base = ""
                self.vars, self.unknown, self.dir, self.context, self.workspace, self.moved = saved
                self.vars, self.unknown = dict(self.vars), set(self.unknown)
                continue
            worst = worst.worse(self.pipeline(pipe, depth, base))
            toks = _unwrap(pipe[-1].toks)
            for st in pipe:
                self.doubt(_unwrap(st.toks))
            if len(pipe) == 1:
                self.remember(pipe[0], toks)
            if _exe(toks) in ("cd", "pushd") and len(pipe) == 1:
                base = _join(base, _norm((_skip_words(toks[1:], "") or ["~"])[0]))
        if worst.decision == ASK:
            spoken = " ".join(st.raw for pipe in pipes + sc.nested for st in pipe if not _is_inert(_unwrap(st.toks)))
            if self.is_prod(spoken):
                worst = Verdict(DENY, worst.rule + "+prod", worst.reason + ", and the command names production")
        return worst

    def pipeline(self, pipe: list[Stage], depth: int, base: str) -> Verdict:
        worst, prev = OK, None
        for st in pipe:
            toks = _unwrap(st.toks)
            fed = list(st.stdin)
            if prev is not None and _prints(prev) is not None:
                fed.append(_prints(prev))
            worst = worst.worse(self.redirects(st, toks))
            if prev is not None and (_runs_shell(toks) or _exe(toks) == "eval"):
                src = _exe(_unwrap(prev.toks))
                if any(_exe(_unwrap(p.toks)) in PIPE_FETCHERS for p in pipe):
                    worst = worst.worse(Verdict(ASK, "pipe-to-shell", "downloads a script and runs it unread"))
                elif src in DECODERS:
                    worst = worst.worse(Verdict(ASK, "decoded-to-shell", "decodes text and runs it as a script"))
            outer = self.inline
            self.inline = {**outer, **{m[1]: m[2] for t in st.toks for m in [re.match(r"(\w+)=(.*)", t, re.S)] if m}} if toks else outer
            v = self.command(self.words(toks), st, fed, prev, depth, base)
            self.inline = outer
            if toks:
                self.note(f"runs     {_exe(toks)[:40]}: {v.decision}" + (f" [{v.rule}]" if v.rule else ""))
            worst = worst.worse(v)
            prev = st
        return worst

    def words(self, toks: list[str]) -> list[str]:
        out = [self.expand(t) for t in toks]
        if out and out != toks and re.match(r"\$", toks[0]):      # cmd="rm -rf x"; $cmd
            out = _unwrap(out[0].split() + out[1:])
        return out

    def redirects(self, st: Stage, toks: list[str]) -> Verdict:
        worst = OK
        targets = [(op, t) for op, t in st.redirects if op.startswith(">") and op != ">&"]
        if _exe(toks) == "tee" and not (_short(toks[1:], "a") or "--append" in toks):
            targets += [(">", t) for t in _skip_words(toks[1:], "")]
        for op, t in targets:
            if RAW_DISK_RE.match(t):
                worst = worst.worse(Verdict(DENY, "disk-write", "writes raw bytes over a disk"))
            elif op == ">" and SYSTEM_FILE_RE.match(t):
                worst = worst.worse(Verdict(DENY, "truncate-system-file", "overwrites a system or credential file"))
            elif re.match(r"~/\.\w*_history\b", t):
                worst = worst.worse(Verdict(ASK, "history-wipe", "erases shell history"))
            elif op == ">" and re.search(r"\.(?:db|sqlite3?|rdb|mdb)$", t, re.I) and (not toks or toks[0] in (":", "true") or toks[1:] == ["/dev/null"]):
                worst = worst.worse(Verdict(ASK, "truncate-file", "empties a database file"))
        return worst

    def command(self, toks: list[str], st: Stage, fed: list[str], prev: Stage | None, depth: int, base: str) -> Verdict:
        if not toks:
            return OK
        exe, args = _exe(toks), toks[1:]
        inner = lambda script: self.script(script, depth + 1)
        run = lambda t, f=(): self.command(_unwrap(t), Stage(raw=" ".join(t), toks=t), list(f), None, depth + 1, "")
        away = lambda t, f=(): self.remote().command(_unwrap(t), Stage(raw=" ".join(t), toks=t), list(f), None, depth + 1, "")
        if depth > MAX_DEPTH:
            raise TooDeep

        if exe in SHELLS or exe == "su":
            worst = Verdict(ASK, "pipe-to-shell", "downloads a script and runs it unread") if FETCHED in " ".join(args + fed) else OK
            for i, a in enumerate(args):
                if re.fullmatch(r"-[a-zA-Z]*c|--command", a) and i + 1 < len(args):
                    script = next((x for x in args[i + 1:] if not re.fullmatch(r"-[a-zA-Z]+", x)), "")
                    return worst.worse(inner(script))
            for text in fed:
                worst = worst.worse(inner(text))
            return worst
        if exe in ("eval", "source", ".") and FETCHED in " ".join(args):
            return Verdict(ASK, "pipe-to-shell", "downloads a script and runs it unread")
        if exe == "eval":
            return inner(" ".join(args))
        if exe == "ssh":
            rest = _skip_options(args, "-i -p -l -o -F -J -L -R -D -b -c -E -e -I -m -O -Q -S -W -w -B")
            return self.remote().script(" ".join(rest[1:]) if rest[1:] else "\n".join(fed), depth + 1)
        if exe in ("gcloud", "fly", "flyctl", "vagrant", "heroku"):
            there = _option(args, "--command", "-C", "-c") if "ssh" in args else " ".join(_skip_options(args[1:], "-a --app -s --size")) if exe == "heroku" and args[:1] == ["run"] else ""
            if there:
                return self.remote().script(there, depth + 1)
        if exe == "trap" and args:
            return inner(args[0])
        if exe == "parallel":
            rest = _skip_options(args, "-j --jobs -N -n -a --arg-file --delay --timeout --retries --joblog")
            split = next((i for i, a in enumerate(rest) if a.startswith(":::")), len(rest))
            cmd = rest[:split] if len(rest[:split]) != 1 else rest[0].split()
            v = run(cmd + rest[split + 1:]) if cmd else OK
            if _exe(_unwrap(cmd)) == "rm" and _rm_recursive(cmd) and v.decision == ALLOW and not rest[split + 1:]:
                return Verdict(ASK, "xargs-rm-rf", "recursive delete of paths read from a pipe")
            return v
        if exe in ("docker", "podman", "nerdctl", "docker-compose"):
            words = list(args)
            if words[:1] == ["compose"] or exe == "docker-compose":
                words = _skip_options(words[1:] if words[:1] == ["compose"] else words, "-f --file -p --project-name --env-file --profile")
            elif words[:1] == ["container"]:
                words = words[1:]
            if words[:1] == ["exec"]:
                return away(_skip_options(words[1:], "-e -u -w --env --user --workdir --env-file --detach-keys --index")[1:], fed)
            if words[:1] == ["rm"] and (OPAQUE in words) and (_short(words, "f") or "--force" in words):
                return Verdict(ASK, "docker-rm-all", "force-removes every container the inner command lists")
        if exe in ("kubectl", "oc") and "exec" in args and "--" in args:
            return away(args[args.index("--") + 1:], fed)
        if exe == "xargs":
            rest = _skip_options(args, "-n -P -I -L -s -d -a -E --max-args --max-procs --replace --delimiter --arg-file")
            if _exe(_unwrap(rest)) == "rm":
                rm = _unwrap(rest)
                if prev and _exe(_unwrap(prev.toks)) == "find" and _find_rebuilt_only(self.words(_unwrap(prev.toks))) and not _skip_words(rm[1:], ""):
                    return OK
                printed = _prints(prev) if prev else None
                v = _rm_verdict(rm + (printed.split() if printed else []), base, self.cwd)
                if v.decision == ALLOW and _rm_recursive(rm) and not printed:
                    return Verdict(ASK, "xargs-rm-rf", "recursive delete of paths read from a pipe")
                if v.decision == ALLOW and prev and _exe(_unwrap(prev.toks)) == "find":
                    return Verdict(ASK, "find-delete", "find with delete")
                return v
            return run(rest) if rest else OK
        if exe == "find":
            worst = OK
            rebuilt = _find_rebuilt_only(toks)
            end = 0
            for i, a in enumerate(args):
                if i < end:
                    continue
                if a in ("-exec", "-execdir", "-ok", "-okdir"):
                    cmd = args[i + 1:]
                    stop = next((j for j, t in enumerate(cmd) if t in (";", "+")), len(cmd))
                    end = i + 1 + stop
                    if rebuilt and _exe(cmd) == "rm" and _skip_words(cmd[1:stop], "") == ["{}"]:
                        continue
                    worst = worst.worse(run(cmd[:stop]))
                    if _exe(_unwrap(cmd[:stop])) == "rm":
                        worst = worst.worse(Verdict(ASK, "find-delete", "find with delete"))
                elif a == "-delete" and not rebuilt:
                    worst = worst.worse(Verdict(ASK, "find-delete", "find with delete"))
            return worst
        if exe == "rm":
            return _rm_verdict(toks, base, self.cwd)
        if exe == "mv":
            return _mv_verdict(toks)
        if exe == "kill" and len(toks) >= 3 and toks[-1] == "-1":
            return Verdict(DENY, "kill-all", "kill -1 signals every process you own")
        if exe == "crontab" and "-r" in toks:
            return Verdict(DENY, "crontab-remove", "crontab -r deletes every scheduled job with no undo")
        if exe == "git":
            sub, rest = _git_sub(toks)
            if sub == "submodule" and rest[:1] == ["foreach"]:
                return inner(" ".join(_skip_options(rest[1:], "")))
            if "--help" not in rest:
                branch = ""
                if sub == "push" and self.targets and not self.moved and self.dir:
                    branch = self.targets.branch(self.targets.path(self.dir, _option(toks[1:toks.index("push")], "-C") or "."))
                    if branch:
                        self.note(f"target   git branch: {_shown(branch)}")
                return _git_verdict(toks, branch)
            return OK
        if _is_inert(toks):
            return OK

        text = " ".join([exe] + args)[:MAX_STAGE]
        worst = Verdict(ASK, "too-long", "one command is too long to check fully") if len(st.raw) > MAX_STAGE else OK
        if INTERPRETERS.match(exe):
            code = [args[i + 1] for i, a in enumerate(args[:-1]) if re.fullmatch(r"-[a-zA-Z]*[cer]|--eval|--print", a)]
            code += [args[0]] if "awk" in exe and args else []
            code += fed if not [a for a in args if not a.startswith("-")] else []
            for c in code:
                if RUNS_CODE.search(c):
                    worst = worst.worse(_data_verdict([c]))
                    for q in re.findall(r"'([^'\n]{3,500})'|\"([^\"\n]{3,500})\"", c):
                        worst = worst.worse(inner(q[0] or q[1]))
        elif exe in DB_CLIENTS:
            worst = worst.worse(_data_verdict([st.raw[:MAX_STAGE]] + args + fed))
        elif exe not in NOT_SQL:
            worst = worst.worse(_data_verdict([text] + args))
        if exe in ("curl", "wget", "http", "https", "xh", "gh"):
            worst = worst.worse(_api_verdict([exe] + args))
        if not _harmless([exe] + args):
            for rid, decision, rx, why in COMPILED:
                if rx.match(text):
                    worst = worst.worse(Verdict(decision, rid, why))
                    break  # first (most specific) match
        return self.in_production(worst, exe, args)


def check(cmd: str, cwd: str = "", env: dict[str, str] | None = None, trace: list[str] | None = None) -> Verdict:
    """Decide on one shell command string. Without env, only the command text counts."""
    if not cmd or not cmd.strip():
        return Verdict(ALLOW)
    if len(cmd) > MAX_COMMAND:
        return Verdict(ASK, "too-long", "the command is too long to check")
    if FORK_BOMB_RE.search(cmd):
        return Verdict(DENY, "fork-bomb", "fork bomb")
    try:
        return Guard(cwd, None if env is None else Targets(env), trace).script(cmd, 0)
    except (TooDeep, RecursionError):
        return Verdict(ASK, "too-deep", "the command is nested too deeply to check")


def _message(v: Verdict) -> str:
    return (f"paranoid-sre blocked this ({v.rule}): {v.reason}. "
            "Before retrying: name the blast radius, confirm the environment, take or verify a backup, "
            "dry-run if the tool has one, and write a one-line rollback plan. "
            "If it is still the right call, ask the human to run it.")


def run_hook(stdin_text: str, env: dict[str, str] | None = None) -> tuple[int, str, str]:
    """Returns (exit_code, stdout, stderr) for a hook event."""
    try:
        event = json.loads(stdin_text or "{}")
    except json.JSONDecodeError:
        return 0, "", ""
    if not isinstance(event, dict) or event.get("tool_name") not in ("Bash", "PowerShell", "Monitor"):
        return 0, "", ""
    cmd = (event.get("tool_input") or {}).get("command", "")
    cwd = event.get("cwd")
    v = check(cmd if isinstance(cmd, str) else "", cwd if isinstance(cwd, str) else "", dict(os.environ) if env is None else env)
    if v.decision == DENY:
        return 2, "", _message(v)
    if v.decision == ASK:
        out = {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "ask",
                                      "permissionDecisionReason": f"paranoid-sre ({v.rule}): {v.reason}. Confirm the target and the rollback plan."}}
        return 0, json.dumps(out), ""
    return 0, "", ""


def main(argv: list[str]) -> int:
    if len(argv) >= 2 and argv[0] in ("--check", "--explain"):
        trace: list[str] = []
        v = check(" ".join(argv[1:]), os.getcwd(), dict(os.environ), trace)
        if argv[0] == "--explain":
            print("\n".join(trace))
        print(v.decision.upper() + (f"  [{v.rule}] {v.reason}" if v.rule else ""))
        return RANK[v.decision]
    code, out, err = run_hook(sys.stdin.read())
    if out:
        sys.stdout.write(out)
    if err:
        sys.stderr.write(err)
    return code


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
