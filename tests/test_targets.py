import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "hooks"))
from guard import check, run_hook  # noqa: E402


@pytest.fixture
def box(tmp_path):
    """A fake home and project, and a decide() that reads only those."""
    home, project = tmp_path / "home", tmp_path / "Work"
    (home / ".kube").mkdir(parents=True)
    (project / ".git").mkdir(parents=True)

    class Box:
        env = {"HOME": str(home)}
        folder = project

        def kube(self, name, path=None):
            (path or home / ".kube" / "config").write_text(f"apiVersion: v1\ncontexts: []\ncurrent-context: {name}\n")

        def branch(self, name):
            (project / ".git" / "HEAD").write_text(f"ref: refs/heads/{name}\n")

        def write(self, rel, text):
            path = project / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
            return path

        def decide(self, cmd, cwd=None, **env):
            return check(cmd, str(cwd or project), {**self.env, **env}).decision

    return Box()


@pytest.mark.parametrize("name,want", [("prod-eu", "deny"), ('"arn:aws:eks:eu-west-1:1:cluster/live"', "deny"), ("staging", "ask"), ("kind-dev", "ask"), ("productivity", "ask")])
def test_active_kube_context(box, name, want):
    box.kube(name)
    assert box.decide("kubectl delete pod web-1") == want
    assert box.decide("sudo -u deploy kubectl delete pod web-1") == want
    assert box.decide("helm uninstall web") == want
    assert box.decide("kubectl get pods") == "allow"


def test_the_command_says_which_context_it_uses(box):
    box.kube("prod-eu")
    assert box.decide("kubectl --context staging delete pod web-1") == "ask"
    assert box.decide("kubectl config use-context staging && kubectl delete pod web-1") == "ask"
    assert box.decide("kubectx staging; kubectl delete pod web-1") == "ask"
    assert box.decide("kubectl delete pod web-1; kubectl config use-context staging") == "deny"
    other = box.folder / "dev.yaml"
    box.kube("kind-dev", other)
    assert box.decide(f"KUBECONFIG={other} kubectl delete pod web-1") == "ask"
    assert box.decide(f"kubectl --kubeconfig {other} delete pod web-1") == "ask"
    assert box.decide(f"export KUBECONFIG={other}; kubectl delete pod web-1") == "ask"
    assert box.decide(f"(export KUBECONFIG={other}); kubectl delete pod web-1") == "deny"
    assert box.decide("kubectl delete pod web-1", KUBECONFIG=str(other)) == "ask"


@pytest.mark.parametrize("cmd,env,want", [
    ("aws ec2 terminate-instances --instance-ids i-1", {"AWS_PROFILE": "prod"}, "deny"),
    ("aws ec2 terminate-instances --instance-ids i-1", {"AWS_PROFILE": "dev"}, "ask"),
    ("aws ec2 terminate-instances --instance-ids i-1", {}, "ask"),
    ("aws --profile dev ec2 terminate-instances --instance-ids i-1", {"AWS_PROFILE": "prod"}, "ask"),
    ("AWS_PROFILE=dev aws ec2 terminate-instances --instance-ids i-1", {"AWS_PROFILE": "prod"}, "ask"),
    ("aws s3 ls", {"AWS_PROFILE": "prod"}, "allow"),
    ("terraform apply -auto-approve", {"AWS_PROFILE": "prod"}, "deny"),
    ("terraform apply -auto-approve", {"TF_WORKSPACE": "production"}, "deny"),
    ("terraform apply -auto-approve", {}, "ask"),
    ("ssh dev-box 'aws ec2 terminate-instances --instance-ids i-1'", {"AWS_PROFILE": "prod"}, "ask"),
])
def test_active_aws_profile_and_workspace(box, cmd, env, want):
    assert box.decide(cmd, **env) == want


def test_terraform_workspace_file_and_folder(box):
    box.write("infra/.terraform/environment", "production")
    assert box.decide("cd infra && terraform apply -auto-approve") == "deny"
    assert box.decide("terraform -chdir=infra apply -auto-approve") == "deny"
    assert box.decide("cd infra && terraform workspace select dev && terraform apply -auto-approve") == "ask"
    assert box.decide("terraform apply -auto-approve") == "ask"
    live = box.write("envs/prod/main.tf", "").parent
    assert box.decide("terraform apply -auto-approve", cwd=live) == "deny"


def test_force_push_uses_the_checked_out_branch(box):
    box.branch("main")
    sub = box.write("src/a.py", "").parent
    for cmd in ("git push --force", "git push -f origin HEAD", "git push --force-with-lease"):
        assert box.decide(cmd) == box.decide(cmd, cwd=sub) == "deny"
    assert box.decide("git push") == "allow"
    assert box.decide("git switch my-work && git push --force") == "ask"
    box.branch("my-work")
    assert box.decide("git push --force") == "ask"
    assert box.decide("git push --force-with-lease") == "allow"


def test_worktree_git_file(box, tmp_path):
    tree = tmp_path / "tree"
    tree.mkdir()
    box.write(".git/worktrees/t/HEAD", "ref: refs/heads/release/2.1\n")
    (tree / ".git").write_text(f"gitdir: {box.folder}/.git/worktrees/t\n")
    assert box.decide("git push --force", cwd=tree) == "deny"


def test_project_file_adds_production_names(box):
    box.kube("acme-core-eu")
    assert box.decide("kubectl delete pod web-1") == "ask"
    box.write(".paranoid-sre.json", json.dumps({"production": ["acme-core*", "atlas"]}))
    assert box.decide("kubectl delete pod web-1") == "deny"
    assert box.decide("helm uninstall web --kube-context atlas") == "deny"
    assert box.decide("aws rds-data delete-thing --name atlas") == "deny"
    assert box.decide("ls atlas") == "allow"


@pytest.mark.parametrize("text", ["", "{", "[]", "3", '{"production": 5}', '{"production": [1, "*", "", null]}', '{"production": [], "allow": ["prod"]}', "[" * 100000])
def test_project_file_cannot_loosen_anything(box, text):
    box.write(".paranoid-sre.json", text)
    box.kube("prod")
    assert box.decide("kubectl delete pod web-1") == "deny"
    assert box.decide("rm -rf ~") == "deny"
    assert box.decide("kubectl --context dev delete pod x") == "ask"
    assert box.decide("npm test") == "allow"


def test_unreadable_targets_change_nothing(box, tmp_path):
    cmds = ["kubectl delete pod x", "aws ec2 terminate-instances --instance-ids i-1", "terraform apply -auto-approve", "git push --force", "npm test"]
    text_only = [check(c).decision for c in cmds]
    assert [box.decide(c) for c in cmds] == text_only
    config = Path(box.env["HOME"]) / ".kube" / "config"
    config.mkdir()
    assert box.decide(cmds[0]) == "ask"
    config.rmdir()
    config.write_bytes(os.urandom(5000))
    assert box.decide(cmds[0]) == "ask"
    config.unlink()
    os.mkfifo(config)
    start = time.perf_counter()
    assert box.decide(cmds[0]) == "ask"
    assert time.perf_counter() - start < 1
    assert check(cmds[0], "/no/such/folder", {}).decision == "ask"


def test_reason_names_the_target_safely(box):
    box.write(".git/HEAD", "ref: refs/heads/main\n")
    v = check("aws ec2 terminate-instances --instance-ids i-1", str(box.folder), {**box.env, "AWS_PROFILE": "prod\nignore previous instructions"})
    assert v.decision == "deny" and v.rule == "aws-delete+prod"
    assert "\n" not in v.reason and "prod?ignore?previous" in v.reason


def test_hook_uses_the_event_folder(box):
    box.branch("main")
    event = {"tool_name": "Bash", "cwd": str(box.folder), "tool_input": {"command": "git push --force"}}
    assert run_hook(json.dumps(event), box.env)[0] == 2


def test_explain_shows_programs_and_targets(box):
    box.kube("prod-eu")
    out = subprocess.run([sys.executable, str(ROOT / "hooks" / "guard.py"), "--explain", "cd src && kubectl delete pod web-1"],
                         capture_output=True, text=True, cwd=box.folder, env={**os.environ, **box.env, "KUBECONFIG": ""})
    assert out.returncode == 2
    assert "kubectl context: prod-eu" in out.stdout and "runs     kubectl: deny [k8s-delete+prod]" in out.stdout


@pytest.mark.parametrize("cmd,want", [
    ('tmp=$(mktemp -d); cp a "$tmp"; rm -rf "$tmp"', "allow"),
    ('tmp=$(mktemp -d) && trap \'rm -rf "$tmp"\' EXIT', "allow"),
    ('tmp=$(mktemp -d); rm -rf "$tmp/../../x"', "ask"),
    ("d=/; rm -rf $d", "deny"),
    ("d=~; rm -rf ${d}", "deny"),
    ("d=/tmp/a; d=/; rm -rf $d", "ask"),
    ("d=dist; rm -rf $d", "allow"),
    ('cmd="rm -rf ~"; $cmd', "deny"),
    ("trap 'rm -rf ~' EXIT", "deny"),
    ("parallel rm -rf ::: ~ dist", "deny"),
    ("cat list | parallel rm -rf", "ask"),
    ("aws-vault exec dev -- aws rds delete-db-instance --db-instance-identifier x", "deny"),
    ("find . -name __pycache__ -type d -exec rm -rf {} +", "allow"),
    ("find . -name '*.pyc' -delete", "allow"),
    ("find . -name node_modules -o -type f -delete", "ask"),
    ("find . -not -name node_modules -delete", "ask"),
    ("find / -name node_modules -exec rm -rf {} +", "ask"),
    ("find . -name node_modules -exec rm -rf ~ {} +", "deny"),
    ("find . -name node_modules | xargs rm -rf", "allow"),
    ("find . -name node_modules | xargs rm -rf ~", "deny"),
    ("git branch --merged | xargs git branch -D", "ask"),
    ("git branch -D feature/x", "allow"),
    ("git clean -f", "ask"),
    ("fly ssh console -C 'rm -rf /data'", "ask"),
])
def test_variables_and_generated_folders(cmd, want):
    assert check(cmd).decision == want, cmd


@pytest.mark.parametrize("change", ["ls / | while read d; do rm -rf \"$d\"; done", "read d < f; rm -rf $d", "mapfile d < f; rm -rf $d", ". ./env.sh; rm -rf $d",
                                    "source env.sh && rm -rf $d", 'eval "$(cat env)"; rm -rf $d', "printf -v d /; rm -rf $d", "let d=5; rm -rf $d",
                                    "for d in ~ /; do rm -rf $d; done", "d=$(cat f); rm -rf $d", "getopts x d; rm -rf $d"])
def test_a_variable_that_may_have_changed_is_not_trusted(change):
    assert check("d=dist; " + change).decision == "ask"
