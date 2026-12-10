"""Read-only CI planning and pull request status for NAOME Protocol agents."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parents[2]
REPO = "naome-core/naome-protocol"
PLATFORMS = ["linux-x86_64", "macos-arm64", "windows-x86_64"]
REGULAR_DOCS = {"AGENTS.md", "MISSION.md", ".gitignore"}
EVENTS = ("local", "pull_request", "merge_group", "push", "workflow_dispatch")


def output(*args):
    return subprocess.check_output(args, cwd=ROOT, text=True, encoding="utf-8").strip()


def commit(ref):
    return output("git", "rev-parse", "--verify", "--end-of-options", ref + "^{commit}")


def package_input(path):
    # Rust changes still get Clippy and tests on every platform. Changes to
    # native distribution, model integration, or unclassified paths also run packaging.
    if path.startswith(("src/search/", "src/store/search_index/", "tests/search/")) or path in {
        "src/search.rs", "src/store/search_index.rs", "src/cli/search.rs",
    } or path.startswith("tests/search_"):
        return True
    return not (path in REGULAR_DOCS or path.startswith("tests/") or
                (path.startswith("src/") and path.endswith(".rs")))


def plan(base, head, event, pr_number=None, pr_head=None):
    tested = commit(head)
    result = dict(event=event, tested_commit=tested, platforms=PLATFORMS,
                  qualify_packages=False, qualify_model=False, prepare_candidate=False, reasons=[])
    if event in ("push", "workflow_dispatch"):
        # Main push CI records platform results. Full Cargo CI owns distribution on main.
        return result
    if not base:
        raise ValueError("A base commit is required for a diff")
    base = commit(base)
    ancestor = output("git", "merge-base", base, tested)
    if event == "local":
        base = ancestor
    elif ancestor != base:
        raise ValueError("The tested commit must include the event base")
    if event == "pull_request":
        parents = output("git", "show", "-s", "--format=%P", tested).split()
        if not pr_number or parents != [base, pr_head]:
            raise ValueError("PR checkout does not match the event base and head")
        result.update(pr_number=pr_number, pr_head=pr_head)
    # Disable rename detection so both old and new names participate in routing.
    data = subprocess.check_output(["git", "diff", "--no-renames", "--name-only", "-z", base, tested, "--"], cwd=ROOT)
    paths = [os.fsdecode(p) for p in data.split(b"\0") if p]
    reasons = sorted(p for p in paths if package_input(p))
    def package_version(sha):
        return tomllib.loads(output("git", "show", sha + ":Cargo.toml"))["package"]["version"]
    notes = any(p.startswith(".changes/") for p in paths)
    bumped = "Cargo.toml" in paths and package_version(base) != package_version(tested)
    # Pure packaged documentation and specification changes still rebuild and smoke-test
    # every download. A release candidate always exercises model inference on every target.
    model = notes or bumped or any(p not in {"README.md", "LICENSE"} and not p.startswith("spec/") for p in reasons)
    result.update(base_commit=base, reasons=reasons, qualify_packages=bool(reasons), qualify_model=model,
                  prepare_candidate=notes or bumped)
    return result


def decide(pr, check, run, evidence, number):
    head, base = pr["headRefOid"], pr["baseRefOid"]
    summary = dict(pr_number=number, head_commit=head, base_commit=base,
                   draft=pr["isDraft"], merge_state=pr["mergeStateStatus"],
                   review=pr["reviewDecision"], url=pr["url"])
    def state(status, action):
        return dict(summary, status=status, next_action=action)
    if pr["state"] != "OPEN":
        return state(pr["state"].lower(), "none")
    if pr["baseRefName"] != "main":
        return state("unsupported_base", "inspect_target_branch")
    if pr["mergeable"] == "CONFLICTING" or pr["mergeStateStatus"] == "DIRTY":
        return state("conflict", "resolve_conflicts")
    if pr["mergeStateStatus"] == "BEHIND":
        return state("behind", "update_branch_and_retest")
    if check is None:
        return state("missing_ci", "check_workflow_trigger")
    summary["check_url"] = check["detailsUrl"]
    if check["status"] != "COMPLETED":
        return state("pending", "wait_for_ci")
    if check["conclusion"] != "SUCCESS":
        return state("ci_unsuccessful", "inspect_ci_jobs")
    if not run or not evidence:
        return state("missing_evidence", "inspect_ci_run")
    summary.update(run_url=run["html_url"], tested_commit=evidence.get("tested_commit"))
    if (run["event"] != "pull_request" or run["path"] != ".github/workflows/ci.yml"
            or run["repository"]["full_name"] != REPO or run["head_sha"] != head
            or evidence.get("event") != "pull_request" or evidence.get("pr_number") != number
            or evidence.get("pr_head") != head or evidence.get("base_commit") != base
            or not evidence.get("tested_commit")
            or evidence["tested_commit"] != (pr.get("potentialMergeCommit") or {}).get("oid")):
        return state("stale_evidence", "refresh_pr_and_retest")
    if run["status"] != "completed":
        return state("pending", "wait_for_ci")
    if run["conclusion"] != "success":
        return state("ci_unsuccessful", "inspect_ci_jobs")
    summary["qualify_packages"] = evidence["qualify_packages"]
    summary["qualify_model"] = evidence["qualify_model"]
    summary["prepare_candidate"] = evidence["prepare_candidate"]
    if pr["isDraft"]:
        return state("draft_ci_passed", "review_changes")
    if pr["mergeStateStatus"] != "CLEAN" or pr["mergeable"] != "MERGEABLE" or pr["reviewDecision"] in {
        "REVIEW_REQUIRED", "CHANGES_REQUESTED",
    }:
        return state("merge_blocked", "inspect_merge_requirements")
    return state("eligible", "merge_only_if_authorized")


def merge_rules(rules):
    return dict(
        reviewed_threads=any(r["type"] == "pull_request" and
                             r["parameters"].get("required_review_thread_resolution") for r in rules),
        current_base_and_actions_gate=any(
            r["type"] == "required_status_checks" and r["parameters"].get("strict_required_status_checks_policy")
            and any(c["context"] == "Rust CI" and c.get("integration_id") == 15368
                    for c in r["parameters"]["required_status_checks"]) for r in rules),
    )


def pr_status(number):
    fields = ("state,url,isDraft,baseRefName,headRefOid,baseRefOid,mergeable,mergeStateStatus,"
              "reviewDecision,potentialMergeCommit,statusCheckRollup")
    pr = json.loads(output("gh", "pr", "view", str(number), "--repo", REPO, "--json", fields))
    gates = [c for c in pr["statusCheckRollup"] if c.get("name") == "Rust CI" and c.get("workflowName") == "CI"]
    if len(gates) > 1:
        raise ValueError("Multiple Rust CI checks on the PR")
    gate = next(iter(gates), None)
    initial = decide(pr, gate, None, None, number)
    if initial["status"] == "missing_ci":
        # The aggregate job can be absent while its dependencies are still queued.
        url = f"repos/{REPO}/actions/workflows/ci.yml/runs?event=pull_request&head_sha={pr['headRefOid']}&per_page=100"
        runs = json.loads(output("gh", "api", url))["workflow_runs"]
        current = next((r for r in runs if any(p["number"] == number for p in r["pull_requests"])), None)
        if current and current["status"] != "completed":
            return dict(initial, status="pending", next_action="wait_for_ci", run_url=current["html_url"])
    if initial["status"] != "missing_evidence":
        return initial
    match = re.fullmatch(r"https://github\.com/" + re.escape(REPO) + r"/actions/runs/([0-9]+)/job/[0-9]+", gate["detailsUrl"])
    if not match:
        raise ValueError("Unexpected Rust CI check URL")
    run_id = match[1]
    run = json.loads(output("gh", "api", f"repos/{REPO}/actions/runs/{run_id}"))
    with tempfile.TemporaryDirectory() as directory:
        # A rerun may reuse a successful quality job from an earlier attempt of this run.
        listing = json.loads(output("gh", "api", f"repos/{REPO}/actions/runs/{run_id}/artifacts?name=ci-plan"))
        if not any(a["name"] == "ci-plan" and not a["expired"] for a in listing["artifacts"]):
            return decide(pr, gate, run, None, number)
        output("gh", "run", "download", run_id, "--repo", REPO, "--name", "ci-plan", "--dir", directory)
        evidence = json.loads((Path(directory) / "ci-plan.json").read_text())
    result = decide(pr, gate, run, evidence, number)
    if result["status"] in ("eligible", "draft_ci_passed"):
        rules = merge_rules(json.loads(output("gh", "api", f"repos/{REPO}/rules/branches/main")))
        result["merge_rules"] = rules
        if not all(rules.values()):
            result.update(status="policy_mismatch", next_action="inspect_main_rules")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    planner = sub.add_parser("plan", help="Describe checks for committed changes (no network)")
    planner.add_argument("--base", default="origin/main")
    planner.add_argument("--head", default="HEAD")
    planner.add_argument("--event", choices=EVENTS, default="local")
    planner.add_argument("--pr-number", type=int)
    planner.add_argument("--pr-head")
    sub.add_parser("pr", help="Inspect GitHub merge state and exact CI evidence").add_argument("number", type=int)
    args = parser.parse_args()
    try:
        if args.command == "pr":
            result = pr_status(args.number)
        else:
            result = plan(args.base, args.head, args.event, args.pr_number, args.pr_head)
        print(json.dumps(result, indent=2))
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as error:
        print(json.dumps(dict(status="unavailable", next_action="inspect_input_or_service", error=str(error))))
        sys.exit(1)


if __name__ == "__main__":
    main()
