"""Read-only CI planning and pull request status for NAOME Protocol agents."""

import argparse
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tomllib
import zipfile
import zlib

from workflow_actions import audit_actions

ROOT = Path(__file__).resolve().parents[2]
REPO = "naome-core/naome-protocol"
MAINTAINER_ID = 58641694
MAINTAINER_NODE = "MDQ6VXNlcjU4NjQxNjk0"
REQUIRED_CHECKS = {"Rust CI", "Rust quality", "Rust platform (Linux x86_64)", "Rust platform (macOS ARM64)"}
PLATFORMS = ["linux-x86_64", "macos-arm64", "windows-x86_64"]
REGULAR_DOCS = {"AGENTS.md", "MISSION.md", ".gitignore", ".github/CODEOWNERS",
                ".github/CONTRIBUTING.md", ".github/pull_request_template.md"}
EVENTS = ("local", "pull_request", "merge_group", "push")
CUSTODY_TEST = "src/store/custody/tests.rs"
MAX_PLAN_BYTES = 256 * 1024
MAX_PLAN_ZIP_BYTES = MAX_PLAN_BYTES + 16 * 1024


def output(*args):
    return subprocess.check_output(args, cwd=ROOT, text=True, encoding="utf-8").strip()


def commit(ref):
    return output("git", "rev-parse", "--verify", "--end-of-options", ref + "^{commit}")


def package_input(path):
    # Rust changes still get Clippy and tests on every platform. Changes to
    # native distribution, model integration, or unclassified paths also run packaging.
    if path.startswith(("src/search/", "src/store/search_index/", "tests/search/")) or path in {
        "src/search.rs", "src/store/search_index.rs", "src/cli.rs", "src/cli/search.rs",
        "tests/fixtures/search-multilingual.jsonl", "tests/fixtures/search_audio_timeline.py", CUSTODY_TEST,
    } or path.startswith("tests/search_"):
        return True
    return not (path in REGULAR_DOCS or path.startswith(("tests/", ".github/ISSUE_TEMPLATE/")) or
                (path.startswith("src/") and path.endswith(".rs")))


def plan(base, head, event, pr_number=None, pr_head=None):
    tested = commit(head)
    result = dict(event=event, tested_commit=tested, platforms=PLATFORMS,
                  qualify_packages=False, qualify_model=False, prepare_candidate=False, reasons=[])
    if event == "push":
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
    # Packaged docs and the custody history test need the package jobs without model inference.
    model = notes or bumped or any(p not in {"README.md", "LICENSE", CUSTODY_TEST} and not p.startswith("spec/") for p in reasons)
    result.update(base_commit=base, reasons=reasons, qualify_packages=bool(reasons), qualify_model=model,
                  prepare_candidate=notes or bumped)
    return result


def personal_pr(pr):
    return (pr.get("author") or {}).get("id") == MAINTAINER_NODE and not pr["isCrossRepository"]


def approved_head(reviews, head):
    decisions = [r for r in reviews if (r.get("user") or {}).get("id") == MAINTAINER_ID and
                 r["state"] in ("APPROVED", "CHANGES_REQUESTED", "DISMISSED")]
    return bool(decisions and decisions[-1]["state"] == "APPROVED" and decisions[-1]["commit_id"] == head)


def decide(pr, check, run, evidence, number, reviews=()):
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
    if check["conclusion"] == "ACTION_REQUIRED":
        return state("action_required", "inspect_fork_before_authorizing_ci")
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
    if pr["reviewDecision"] == "CHANGES_REQUESTED":
        return state("changes_requested", "address_review")
    if personal_pr(pr):
        # The owner cannot approve their own PR. The GitHub UI enforces all other
        # rules separately. Neither this status nor a green check authorizes a bypass.
        return state("personal_merge_required", "maintainer_checks_remaining_rules_and_merges")
    if pr["reviewDecision"] != "APPROVED" or not approved_head(reviews, head):
        return state("maintainer_review_required", "request_maintainer_review")
    if pr["mergeStateStatus"] != "CLEAN" or pr["mergeable"] != "MERGEABLE":
        return state("merge_blocked", "inspect_merge_requirements")
    return state("eligible", "merge_only_if_authorized")


def merge_rules(rules):
    status_rules = [r["parameters"] for r in rules if r["type"] == "required_status_checks"]
    actions_checks = {c["context"] for rule in status_rules for c in rule["required_status_checks"]
                      if c.get("integration_id") == 15368}
    return dict(
        fresh_code_owner_review=any(r["type"] == "pull_request" and
                                    r["parameters"].get("required_approving_review_count", 0) >= 1 and
                                    r["parameters"].get("require_code_owner_review") and
                                    r["parameters"].get("dismiss_stale_reviews_on_push") for r in rules),
        reviewed_threads=any(r["type"] == "pull_request" and
                             r["parameters"].get("required_review_thread_resolution") for r in rules),
        current_base_and_actions_gate=REQUIRED_CHECKS <= actions_checks and any(
            rule["required_status_checks"] and rule.get("strict_required_status_checks_policy") for rule in status_rules),
    )


def sole_code_owner(contents):
    entries = [line.split() for line in contents.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    return entries == [["*", "@EliasPapavlassopoulos"]]


def squash_merge_available(repo, rules):
    return repo["allow_squash_merge"] and all(
        "squash" in rule["parameters"]["allowed_merge_methods"] for rule in rules
        if rule["type"] == "pull_request" and "allowed_merge_methods" in rule["parameters"])


def release_tags_protected(rules):
    # The existing release operators are the upstream organization owners.
    operator = dict(actor_type="OrganizationAdmin", actor_id=None, bypass_mode="always")
    return any(r.get("target") == "tag" and r.get("enforcement") == "active" and
               r["conditions"]["ref_name"] == dict(include=["refs/tags/v*"], exclude=[]) and
               {"creation", "update", "deletion"} <= {x["type"] for x in r["rules"]} and
               r.get("bypass_actors") == [operator] for r in rules)


def repository_policy():
    """Inspect settings with a maintainer's read access. Never repair settings implicitly."""
    def api(path=""):
        return json.loads(output("gh", "api", f"repos/{REPO}" + path))
    rules = api("/rules/branches/main")
    sources = {i: api(f"/rulesets/{i}") for i in {r["ruleset_id"] for r in rules}}
    # Only count guarantees from the layer that actually enforces them.
    baseline = [r for r in rules if sources[r["ruleset_id"]].get("bypass_actors") == []]
    actor = dict(actor_id=MAINTAINER_ID, actor_type="User", bypass_mode="pull_request")
    review = [r for r in rules if sources[r["ruleset_id"]].get("bypass_actors") == [actor]]
    general, personal = merge_rules(baseline), merge_rules(review)
    owner_dismissal = dict(enabled=True, allowed_actors=[dict(type="User", id=MAINTAINER_ID)])
    repo = api()
    actions = api("/actions/permissions")
    selection = api("/actions/permissions/selected-actions") if actions["allowed_actions"] == "selected" else {}
    actions_allowed, missing_actions, unpinned_actions = audit_actions(api, ROOT, selection)
    token = api("/actions/permissions/workflow")
    release = api("/environments/protocol-release")
    branches = api("/environments/protocol-release/deployment-branch-policies")["branch_policies"]
    owns_all = False
    if any(entry["name"] == "CODEOWNERS" for entry in api("/contents/.github?ref=main")):
        file = api("/contents/.github/CODEOWNERS?ref=main")
        owns_all = sole_code_owner(base64.b64decode(file["content"]).decode()) and not api("/codeowners/errors?ref=main")["errors"]
    tag_rules = [api(f"/rulesets/{entry['id']}") for entry in api("/rulesets?targets=tag") if entry["enforcement"] == "active"]
    checks = dict(
        main_code_owner=owns_all,
        release_tag_protection=release_tags_protected(tag_rules),
        public_main=not repo["private"] and repo["default_branch"] == "main",
        current_base_and_actions_gate=general["current_base_and_actions_gate"],
        resolved_threads_without_bypass=general["reviewed_threads"],
        fresh_code_owner_review=personal["fresh_code_owner_review"],
        personal_review_exception=bool(review) and all(
            {r["type"] for r in sources[s["ruleset_id"]]["rules"]} == {"pull_request"} for s in review),
        restricted_review_dismissal=any(r["type"] == "pull_request" and
            r["parameters"].get("dismissal_restriction") == owner_dismissal for r in review),
        manual_linear_merge=not repo["allow_auto_merge"] and not repo["allow_merge_commit"] and
            squash_merge_available(repo, rules) and
            any(r["type"] == "required_linear_history" for r in baseline),
        external_ci_approval=api("/actions/permissions/fork-pr-contributor-approval")["approval_policy"] == "all_external_contributors",
        pinned_actions=actions["enabled"] and actions["sha_pinning_required"] and not any(unpinned_actions.values()),
        explicit_external_actions=actions_allowed,
        restricted_token=token["default_workflow_permissions"] == "read" and not token["can_approve_pull_request_reviews"],
        private_security_reports=api("/private-vulnerability-reporting")["enabled"],
        secret_push_protection=repo["security_and_analysis"]["secret_scanning_push_protection"]["status"] == "enabled",
        immutable_releases=api("/immutable-releases")["enabled"],
        main_only_release=release["deployment_branch_policy"] == dict(protected_branches=False, custom_branch_policies=True)
            and [(b["type"], b["name"]) for b in branches] == [("branch", "main")],
        personal_publication_approval=not release["can_admins_bypass"] and any(
            r["type"] == "required_reviewers" and
            [(v["type"], v["reviewer"]["id"]) for v in r["reviewers"]] == [("User", MAINTAINER_ID)]
            for r in release["protection_rules"]),
    )
    missing = {name for name, value in checks.items() if not value}
    return dict(status="policy_mismatch" if missing else "verified",
                next_action=("inspect_main_codeowners" if missing == {"main_code_owner"} else
                             "inspect_repository_settings" if missing else "none"), checks=checks,
                missing_workflow_actions=missing_actions, unpinned_workflow_actions=unpinned_actions)


def read_ci_plan(run_id):
    # A rerun may reuse a successful quality job from an earlier attempt of this run.
    pages = json.loads(output("gh", "api", "--paginate", "--slurp", f"repos/{REPO}/actions/runs/{run_id}/artifacts?name=ci-plan"))
    plans = [a for page in pages for a in page["artifacts"] if a["name"] == "ci-plan" and not a["expired"]]
    if not plans:
        return None
    if len(plans) != 1:
        raise ValueError("Multiple live ci-plan artifacts in this run")
    artifact = plans[0]
    artifact_id, size = artifact["id"], artifact["size_in_bytes"]
    if (type(artifact_id) is not int or artifact_id <= 0 or str(artifact["workflow_run"]["id"]) != run_id
            or type(size) is not int or not 0 < size <= MAX_PLAN_ZIP_BYTES
            or not re.fullmatch(r"sha256:[0-9a-f]{64}", artifact["digest"])):
        raise ValueError("Invalid ci-plan artifact metadata or ZIP size")

    command = ["gh", "api", f"repos/{REPO}/actions/artifacts/{artifact_id}/zip"]
    with subprocess.Popen(command, stdout=subprocess.PIPE, cwd=ROOT) as download:
        data = download.stdout.read(size + 1)
        if len(data) > size:
            download.kill()
            raise ValueError("ci-plan download exceeds its declared size")
        if status := download.wait():
            raise subprocess.CalledProcessError(status, command)
    if len(data) != size or "sha256:" + hashlib.sha256(data).hexdigest() != artifact["digest"]:
        raise ValueError("ci-plan ZIP does not match the listed size and SHA-256")

    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            members = archive.infolist()
            if len(members) != 1 or members[0].orig_filename != "ci-plan.json":
                raise ValueError("ci-plan ZIP must contain only ci-plan.json")
            member = members[0]
            if (not 0 < member.file_size <= MAX_PLAN_BYTES or member.flag_bits & 1
                    or member.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)):
                raise ValueError("Invalid ci-plan.json size or encoding")
            with archive.open(member) as source:
                plan = json.loads(source.read(member.file_size + 1))
    except (zipfile.BadZipFile, EOFError, RuntimeError, zlib.error) as error:
        raise ValueError(f"Invalid ci-plan artifact: {error}") from error
    if not isinstance(plan, dict):
        raise ValueError("ci-plan.json must contain an object")
    return plan


def pr_status(number):
    fields = ("author,isCrossRepository,headRefName,headRepository,state,url,isDraft,baseRefName,headRefOid,baseRefOid,mergeable,mergeStateStatus,"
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
        pages = json.loads(output("gh", "api", "--paginate", "--slurp", url))
        def matches_pr(run):
            if run["pull_requests"]:
                return any(p["number"] == number for p in run["pull_requests"])
            # Fork runs can omit the PR association. Require the exact head repository and branch.
            head_repo = (pr.get("headRepository") or {}).get("nameWithOwner")
            return (head_repo and run["head_branch"] == pr["headRefName"]
                    and (run.get("head_repository") or {}).get("full_name") == head_repo)
        def text_edit(run):
            # The workflow supplies these titles before any jobs are available.
            if run["display_title"] == f"PR text edit (run {run['id']})":
                return True
            if run["display_title"] == f"Source checks for {number}/merge":
                return False
            # A run without an explicit title may still have the skipped text-edit jobs.
            jobs = json.loads(output("gh", "api", f"repos/{REPO}/actions/runs/{run['id']}/jobs?per_page=100"))
            return any(job["name"] == "Rust quality (PR text edit)" for job in jobs["jobs"])
        current = next((r for page in pages for r in page["workflow_runs"] if matches_pr(r) and not text_edit(r)), None)
        if current and current["conclusion"] == "action_required":
            return dict(initial, status="action_required", next_action="inspect_fork_before_authorizing_ci",
                        run_url=current["html_url"])
        if current and current["status"] != "completed":
            return dict(initial, status="pending", next_action="wait_for_ci", run_url=current["html_url"])
        if current and current["conclusion"] not in (None, "success"):
            return dict(initial, status="ci_unsuccessful", next_action="inspect_ci_jobs", run_url=current["html_url"])
    if initial["status"] != "missing_evidence":
        return initial
    match = re.fullmatch(r"https://github\.com/" + re.escape(REPO) + r"/actions/runs/([0-9]+)/job/[0-9]+", gate["detailsUrl"])
    if not match:
        raise ValueError("Unexpected Rust CI check URL")
    run_id = match[1]
    run = json.loads(output("gh", "api", f"repos/{REPO}/actions/runs/{run_id}"))
    evidence = read_ci_plan(run_id)
    if evidence is None:
        return decide(pr, gate, run, None, number)
    reviews = []
    if not pr["isDraft"] and not personal_pr(pr) and pr["reviewDecision"] == "APPROVED":
        pages = json.loads(output("gh", "api", "--paginate", "--slurp", f"repos/{REPO}/pulls/{number}/reviews?per_page=100"))
        reviews = [r for page in pages for r in page]
    result = decide(pr, gate, run, evidence, number, reviews)
    if result["status"] in ("eligible", "draft_ci_passed", "personal_merge_required"):
        effective = json.loads(output("gh", "api", f"repos/{REPO}/rules/branches/main"))
        rules = merge_rules(effective)
        if result["status"] == "eligible":
            repo = json.loads(output("gh", "api", f"repos/{REPO}"))
            rules["squash_merge_available"] = squash_merge_available(repo, effective)
        result["merge_rules"] = rules
        if not all(rules.values()):
            action = ("inspect_repository_merge_settings_and_main_rules" if rules.get("squash_merge_available") is False
                      else "inspect_main_rules")
            result.update(status="policy_mismatch", next_action=action)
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
    review = sub.add_parser("pr", help="Inspect GitHub merge state and exact CI evidence",
                            description=(f"Inspect PR merge state. Read only ci-plan.json (up to {MAX_PLAN_BYTES} bytes) "
                                         f"from the run's verified ZIP (up to {MAX_PLAN_ZIP_BYTES} bytes)."))
    review.add_argument("number", type=int)
    sub.add_parser("policy", help="Audit upstream GitHub settings with maintainer read access")
    args = parser.parse_args()
    try:
        if args.command == "policy":
            result = repository_policy()
        elif args.command == "pr":
            result = pr_status(args.number)
        else:
            result = plan(args.base, args.head, args.event, args.pr_number, args.pr_head)
        print(json.dumps(result, indent=2))
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as error:
        print(json.dumps(dict(status="unavailable", next_action="inspect_input_or_service", error=str(error))))
        sys.exit(1)


if __name__ == "__main__":
    main()
