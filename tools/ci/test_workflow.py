"""Exercise decisions with real Git trees and snapshots of GitHub state."""

import base64
from contextlib import redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import MagicMock, patch
import zipfile

import yaml

from check_results import require_success
import workflow
from workflow_actions import action_references, allowlist, audit_actions


class RoutingTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        mock = patch.object(workflow, "ROOT", self.root)
        mock.start()
        self.addCleanup(mock.stop)
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.name", "CI Test")
        self.git("config", "user.email", "ci@example.invalid")
        self.git("config", "commit.gpgsign", "false")
        self.base = self.change("Cargo.toml", '[package]\nversion = "0.1.15"\n')

    def git(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.root, text=True).strip()

    def change(self, name, contents):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(contents)
        self.git("add", "--all")
        self.git("commit", "-qm", "Change tracked input")
        return self.git("rev-parse", "HEAD")

    def test_feature_branch_and_merge_group_select_packaging_from_both_sides_of_rename(self):
        self.git("switch", "-qc", "feature")
        feature = self.change("src/lib.rs", "// regular source\n")
        self.assertFalse(workflow.plan(self.base, feature, "local")["qualify_packages"])
        feature = self.change("new-distribution-input", "")
        self.git("switch", "-q", "main")
        self.git("merge", "-q", "--no-ff", "feature", "-m", "Test merge")
        pr = workflow.plan(self.base, "HEAD", "pull_request", 7, feature)
        self.assertEqual(pr["reasons"], ["new-distribution-input"])
        self.assertFalse(pr["prepare_candidate"])
        self.assertEqual(pr["tested_commit"], self.git("rev-parse", "HEAD"))
        with self.assertRaises(ValueError):
            workflow.plan(self.base, "HEAD", "pull_request", 7, self.base)
        self.git("mv", "new-distribution-input", "src/moved.rs")
        self.git("commit", "-qm", "Rename input")
        self.assertTrue(workflow.plan(feature, "HEAD", "merge_group")["qualify_packages"])

    def test_version_and_notes_select_candidate_on_any_branch(self):
        self.git("switch", "-qc", "ordinary")
        note = self.change(".changes/v0.1.15/entry.yaml", "kind: change")
        self.assertTrue(workflow.plan(self.base, note, "local")["prepare_candidate"])
        bumped = self.change("Cargo.toml", '[package]\nversion = "0.1.16"\n')
        self.assertTrue(workflow.plan(note, bumped, "local")["prepare_candidate"])
        dependency = self.change("Cargo.toml", '[package]\nversion = "0.1.16"\n[dependencies]\n')
        self.assertFalse(workflow.plan(bumped, dependency, "local")["prepare_candidate"])
        self.assertFalse(workflow.plan(None, bumped, "push")["qualify_packages"])

    def test_merge_group_rejects_unrelated_range(self):
        self.git("switch", "-qc", "topic")
        topic = self.change("AGENTS.md", "Instructions")
        self.git("switch", "-q", "main")
        main = self.change("MISSION.md", "Mission")
        with self.assertRaises(ValueError):
            workflow.plan(main, topic, "merge_group")
        self.assertEqual(workflow.plan(main, topic, "local")["base_commit"], self.base)

    def test_model_and_distribution_inputs_require_package_checks(self):
        for path in ["src/search/gemma_worker.py", "src/cli/search.rs", "src/store/search_index/rank.rs",
                     "requirements-search.txt", "spec/kits/A.json", "README.md", ".github/workflows/ci.yml",
                     "tools/ci/package_release.py", "build.rs", "Cargo.lock", "rust-toolchain.toml"]:
            self.assertTrue(workflow.package_input(path), path)

    def test_cli_dispatch_change_alone_selects_packages_and_real_model(self):
        head = self.change("src/cli.rs", "// CLI search dispatch changed")
        plan = workflow.plan(self.base, head, "local")
        self.assertEqual(plan["reasons"], ["src/cli.rs"])
        self.assertTrue(plan["qualify_packages"])
        self.assertTrue(plan["qualify_model"])
        self.assertFalse(plan["prepare_candidate"])

    def test_model_fixtures_each_select_model_and_packages(self):
        for path, model_input in (("tests/fixtures/search-multilingual.jsonl", True),
                                  ("tests/fixtures/search_audio_timeline.py", True),
                                  ("tests/fixtures/ordinary.txt", False)):
            with self.subTest(path=path):
                base = self.git("rev-parse", "HEAD")
                head = self.change(path, "updated fixture")
                plan = workflow.plan(base, head, "local")
                self.assertEqual(plan["reasons"], [path] if model_input else [])
                self.assertEqual(plan["qualify_model"], model_input)
                self.assertEqual(plan["qualify_packages"], model_input)
                self.assertFalse(plan["prepare_candidate"])

    def test_custody_qualification_test_change_selects_package_jobs(self):
        path = "src/store/custody/tests.rs"
        head = self.change(path, "// custody history test\n")
        plan = workflow.plan(self.base, head, "local")
        self.assertEqual(plan["reasons"], [path])
        self.assertTrue(plan["qualify_packages"])
        self.assertFalse(plan["qualify_model"])
        self.assertFalse(plan["prepare_candidate"])
        source = self.change("src/search.rs", "// model integration\n")
        self.assertTrue(workflow.plan(self.base, source, "local")["qualify_model"])

    def test_packaged_docs_do_not_install_model_but_release_candidate_always_does(self):
        docs = self.change("README.md", "Getting started")
        plan = workflow.plan(self.base, docs, "local")
        self.assertTrue(plan["qualify_packages"])
        self.assertFalse(plan["qualify_model"])
        notes = self.change(".changes/v0.1.15/summary.txt", "Example")
        self.assertTrue(workflow.plan(docs, notes, "local")["qualify_model"])

    def test_gate_requires_selected_job_and_all_platforms(self):
        expected = dict(quality="success", linux="success", macos="success", windows_tests="success", release="success")
        needs = {k: {"result": v} for k, v in expected.items()}
        for name in expected:
            for outcome in ("cancelled", "failure", "skipped"):
                with self.assertRaises(ValueError):
                    require_success(needs | {name: {"result": outcome}}, expected)
        with self.assertRaises(ValueError):
            require_success({k:v for k,v in needs.items() if k != "release"}, expected)
        require_success(needs | {"release": {"result": "skipped"}}, expected | {"release": "skipped"})


class PolicyTests(unittest.TestCase):
    def test_ci_handles_retargeting_and_regular_pr_updates_on_main(self):
        ci = workflow.ROOT / ".github/workflows/ci.yml"
        trigger = yaml.load(ci.read_bytes(), Loader=yaml.BaseLoader)["on"]["pull_request"]
        self.assertEqual(trigger["branches"], ["main"])
        self.assertLessEqual({"opened", "synchronize", "reopened", "edited"}, set(trigger.get("types", [])))

    def test_text_edits_cannot_cancel_source_jobs_or_report_a_required_check(self):
        ci = yaml.load((workflow.ROOT / ".github/workflows/ci.yml").read_bytes(), Loader=yaml.BaseLoader)
        jobs = ci["jobs"]
        source = "github.event.action != 'edited' || github.event.changes.base != null"
        text_only = "github.event.action == 'edited' && !github.event.changes.base"
        self.assertEqual(ci["run-name"], "${{ " + text_only + " && format('PR text edit (run {0})', github.run_id) "
                         "|| format('Source checks for {0}', github.ref_name) }}")
        self.assertIn(f"({text_only})) && github.run_id", ci["concurrency"]["group"])
        for job in ("quality", "linux_tests", "macos_tests", "windows_tests"):
            self.assertEqual(jobs[job]["if"], "${{ " + source + " }}")
        for job in ("linux", "macos", "required"):
            self.assertEqual(jobs[job]["if"], "${{ always() && (" + source + ") }}")
        self.assertEqual(jobs["release"]["needs"], "quality")
        self.assertEqual(jobs["release"]["if"], "${{ needs.quality.outputs.qualify_packages == 'true' }}")
        for job, protected in (("quality", "Rust quality"), ("required", "Rust CI"),
                               ("linux", "Rust platform (Linux x86_64)"), ("macos", "Rust platform (macOS ARM64)")):
            self.assertEqual(jobs[job]["name"], protected + "${{ " + text_only + " && ' (PR text edit)' || '' }}")

    def test_squash_merge_must_be_available_for_external_prs(self):
        def rule(*methods):
            return {"type": "pull_request", "parameters": {"allowed_merge_methods": list(methods)}}
        rules = [rule("rebase", "squash"), rule("squash")]
        self.assertTrue(workflow.squash_merge_available({"allow_squash_merge": True}, rules))
        self.assertFalse(workflow.squash_merge_available({"allow_squash_merge": False}, rules))
        self.assertFalse(workflow.squash_merge_available({"allow_squash_merge": True}, [*rules, rule("rebase")]))

    def test_tag_bypass_is_limited_to_the_release_operator_role(self):
        operator = dict(actor_type="OrganizationAdmin", actor_id=None, bypass_mode="always")
        rule = dict(target="tag", enforcement="active", conditions={"ref_name": {"include": ["refs/tags/v*"], "exclude": []}},
                    rules=[dict(type=t) for t in ("creation", "update", "deletion")], bypass_actors=[operator])
        self.assertTrue(workflow.release_tags_protected([rule]))
        writer = dict(actor_type="RepositoryRole", actor_id=4, bypass_mode="always")
        for actors in ([writer], [operator, writer], [operator | {"bypass_mode": "exempt"}], [], None):
            self.assertFalse(workflow.release_tags_protected([rule | {"bypass_actors": actors}]), actors)
        for override in ({"enforcement": "disabled"}, {"rules": [{"type": "creation"}]},
                         {"conditions": {"ref_name": {"include": ["refs/tags/v*"], "exclude": ["refs/tags/v1*"]}}}):
            self.assertFalse(workflow.release_tags_protected([rule | override]))

    def test_policy_compares_upstream_and_checkout_workflows_with_the_live_selection(self):
        sha = "a" * 40
        checkout, upload = "actions/checkout@" + sha, "actions/upload-artifact@" + sha
        selection = dict(github_owned_allowed=False, verified_allowed=False, patterns_allowed=["actions/checkout@*"])
        workflow_path = ".github/workflows/test.yaml"
        upstream = f"jobs: {{test: {{steps: [{{uses: {checkout}}}, {{uses: {upload}}}]}}}}"
        responses = {
            "/git/trees/main?recursive=1": dict(truncated=False, tree=[dict(path=workflow_path, type="blob", sha="blob")]),
            "/git/blobs/blob": {"content": base64.b64encode(upstream.encode()).decode()},
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            path = root / workflow_path
            path.parent.mkdir(parents=True)
            path.write_text(f"jobs: {{test: {{steps: [{{uses: {checkout}}}]}}}}")
            ok, missing, unpinned = audit_actions(responses.__getitem__, root, selection)
            self.assertFalse(ok)
            self.assertEqual(missing, {"main": [upload], "checkout": []})
            path.write_text(upstream)
            ok, missing, unpinned = audit_actions(responses.__getitem__, root, selection)
            self.assertFalse(ok)
            self.assertEqual(missing, {"main": [upload], "checkout": [upload]})
            ok, missing, unpinned = audit_actions(responses.__getitem__, root, selection | {"patterns_allowed": ["actions/checkout@*", upload]})
            self.assertTrue(ok)
            self.assertFalse(any(missing.values()))
            self.assertFalse(any(unpinned.values()))

    def test_allowlisted_but_unpinned_reference_is_reported_separately(self):
        ref = "actions/checkout@v7"
        selection = dict(github_owned_allowed=False, verified_allowed=False, patterns_allowed=["actions/checkout@*"])
        ok, missing, unpinned = allowlist(selection, {"checkout": {ref}})
        self.assertTrue(ok)
        self.assertEqual(missing["checkout"], [])
        self.assertEqual(unpinned["checkout"], [ref])

    def test_allowlist_accepts_named_third_party_actions_and_workflows(self):
        sha = "a" * 40
        refs = {f"Example-org/Build_Tools.v2@{sha}", f"partner/tools/.github/workflows/check.yml@{sha}"}
        selection = dict(github_owned_allowed=False, verified_allowed=False, patterns_allowed=sorted(refs))
        sources = {"checkout": refs}
        self.assertEqual(allowlist(selection, sources), (True, {"checkout": []}, {"checkout": []}))
        for pattern in ("*/Build_Tools.v2@*", "Example-org/*@*", "Example-org/Build_Tools.v2@v1"):
            with self.subTest(pattern=pattern):
                self.assertFalse(allowlist(selection | {"patterns_allowed": [*refs, pattern]}, sources)[0])

    def test_invalid_workflow_structure_returns_cli_json_with_path(self):
        path = ".github/workflows/test.yml"
        local = ".github/actions/test/action.yml"
        repo = "repos/" + workflow.REPO
        responses = {repo + "/rules/branches/main": [], repo: {},
                     repo + "/actions/permissions": {"allowed_actions": "selected"},
                     repo + "/actions/permissions/selected-actions": {}}
        def gh_output(command, subcommand, endpoint):
            self.assertEqual((command, subcommand), ("gh", "api"))
            return json.dumps(responses[endpoint])

        for invalid_path, contents in ((path, "jobs:"), (path, "jobs: {}"), (path, "[]"), (path, "jobs: {build: null}"),
                                       (path, "jobs: {build: {steps: [null]}}"),
                                       (path, "jobs: {build: {uses: 123}}"),
                                       (path, "jobs: {build: {uses: ./.github/workflows/test.yml, steps: []}}"),
                                       (local, "runs: {using: composite, steps: null}")):
            with self.subTest(path=invalid_path, contents=contents), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp).resolve()
                files = {path: "jobs: {build: {steps: [{uses: ./.github/actions/test}]}}", invalid_path: contents}
                for name, body in files.items():
                    (root / name).parent.mkdir(parents=True, exist_ok=True)
                    (root / name).write_text(body)
                with (patch.object(workflow, "ROOT", root), patch.object(workflow, "output", gh_output),
                      patch("sys.argv", ["workflow.py", "policy"]), redirect_stdout(io.StringIO()) as stdout):
                    with self.assertRaises(SystemExit) as stopped:
                        workflow.main()
                self.assertEqual(stopped.exception.code, 1)
                result = json.loads(stdout.getvalue())
                self.assertEqual(result["status"], "unavailable")
                self.assertEqual(result["next_action"], "inspect_input_or_service")
                self.assertIn(invalid_path, result["error"])

    def test_action_inventory_follows_composites_and_ignores_shell_text(self):
        ref = "actions/cache@" + "b" * 40
        reuse = "another/project/.github/workflows/test.yml@" + "a" * 40
        files = {
            ".github/workflows/test.yml": f"""jobs:
  local: {{uses: ./.github/workflows/build.yml}}
  external: {{uses: {reuse}}}
""",
            ".github/workflows/build.yml": """jobs:
  build:
    steps:
      - run: |
          echo 'uses: actions/unused@version'
      - uses: ./.github/actions/build
""",
            ".github/actions/build/action.yaml": f"runs: {{using: composite, steps: [{{'uses': '{ref}'}}]}}",
        }
        self.assertEqual(action_references(files, files.get), {ref, reuse})
        files.pop(".github/actions/build/action.yaml")
        with self.assertRaisesRegex(ValueError, "local action"):
            action_references(files, files.get)
        self.assertFalse(allowlist(dict(github_owned_allowed=True, verified_allowed=False,
                                        patterns_allowed=["actions/cache@*"]), {"checkout": {ref}})[0])

    def test_job_identifiers_that_look_like_yaml_booleans_remain_distinct(self):
        path = ".github/workflows/test.yml"
        refs = {job: f"example/{job}@{'a' * 40}" for job in ("on", "yes", "off", "no", "true", "false")}
        content = "jobs:\n" + "".join(f"  {job}: {{steps: [{{uses: {ref}}}]}}\n" for job, ref in refs.items())
        self.assertEqual(action_references([path], {path: content}.get), set(refs.values()))

    def test_local_reusable_workflow_must_exist_in_the_callers_tree(self):
        caller, target = ".github/workflows/ci.yml", ".github/workflows/build.yaml"
        files = {caller: f"jobs: {{build: {{uses: ./{target}}}}}", target: "jobs: {test: {steps: [{run: test}]}}"}
        selection = dict(github_owned_allowed=False, verified_allowed=False, patterns_allowed=["actions/checkout@*"])
        for missing_from in (None, "main", "checkout"):
            with self.subTest(missing_from=missing_from), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp).resolve()
                (root / caller).parent.mkdir(parents=True)
                tree = []
                responses = {"/git/trees/main?recursive=1": dict(truncated=False, tree=tree)}
                for i, (path, body) in enumerate(files.items()):
                    if path != target or missing_from != "checkout":
                        (root / path).write_text(body)
                    if path != target or missing_from != "main":
                        tree.append(dict(path=path, sha=str(i), type="blob"))
                        responses[f"/git/blobs/{i}"] = {"content": base64.b64encode(body.encode()).decode()}
                if missing_from:
                    with self.assertRaises(ValueError) as error:
                        audit_actions(responses.__getitem__, root, selection)
                    for part in (missing_from, caller, "jobs.build", target):
                        self.assertIn(part, str(error.exception))
                else:
                    self.assertTrue(audit_actions(responses.__getitem__, root, selection)[0])


class StatusTests(unittest.TestCase):
    pr = dict(headRefOid="head", baseRefOid="base", state="OPEN", isDraft=False, baseRefName="main",
              mergeable="MERGEABLE", mergeStateStatus="CLEAN", reviewDecision="APPROVED", url="pr", author={"id": "contributor"}, isCrossRepository=True,
              potentialMergeCommit={"oid": "tested"})
    check = dict(status="COMPLETED", conclusion="SUCCESS", detailsUrl="check")
    ci_run = dict(repository={"full_name": workflow.REPO}, head_sha="head", event="pull_request",
               path=".github/workflows/ci.yml", html_url="run", conclusion="success", status="completed")
    evidence = dict(pr_head="head", base_commit="base", event="pull_request", tested_commit="tested",
                    pr_number=31, qualify_packages=True, qualify_model=True, prepare_candidate=True)

    def plan_zip(self, entries):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for name, content in entries:
                archive.writestr(name, content)
        data = buffer.getvalue()
        artifact = dict(name="ci-plan", expired=False, id=81, workflow_run={"id": 123}, size_in_bytes=len(data),
                        digest="sha256:" + hashlib.sha256(data).hexdigest())
        return data, artifact

    def mock_download(self, data):
        download = MagicMock()
        process = download.return_value.__enter__.return_value
        process.stdout = io.BytesIO(data)
        process.wait.return_value = 0
        return download

    def decide(self, **changes):
        args = dict(pr=self.pr, check=self.check, run=self.ci_run, evidence=self.evidence, number=31,
                    reviews=[dict(user={"id": workflow.MAINTAINER_ID}, state="APPROVED", commit_id="head")])
        return workflow.decide(**(args | changes))["status"]

    def test_only_exact_current_pr_may_be_eligible(self):
        self.assertEqual(self.decide(), "eligible")
        for field in ("pr_head", "base_commit", "tested_commit", "pr_number", "event"):
            self.assertEqual(self.decide(evidence=self.evidence | {field: "different"}), "stale_evidence")
        for field in ("head_sha", "path", "event"):
            self.assertEqual(self.decide(run=self.ci_run | {field: "different"}), "stale_evidence")
        self.assertEqual(self.decide(check=None), "missing_ci")
        self.assertEqual(self.decide(evidence=None), "missing_evidence")
        self.assertEqual(self.decide(check=self.check | {"conclusion": "SKIPPED"}), "ci_unsuccessful")
        self.assertEqual(self.decide(run=self.ci_run | {"conclusion": "cancelled"}), "ci_unsuccessful")

    def test_run_without_aggregate_reports_its_outcome_for_the_matching_pr(self):
        pr = self.pr | dict(headRefName="feature", headRepository={"nameWithOwner": "fork/project"}, statusCheckRollup=[])
        run = self.ci_run | dict(id=41, display_title="Source checks for 31/merge",
                                 head_branch="feature", head_repository={"full_name": "fork/project"},
                                 pull_requests=[{"number": 31}])
        for runs, status, action in (
            ([], "missing_ci", "check_workflow_trigger"),
            ([run], "missing_ci", "check_workflow_trigger"),
            ([run | {"status": "in_progress", "conclusion": None}], "pending", "wait_for_ci"),
            ([run | {"conclusion": "action_required"}], "action_required", "inspect_fork_before_authorizing_ci"),
            ([run | {"conclusion": "failure"}], "ci_unsuccessful", "inspect_ci_jobs"),
            ([run | {"conclusion": "cancelled", "pull_requests": []}], "ci_unsuccessful", "inspect_ci_jobs"),
            ([run | {"conclusion": "failure", "pull_requests": [{"number": 32}]}], "missing_ci", "check_workflow_trigger"),
        ):
            with self.subTest(runs=runs), patch.object(workflow, "output", side_effect=[json.dumps(pr), json.dumps([{"workflow_runs": runs}])]):
                result = workflow.pr_status(31)
                self.assertEqual((result["status"], result["next_action"]), (status, action))
                if status != "missing_ci":
                    self.assertEqual(result["run_url"], run["html_url"])

    def test_text_edits_do_not_hide_the_source_run_or_stand_in_for_it(self):
        pr = self.pr | {"statusCheckRollup": []}
        source = self.ci_run | dict(id=40, display_title="Source checks for 31/merge", pull_requests=[{"number": 31}])
        edit = source | dict(id=42, html_url="text", display_title="PR text edit (run 42)", status="queued", conclusion=None)
        finished_edit = edit | dict(id=41, display_title="An edited PR title", status="completed", conclusion="success")
        for state, conclusion, expected in (("in_progress", None, "pending"), ("completed", "failure", "ci_unsuccessful"),
                                            ("completed", "action_required", "action_required"), ("completed", "success", "missing_ci")):
            pages = [{"workflow_runs": [edit, finished_edit]}, {"workflow_runs": [source | dict(status=state, conclusion=conclusion)]}]
            def output(*args):
                if args[:2] == ("gh", "pr"):
                    return json.dumps(pr)
                if "/workflows/ci.yml/runs?" in args[-1]:
                    return json.dumps(pages if "--paginate" in args else pages[0])
                self.assertEqual(args[-1], f"repos/{workflow.REPO}/actions/runs/41/jobs?per_page=100")
                return json.dumps({"jobs": [{"name": "Rust quality (PR text edit)", "conclusion": "skipped"}]})
            with self.subTest(state=state, conclusion=conclusion), patch.object(workflow, "output", output):
                result = workflow.pr_status(31)
                self.assertEqual(result["status"], expected)
                if expected != "missing_ci":
                    self.assertEqual(result["run_url"], source["html_url"])
                pages.pop()
                self.assertEqual(workflow.pr_status(31)["status"], "missing_ci")

    def test_source_run_that_failed_before_jobs_existed_is_still_reported(self):
        run = self.ci_run | dict(id=45, display_title="Fix PR text edit handling", pull_requests=[{"number": 31}],
                                 conclusion="failure")
        responses = [self.pr | {"statusCheckRollup": []}, [{"workflow_runs": [run]}], {"jobs": []}]
        with patch.object(workflow, "output", side_effect=[json.dumps(r) for r in responses]):
            result = workflow.pr_status(31)
            self.assertEqual((result["status"], result["run_url"]), ("ci_unsuccessful", run["html_url"]))

    def test_external_pr_eligibility_requires_effective_squash_merge(self):
        repo = "repos/" + workflow.REPO
        url = f"https://github.com/{workflow.REPO}/actions/runs/123/job/456"
        pr = self.pr | {"statusCheckRollup": [self.check | dict(name="Rust CI", workflowName="CI", detailsUrl=url)]}
        data, artifact = self.plan_zip([("ci-plan.json", json.dumps(self.evidence))])
        rules = [dict(type="pull_request", parameters=dict(required_review_thread_resolution=True,
                      required_approving_review_count=1, require_code_owner_review=True, dismiss_stale_reviews_on_push=True)),
                 dict(type="required_status_checks", parameters=dict(strict_required_status_checks_policy=True,
                      required_status_checks=[dict(context=c, integration_id=15368) for c in workflow.REQUIRED_CHECKS]))]
        for enabled, methods, expected in ((True, ["squash", "rebase"], "eligible"),
                                           (True, ["rebase"], "policy_mismatch"), (False, ["squash"], "policy_mismatch")):
            rules[0]["parameters"]["allowed_merge_methods"] = methods
            responses = {repo: {"allow_squash_merge": enabled}, repo + "/rules/branches/main": rules,
                         repo + "/actions/runs/123": self.ci_run,
                         repo + "/actions/runs/123/artifacts?name=ci-plan": [{"artifacts": [artifact | {"expired": True, "id": 80}]}, {"artifacts": [artifact]}],
                         repo + "/pulls/31/reviews?per_page=100": [[dict(user={"id": workflow.MAINTAINER_ID},
                             state="APPROVED", commit_id="head")]]}
            def output(*args):
                if args[:3] == ("gh", "pr", "view"):
                    return json.dumps(pr)
                self.assertEqual(args[:2], ("gh", "api"))
                return json.dumps(responses[args[-1]])
            with (self.subTest(enabled=enabled, methods=methods), patch.object(workflow, "output", output),
                  patch.object(subprocess, "Popen", self.mock_download(data)) as download):
                result = workflow.pr_status(31)
                download.assert_called_once_with(["gh", "api", repo + "/actions/artifacts/81/zip"], stdout=subprocess.PIPE, cwd=workflow.ROOT)
                self.assertEqual(result["status"], expected)
                self.assertIs(result["merge_rules"]["squash_merge_available"], expected == "eligible")
                if expected == "policy_mismatch":
                    self.assertEqual(result["next_action"], "inspect_repository_merge_settings_and_main_rules")

    def test_ci_plan_limits_are_enforced_before_download_and_before_opening_a_member(self):
        data, artifact = self.plan_zip([("ci-plan.json", "{}")])
        for plans, problem in (([artifact | {"size_in_bytes": workflow.MAX_PLAN_ZIP_BYTES + 1}], "metadata"),
                               ([artifact | {"workflow_run": {"id": 124}}], "metadata"),
                               ([artifact, artifact | {"id": 82}], "Multiple"), ([], None), ([artifact | {"expired": True}], None)):
            with (self.subTest(plans=plans), patch.object(workflow, "output", return_value=json.dumps([{"artifacts": plans}])),
                  patch.object(subprocess, "Popen") as download):
                if problem:
                    with self.assertRaisesRegex(ValueError, problem):
                        workflow.read_ci_plan("123")
                else:
                    self.assertIsNone(workflow.read_ci_plan("123"))
                download.assert_not_called()
        for entries, limit, problem in (([("ci-plan.json", "{}"), ("other.txt", "extra")], 2, "only ci-plan.json"),
                                        ([("plan.json", "{}")], 2, "only ci-plan.json"),
                                        ([("ci-plan.json", "{}")], 1, "size or encoding")):
            data, artifact = self.plan_zip(entries)
            with (self.subTest(entries=entries, limit=limit), patch.object(workflow, "MAX_PLAN_BYTES", limit),
                  patch.object(workflow, "output", return_value=json.dumps([{"artifacts": [artifact]}])),
                  patch.object(subprocess, "Popen", self.mock_download(data)),
                  patch.object(zipfile.ZipFile, "open", side_effect=AssertionError("Unexpected member read")),
                  self.assertRaisesRegex(ValueError, problem)):
                workflow.read_ci_plan("123")

    def test_ci_plan_rejects_truncated_replaced_and_oversized_downloads(self):
        data, artifact = self.plan_zip([("ci-plan.json", "{}")])
        for received, problem in ((data[:-1], "SHA-256"), (b"x" * len(data), "SHA-256"), (data + b"extra", "declared size")):
            with (self.subTest(problem=problem), patch.object(workflow, "output", return_value=json.dumps([{"artifacts": [artifact]}])),
                  patch.object(subprocess, "Popen", self.mock_download(received)) as download):
                with self.assertRaisesRegex(ValueError, problem):
                    workflow.read_ci_plan("123")
                if len(received) > len(data):
                    process = download.return_value.__enter__.return_value
                    self.assertEqual(process.stdout.tell(), len(data) + 1)
                    process.kill.assert_called_once()

    def test_pr_cli_rejects_extra_ci_plan_member_even_with_green_gate(self):
        url = f"https://github.com/{workflow.REPO}/actions/runs/123/job/456"
        pr = self.pr | {"statusCheckRollup": [self.check | dict(name="Rust CI", workflowName="CI", detailsUrl=url)]}
        data, artifact = self.plan_zip([("ci-plan.json", json.dumps(self.evidence)), ("extra.txt", "unused")])
        responses = [pr, self.ci_run, [{"artifacts": [artifact]}]]
        with (patch("sys.argv", ["workflow.py", "pr", "31"]),
              patch.object(workflow, "output", side_effect=[json.dumps(r) for r in responses]),
              patch.object(subprocess, "Popen", self.mock_download(data)), redirect_stdout(io.StringIO()) as stdout,
              self.assertRaises(SystemExit) as stopped):
            workflow.main()
        self.assertEqual(stopped.exception.code, 1)
        result = json.loads(stdout.getvalue())
        self.assertEqual(result["status"], "unavailable")
        self.assertIn("only ci-plan.json", result["error"])

    def test_effective_rules_require_current_base_and_github_actions_as_source(self):
        names = ["Rust CI", "Rust quality", "Rust platform (Linux x86_64)", "Rust platform (macOS ARM64)"]
        checks = [dict(context=name, integration_id=15368) for name in names]
        params = dict(strict_required_status_checks_policy=True, required_status_checks=checks)
        review = dict(type="pull_request", parameters=dict(required_review_thread_resolution=True,
                      required_approving_review_count=1, require_code_owner_review=True, dismiss_stale_reviews_on_push=True))
        def rules(parameters):
            return workflow.merge_rules([review, dict(type="required_status_checks", parameters=parameters)])
        self.assertTrue(all(rules(params).values()))
        self.assertFalse(all(rules(params | {"strict_required_status_checks_policy": False}).values()))
        for check in checks:
            others = [c for c in checks if c != check]
            for replacement in ([], [dict(context=check["context"])], [check | {"integration_id": 42}]):
                with self.subTest(name=check["context"], replacement=replacement):
                    self.assertFalse(rules(params | {"required_status_checks": others + replacement})["current_base_and_actions_gate"])
        split = [dict(type="required_status_checks", parameters=dict(strict_required_status_checks_policy=i == 0,
                      required_status_checks=[c])) for i, c in enumerate(checks)]
        self.assertTrue(workflow.merge_rules(split)["current_base_and_actions_gate"])
        self.assertFalse(all(workflow.merge_rules([]).values()))

    def test_ownership_includes_the_rules_themselves(self):
        self.assertTrue(workflow.sole_code_owner((workflow.ROOT / ".github/CODEOWNERS").read_text()))
        self.assertFalse(workflow.sole_code_owner("src/** @EliasPapavlassopoulos"))
        self.assertFalse(workflow.sole_code_owner("* @EliasPapavlassopoulos\n.github/ @someone"))

    def test_external_pr_requires_current_personal_github_review(self):
        approval = dict(user={"id": workflow.MAINTAINER_ID}, state="APPROVED", commit_id="head")
        for reviews in ([], [approval | {"commit_id": "old"}], [approval | {"user": {"id": 42}}],
                        [approval, approval | {"state": "DISMISSED"}], [approval, approval | {"state": "CHANGES_REQUESTED"}]):
            self.assertEqual(self.decide(reviews=reviews), "maintainer_review_required")
        self.assertEqual(self.decide(reviews=[approval, approval | {"state": "COMMENTED"}]), "eligible")
        self.assertEqual(self.decide(pr=self.pr | {"reviewDecision": "REVIEW_REQUIRED"}), "maintainer_review_required")

    def test_unattributed_reviews_do_not_grant_or_cancel_maintainer_approval(self):
        approval = dict(user={"id": workflow.MAINTAINER_ID}, state="APPROVED", commit_id="head")
        for author in (None, {}):
            with self.subTest(author=author):
                unknown = approval | {"user": author}
                self.assertEqual(self.decide(reviews=[unknown]), "maintainer_review_required")
                self.assertEqual(self.decide(reviews=[unknown, approval]), "eligible")
                self.assertEqual(self.decide(reviews=[approval, unknown | {"state": "CHANGES_REQUESTED"}]), "eligible")
                self.assertEqual(self.decide(reviews=[unknown, approval | {"commit_id": "old"}]), "maintainer_review_required")

    def test_personal_merge_never_authorizes_an_agent_or_a_foreign_branch(self):
        own = self.pr | dict(author={"id": workflow.MAINTAINER_NODE}, isCrossRepository=False, reviewDecision="REVIEW_REQUIRED")
        self.assertEqual(self.decide(pr=own, reviews=[]), "personal_merge_required")
        self.assertEqual(self.decide(pr=own | {"isCrossRepository": True}, reviews=[]), "maintainer_review_required")
        self.assertEqual(self.decide(pr=own, check=self.check | {"conclusion": "FAILURE"}), "ci_unsuccessful")
        self.assertEqual(self.decide(pr=own | {"mergeStateStatus": "BEHIND"}), "behind")

    def test_bot_pr_without_author_id_requires_current_maintainer_review(self):
        bot = self.pr | dict(author={"is_bot": True, "login": "app/dependabot"}, isCrossRepository=False)
        self.assertEqual(self.decide(pr=bot, reviews=[]), "maintainer_review_required")
        self.assertEqual(self.decide(pr=bot), "eligible")

    def test_green_ci_does_not_override_github_merge_state(self):
        for data, expected in [({"isDraft": True}, "draft_ci_passed"), ({"mergeStateStatus": "BEHIND"}, "behind"),
                               ({"mergeable": "CONFLICTING"}, "conflict"), ({"mergeStateStatus": "BLOCKED"}, "merge_blocked"),
                               ({"reviewDecision": "CHANGES_REQUESTED"}, "changes_requested"), ({"state": "MERGED"}, "merged")]:
            self.assertEqual(self.decide(pr=self.pr | data), expected)


if __name__ == "__main__":
    unittest.main()
