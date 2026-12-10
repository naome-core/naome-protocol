"""Exercise decisions with real Git trees and snapshots of GitHub state."""

from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from check_results import require_success
import workflow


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


class StatusTests(unittest.TestCase):
    pr = dict(headRefOid="head", baseRefOid="base", state="OPEN", isDraft=False, baseRefName="main",
              mergeable="MERGEABLE", mergeStateStatus="CLEAN", reviewDecision="APPROVED", url="pr", author={"id": "contributor"}, isCrossRepository=True,
              potentialMergeCommit={"oid": "tested"})
    check = dict(status="COMPLETED", conclusion="SUCCESS", detailsUrl="check")
    ci_run = dict(repository={"full_name": workflow.REPO}, head_sha="head", event="pull_request",
               path=".github/workflows/ci.yml", html_url="run", conclusion="success", status="completed")
    evidence = dict(pr_head="head", base_commit="base", event="pull_request", tested_commit="tested",
                    pr_number=31, qualify_packages=True, qualify_model=True, prepare_candidate=True)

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

    def test_effective_rules_require_current_base_and_github_actions_as_source(self):
        params = dict(strict_required_status_checks_policy=True,
                      required_status_checks=[dict(context="Rust CI", integration_id=15368)])
        review = dict(type="pull_request", parameters=dict(required_review_thread_resolution=True,
                      required_approving_review_count=1, require_code_owner_review=True, dismiss_stale_reviews_on_push=True))
        def rules(parameters):
            return workflow.merge_rules([review, dict(type="required_status_checks", parameters=parameters)])
        self.assertTrue(all(rules(params).values()))
        self.assertFalse(all(rules(params | {"strict_required_status_checks_policy": False}).values()))
        self.assertFalse(all(rules(params | {"required_status_checks": [dict(context="Rust CI")]}).values()))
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

    def test_personal_merge_never_authorizes_an_agent_or_a_foreign_branch(self):
        own = self.pr | dict(author={"id": workflow.MAINTAINER_NODE}, isCrossRepository=False, reviewDecision="REVIEW_REQUIRED")
        self.assertEqual(self.decide(pr=own, reviews=[]), "personal_merge_required")
        self.assertEqual(self.decide(pr=own | {"isCrossRepository": True}, reviews=[]), "maintainer_review_required")
        self.assertEqual(self.decide(pr=own, check=self.check | {"conclusion": "FAILURE"}), "ci_unsuccessful")
        self.assertEqual(self.decide(pr=own | {"mergeStateStatus": "BEHIND"}), "behind")

    def test_green_ci_does_not_override_github_merge_state(self):
        for data, expected in [({"isDraft": True}, "draft_ci_passed"), ({"mergeStateStatus": "BEHIND"}, "behind"),
                               ({"mergeable": "CONFLICTING"}, "conflict"), ({"mergeStateStatus": "BLOCKED"}, "merge_blocked"),
                               ({"reviewDecision": "CHANGES_REQUESTED"}, "changes_requested"), ({"state": "MERGED"}, "merged")]:
            self.assertEqual(self.decide(pr=self.pr | data), expected)


if __name__ == "__main__":
    unittest.main()
