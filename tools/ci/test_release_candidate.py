"""Public release behavior, with isolated packages and a simulated GitHub publisher."""

import hashlib
from contextlib import redirect_stdout
import io
import json
import subprocess
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zipfile
import zlib

import release_candidate as release


class CandidateTest(unittest.TestCase):
    tag = "v0.1.15"
    previous = "v0.1.14"
    commit = "b" * 40
    run_id = "1234"

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        self.packages, self.output = root / "packages", root / "candidate"
        for label, owner, name, sidecar in release.downloads(self.tag):
            directory = self.packages / owner
            directory.mkdir(parents=True, exist_ok=True)
            data = label.encode()
            if sidecar:
                (directory / name).write_bytes(data)
                (directory / sidecar).write_text(f"{hashlib.sha256(data).hexdigest()}  {name}\n")
            elif name == release.PAPER:
                (directory / name).write_bytes(b"test paper")
            else:
                self.crate = directory / name
                self.write_crate(self.commit)
        self.env = dict(GITHUB_REPOSITORY=release.REPO, GITHUB_EVENT_NAME="workflow_dispatch",
                        GITHUB_REF="refs/heads/main", GITHUB_SHA=self.commit)
        self.reviews = [dict(state="approved", environments=[dict(name="protocol-release")])]
        self.runs = [dict(conclusion="success", head_sha=self.commit, head_branch="main", event="push")]

    def write_crate(self, commit):
        with tarfile.open(self.crate, "w:gz") as archive:
            for name, data in [(".cargo_vcs_info.json", json.dumps({"git": {"sha1": commit}}).encode()),
                               ("spec/" + release.PAPER, b"test paper")]:
                info = tarfile.TarInfo(self.crate.stem + "/" + name)
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))

    def prepare(self):
        release.prepare(self.packages, self.output, self.tag, self.previous, self.commit, self.run_id, "Editorial text\n")

    def zip_candidate(self, name, compression=zipfile.ZIP_STORED):
        path = self.output.parent / name
        with zipfile.ZipFile(path, "w", compression=compression) as archive:
            for file in sorted(self.output.rglob("*")):
                if file.is_file():
                    archive.write(file, file.relative_to(self.output))
        return path

    def test_previous_release_is_published_stable_reachable_and_older(self):
        published = ["v0.1.9", "v0.1.11", "v0.1.12-rc.1", "v0.1.14", "v0.1.15", "v0.1.16"]
        reachable = ["v0.1.9", "v0.1.11", "v0.1.12-rc.1", "v0.1.13", "v0.1.15", "v0.1.16"]
        self.assertEqual(release.previous_release(self.tag, published, reachable), "v0.1.11")

    def test_complete_downloads_have_verified_digests_sidecars_and_links(self):
        self.prepare()
        notes = (self.output / "release-notes.md").read_text()
        self.assertTrue(notes.startswith("Editorial text\n\n### Downloads"))
        assets = list((self.output / "assets").iterdir())
        self.assertEqual(len(assets), 8)
        for asset in assets:
            self.assertIn(f"/download/{self.tag}/{asset.name})", notes)
            if not asset.name.endswith(".sha256"):
                self.assertIn(release.sha256(asset), notes)
        for link in ("compare/v0.1.14...v0.1.15", "blob/v0.1.15/README.md", "actions/runs/1234"):
            self.assertIn(link, notes)

    def test_inspect_pins_one_artifact_across_two_builds_of_the_same_run(self):
        self.prepare()
        first = self.zip_candidate("first.zip")
        # A rebuilt native package and its new manifest are internally consistent.
        _, owner, name, sidecar = release.downloads(self.tag)[0]
        binary = self.packages / owner / name
        binary.write_bytes(b"second build")
        (binary.parent / sidecar).write_text(f"{release.sha256(binary)}  {name}\n")
        self.output = self.output.parent / "rebuilt"
        self.prepare()
        second = self.zip_candidate("second.zip")
        artifacts = {41: first, 42: second}
        def api(endpoint):
            artifact_id = int(endpoint.removeprefix("actions/artifacts/"))
            return dict(id=artifact_id, name="release-candidate", workflow_run={"id": int(self.run_id)},
                        digest="sha256:" + release.sha256(artifacts[artifact_id]), size_in_bytes=artifacts[artifact_id].stat().st_size)
        for zip_path, artifact_id, digest_from, run, commit, valid in (
            (first, 41, first, self.run_id, self.commit, True),
            (second, 42, second, self.run_id, self.commit, True),
            (first, 42, second, self.run_id, self.commit, False),
            (first, 42, first, self.run_id, self.commit, False),
            (second, 42, second, "1000", self.commit, False),
            (second, 42, second, self.run_id, "a" * 40, False),
        ):
            argv = ["release_candidate.py", "inspect", "--archive", str(zip_path), "--artifact-id", str(artifact_id),
                    "--sha256", release.sha256(digest_from), "--commit", commit, "--run", run]
            with (self.subTest(args=argv), patch("sys.argv", argv), patch.object(release, "api", side_effect=api),
                  redirect_stdout(io.StringIO()) as stdout):
                if valid:
                    release.main()
                else:
                    with self.assertRaises(SystemExit) as stopped:
                        release.main()
                    self.assertEqual(stopped.exception.code, 1)
                result = json.loads(stdout.getvalue())
                self.assertEqual(result["status"], "verified" if valid else "invalid_candidate")
                if valid:
                    self.assertEqual(result["artifact_id"], str(artifact_id))
                    self.assertEqual(result["artifact_sha256"], release.sha256(zip_path))
                    self.assertIn(result["candidate"]["assets"][name], result["release_notes"])

        # The protected publisher must not reach release creation with stale ZIP bytes.
        argv = ["release_candidate.py", "publish", self.previous, "--artifact-id", "42", "--sha256", release.sha256(second)]
        def stale_download(command, stdout, check):
            self.assertEqual(command[-1], f"repos/{release.REPO}/actions/artifacts/42/zip")
            stdout.write(first.read_bytes())
        with (patch("sys.argv", argv), patch.dict("os.environ", GITHUB_RUN_ID=self.run_id),
              patch.object(release, "api", side_effect=api), patch.object(release, "git", return_value=self.commit),
              patch.object(release.subprocess, "run", side_effect=stale_download), patch.object(release, "publish") as publish):
            with self.assertRaisesRegex(ValueError, "SHA-256 differs"):
                release.main()
            publish.assert_not_called()

    def test_inspect_enforces_size_limits_before_opening_any_zip_member(self):
        self.prepare()
        archive = self.zip_candidate("preview.zip", zipfile.ZIP_DEFLATED)
        digest = release.sha256(archive)
        metadata = dict(id=41, name="release-candidate", workflow_run={"id": int(self.run_id)},
                        digest="sha256:" + digest, size_in_bytes=archive.stat().st_size)
        argv = ["release_candidate.py", "inspect", "--archive", str(archive), "--artifact-id", "41", "--sha256", digest,
                "--commit", self.commit, "--run", self.run_id]
        with zipfile.ZipFile(archive) as zipped:
            limits = dict(MAX_MANIFEST_BYTES=zipped.getinfo("candidate.json").file_size,
                          MAX_NOTES_BYTES=zipped.getinfo("release-notes.md").file_size,
                          MAX_CANDIDATE_BYTES=sum(i.file_size for i in zipped.infolist()), MAX_ZIP_BYTES=archive.stat().st_size)
        with patch("sys.argv", argv), patch.object(release, "api", return_value=metadata), patch.multiple(release, **limits):
            with redirect_stdout(io.StringIO()) as stdout:
                release.main()
            self.assertEqual(json.loads(stdout.getvalue())["status"], "verified")
            for key, reason in (("MAX_MANIFEST_BYTES", "Manifest"), ("MAX_NOTES_BYTES", "Release notes"),
                                ("MAX_CANDIDATE_BYTES", "Unpacked candidate"), ("MAX_ZIP_BYTES", "Candidate ZIP")):
                with (self.subTest(limit=key), patch.object(release, key, limits[key] - 1),
                      patch.object(zipfile.ZipFile, "open", side_effect=AssertionError("Member opened before size checks")),
                      redirect_stdout(io.StringIO()) as stdout):
                    with self.assertRaises(SystemExit) as stopped:
                        release.main()
                    self.assertEqual(stopped.exception.code, 1)
                    result = json.loads(stdout.getvalue())
                    self.assertEqual(result["status"], "invalid_candidate")
                    self.assertIn(reason, result["error"])

    def test_prepare_does_not_emit_a_candidate_too_large_to_inspect(self):
        with patch.object(release, "MAX_NOTES_BYTES", 100), self.assertRaisesRegex(ValueError, "Release notes exceed"):
            self.prepare()
        self.assertFalse(self.output.exists())

    def test_inspect_returns_invalid_candidate_for_unreadable_zip_members(self):
        self.prepare()
        archive = self.zip_candidate("preview.zip", zipfile.ZIP_DEFLATED)
        digest = release.sha256(archive)
        metadata = dict(id=41, name="release-candidate", workflow_run={"id": int(self.run_id)},
                        digest="sha256:" + digest, size_in_bytes=archive.stat().st_size)
        argv = ["release_candidate.py", "inspect", "--archive", str(archive), "--artifact-id", "41", "--sha256", digest,
                "--commit", self.commit, "--run", self.run_id]
        with zipfile.ZipFile(archive) as zipped:
            members = zipped.infolist()
        members[-1].flag_bits |= 1
        for error, simulate in (
            ("Encrypted", patch.object(zipfile.ZipFile, "infolist", return_value=members)),
            ("invalid deflate", patch.object(zipfile.ZipExtFile, "read", side_effect=zlib.error("invalid deflate"))),
        ):
            with (self.subTest(error=error), simulate, patch("sys.argv", argv), patch.object(release, "api", return_value=metadata),
                  redirect_stdout(io.StringIO()) as stdout):
                with self.assertRaises(SystemExit) as stopped:
                    release.main()
                self.assertEqual(stopped.exception.code, 1)
                result = json.loads(stdout.getvalue())
                self.assertEqual((result["status"], result["next_action"]), ("invalid_candidate", "inspect_qualification"))
                self.assertIn(error, result["error"])

    def test_oversize_remote_zip_is_rejected_before_download(self):
        metadata = dict(id=41, name="release-candidate", workflow_run={"id": int(self.run_id)},
                        digest="sha256:" + "a" * 64, size_in_bytes=release.MAX_ZIP_BYTES + 1)
        with patch.object(release, "api", return_value=metadata), patch.object(release.subprocess, "run") as download:
            with self.assertRaisesRegex(ValueError, "Candidate ZIP exceeds"):
                release.unpack_artifact(self.output.parent, "41", "a" * 64, self.run_id)
            download.assert_not_called()

    def test_missing_extra_or_corrupt_file_never_produces_a_candidate(self):
        sidecar = next(self.packages.rglob("*.sha256"))
        for path, content in [(sidecar, None), (self.packages / "extra", b"extra"), (sidecar, b"bad")]:
            with self.subTest(path=path, content=content):
                original = path.read_bytes() if path.exists() else None
                if content is None:
                    path.unlink()
                else:
                    path.write_bytes(content)
                with self.assertRaises(ValueError):
                    self.prepare()
                self.assertFalse(self.output.exists())
                if original is None:
                    path.unlink()
                else:
                    path.write_bytes(original)

    def test_mismatched_crate_and_paper_are_rejected(self):
        self.write_crate("a" * 40)
        with self.assertRaisesRegex(ValueError, "commit"):
            self.prepare()
        self.write_crate(self.commit)
        (self.crate.parent / release.PAPER).write_bytes(b"different")
        with self.assertRaisesRegex(ValueError, "whitepapers"):
            self.prepare()

    def test_approval_and_successful_main_ci_must_match(self):
        release.check_approval(self.env, self.commit, self.reviews, self.runs)
        for env, reviews, runs in [
            (dict(GITHUB_REF="refs/heads/task/release-test"), self.reviews, self.runs),
            (dict(GITHUB_EVENT_NAME="pull_request"), self.reviews, self.runs),
            (dict(GITHUB_SHA="a"*40), self.reviews, self.runs),
            ({}, [], self.runs),
            ({}, [dict(state="rejected", environments=[dict(name="protocol-release")])], self.runs),
            ({}, [dict(state="approved", environments=[dict(name="another-environment")])], self.runs),
            ({}, self.reviews, [dict(self.runs[0], head_sha="a"*40)]),
            ({}, self.reviews, [dict(self.runs[0], conclusion="failure")]),
        ]:
            with self.subTest(env=env, reviews=reviews, runs=runs), self.assertRaises(ValueError):
                release.check_approval(self.env | env, self.commit, reviews, runs)

    def test_approved_publication_reuses_exact_files_and_verifies_a_retry(self):
        self.prepare()
        assets = sorted((self.output / "assets").iterdir())
        notes = self.output / "release-notes.md"
        published = dict(tag_name=self.tag, immutable=True, draft=False, prerelease=False, body=notes.read_text(),
                         assets=[dict(name=p.name, state="uploaded", digest="sha256:" + release.sha256(p)) for p in assets])
        latest = [{"tag_name": self.previous}]
        releases = []
        refs = [{"ref": "refs/tags/" + self.tag}]
        tagged = {"sha": self.commit}
        setting = {"enabled": True}
        def publish(run_id=self.run_id, token="read-settings"):
            release.publish(self.output, self.tag, self.previous, self.commit, run_id, policy_token=token)
        def api(path, *, token=None, paginate=False):
            if path == "immutable-releases":
                self.assertEqual(token, "read-settings")
                if isinstance(setting, Exception):
                    raise setting
                return setting
            self.assertIsNone(token)
            if path == "releases/latest":
                return latest[0]
            if path == "releases?per_page=100":
                self.assertTrue(paginate)
                return releases
            if path == f"releases/tags/{self.tag}":
                return next(r for r in releases if r["tag_name"] == self.tag and not r["draft"])
            if path.endswith("/approvals"):
                return self.reviews
            if path.startswith("actions/workflows/"):
                return {"workflow_runs": self.runs}
            if path.startswith("git/matching-refs/"):
                return refs
            if path == "commits/refs/tags/" + self.tag:
                return tagged
            self.fail(path)
        def create(argv, check):
            self.assertTrue(check)
            self.assertEqual(argv, ["gh", "release", "create", self.tag, *assets, "--repo", release.REPO,
                                    "--verify-tag", "--title", "nao " + self.tag, "--notes-file", notes, "--latest"])
            latest[0] = published
            releases.append(published)
        with patch.dict("os.environ", self.env), patch.object(release, "api", side_effect=api), \
                patch.object(release.subprocess, "run", side_effect=create) as mutation:
            refs[0]["ref"] += "-rc"
            with self.assertRaisesRegex(ValueError, "must create"):
                publish()
            refs[0]["ref"] = "refs/tags/" + self.tag
            tagged["sha"] = "a" * 40
            with self.assertRaisesRegex(ValueError, "another commit"):
                publish()
            tagged["sha"] = self.commit
            with self.assertRaisesRegex(ValueError, "manifest"):
                publish("1000")
            original = notes.read_bytes()
            notes.write_bytes(original + b"changed")
            with self.assertRaisesRegex(ValueError, "manifest"):
                publish()
            notes.write_bytes(original)
            with self.assertRaisesRegex(ValueError, "PROTOCOL_RELEASE_POLICY_TOKEN"):
                publish(token=None)
            for value in (False, None, "true", 1):
                setting["enabled"] = value
                with self.subTest(value=value), self.assertRaisesRegex(ValueError, "immutability"):
                    publish()
            setting.clear()
            with self.assertRaisesRegex(ValueError, "immutability"):
                publish()
            setting = subprocess.CalledProcessError(1, ["gh", "api"])
            with self.assertRaises(subprocess.CalledProcessError):
                publish()
            self.assertEqual(mutation.call_count, 0)
            setting = {"enabled": True}
            latest[0] = {"tag_name": "v0.1.16"}
            with self.assertRaisesRegex(ValueError, "Previous stable release changed"):
                publish()
            mutation.assert_not_called()
            latest[0] = {"tag_name": self.previous}
            for _ in range(2):
                publish()
            self.assertEqual(mutation.call_count, 1)
            # A newer latest release changes no bytes of the version we approved.
            latest[0] = {"tag_name": "v0.1.16"}
            releases.append(latest[0])
            publish(token=None)
            self.assertEqual(latest[0]["tag_name"], "v0.1.16")
            tagged["sha"] = "a" * 40
            with self.assertRaisesRegex(ValueError, "Published release or tag"):
                publish()
            tagged["sha"] = self.commit
            published["body"] += "changed"
            with self.assertRaisesRegex(ValueError, "Published notes"):
                publish()
            published["body"] = notes.read_text()
            published["immutable"] = False
            with self.assertRaisesRegex(ValueError, "Published release"):
                publish()
            published["immutable"] = True
            published["assets"][0]["digest"] = "sha256:" + "0"*64
            with self.assertRaisesRegex(ValueError, "digests"):
                publish()
            self.assertEqual(mutation.call_count, 1)


    def test_interrupted_draft_resumes_by_id_and_only_uploads_missing_assets(self):
        self.prepare()
        files = {p.name: p for p in (self.output / "assets").iterdir()}
        remote_assets = {n: dict(name=n, digest="sha256:" + release.sha256(p), state="uploaded")
                         for n, p in files.items()}
        draft = dict(id=42, tag_name=self.tag, name=f"nao {self.tag}", draft=True, prerelease=False,
                     body=(self.output / "release-notes.md").read_text(), assets=[])
        latest = dict(tag_name=self.previous)
        endpoint = "releases/42"
        def api(path, *, token=None, paginate=False):
            if path == "immutable-releases":
                self.assertEqual(token, "read-only")
                return {"enabled": True}
            self.assertIsNone(token)
            if path == "releases?per_page=100":
                self.assertTrue(paginate)
                return [draft]
            return {"releases/latest": latest, endpoint: draft, f"releases/tags/{self.tag}": draft,
                    f"actions/runs/{self.run_id}/approvals": self.reviews,
                    f"actions/workflows/ci.yml/runs?event=push&branch=main&head_sha={self.commit}&per_page=1": {"workflow_runs": self.runs},
                    f"git/matching-refs/tags/{self.tag}": [{"ref": f"refs/tags/{self.tag}"}],
                    f"commits/refs/tags/{self.tag}": {"sha": self.commit}}[path]
        uploads, publications = [], []
        def mutate(command, *, check):
            self.assertTrue(check)
            if command[:4] == ["gh", "api", "--method", "POST"]:
                asset = command[command.index("--input") + 1]
                self.assertEqual(command[4], f"https://uploads.github.com/repos/{release.REPO}/{endpoint}/assets?name={asset.name}")
                self.assertEqual(files[asset.name], asset)
                self.assertNotIn(asset.name, [a["name"] for a in draft["assets"]])
                draft["assets"].append(remote_assets[asset.name])
                uploads.append(asset.name)
                if len(uploads) == 1:
                    raise subprocess.CalledProcessError(1, command)  # Upload persisted before interruption.
            else:
                self.assertEqual(command, ["gh", "api", "--method", "PATCH", f"repos/{release.REPO}/{endpoint}",
                                           "-F", "draft=false", "-f", "make_latest=true", "--silent"])
                self.assertCountEqual(draft["assets"], remote_assets.values())
                draft.update(draft=False, immutable=True)
                latest.update(draft)
                publications.append(draft["id"])
        def retry():
            release.publish(self.output, self.tag, self.previous, self.commit, self.run_id, policy_token="read-only")
        with (patch.dict("os.environ", self.env), patch.object(release, "api", api),
              patch.object(release.subprocess, "run", side_effect=mutate) as mutations):
            correct = next(iter(remote_assets.values()))
            for conflicting in ([correct | {"state": "starter"}], [correct | {"digest": "wrong"}],
                                [correct | {"name": "unapproved"}], [correct, correct]):
                draft["assets"] = conflicting
                with self.assertRaises(release.DraftConflict) as error:
                    retry()
                self.assertEqual(error.exception.details["release_id"], 42)
                self.assertEqual(error.exception.details["keep_tag"], self.tag)
            draft["assets"] = []
            original = draft["body"]
            draft["body"] = "unapproved notes"
            with self.assertRaises(release.DraftConflict):
                retry()
            mutations.assert_not_called()
            draft["body"] = original
            latest["tag_name"] = "v0.1.16"
            with self.assertRaisesRegex(ValueError, "Previous stable release changed"):
                retry()
            mutations.assert_not_called()
            latest["tag_name"] = self.previous
            with self.assertRaises(subprocess.CalledProcessError):
                retry()
            self.assertFalse(publications)
            retry()
            retry()  # A retry after publication only verifies the immutable release.
            self.assertCountEqual(uploads, remote_assets.keys())
            self.assertEqual(publications, [42])


if __name__ == "__main__":
    unittest.main()
