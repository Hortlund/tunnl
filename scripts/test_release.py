from contextlib import chdir
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import release


def release_assets(version):
    return [uploaded_asset(name) for name in [
        *release.archive_names(version), "checksums.txt", "native.cdx.json", "release-manifest.json",
        "provenance.sigstore.json", "release.json",
    ]]


def uploaded_asset(name):
    return {"name": name, "state": "uploaded", "size": 128}


class VersionTest(unittest.TestCase):
    def test_supported_tags(self):
        for tag in ("v1.2.3", "v1.2.3-rc.2", "v1.2.3-beta.1", "v0.0.0-alpha"):
            self.assertEqual(release.parse_tag(tag).version, tag[1:])

    def test_rejects_ambiguous_or_unusable_tags(self):
        for tag in ("1.2.3", "v01.2.3", "v1.2.3-rc.01", "v1.2.3+build", "v1.2.3-rc..1", "v1.2.3-" + "x" * 128):
            with self.subTest(tag=tag), self.assertRaises(release.ReleaseError):
                release.parse_tag(tag)

    def test_promotion_requires_same_stable_version(self):
        stable = release.parse_tag("v1.2.3")
        self.assertEqual(release.promotion_candidate(stable, "v1.2.3-rc.2").tag, "v1.2.3-rc.2")
        for candidate in ("v1.2.2-rc.2", "v1.2.3", "v2.0.0-rc.1"):
            with self.subTest(candidate=candidate), self.assertRaises(release.ReleaseError):
                release.promotion_candidate(stable, candidate)
        with self.assertRaises(release.ReleaseError):
            release.promotion_candidate(release.parse_tag("v1.2.3-rc.3"), "v1.2.3-rc.2")

    def test_stable_channels_respect_semantic_version_order(self):
        history = list(map(release.parse_tag, ["v1.2.10", "v2.1.0", "v3.0.0-rc.1"]))
        self.assertEqual(release.stable_aliases(release.parse_tag("v1.2.9"), history), [])
        self.assertEqual(release.stable_aliases(release.parse_tag("v1.2.11"), history), ["1.2"])
        self.assertEqual(release.stable_aliases(release.parse_tag("v2.1.1"), history), ["2.1", "latest"])
        self.assertEqual(release.stable_aliases(release.parse_tag("v3.0.0-rc.2"), history), [])


class ReleasePlanTest(unittest.TestCase):
    def test_tag_push_defers_to_the_published_release_event(self):
        source = "a" * 40
        tag = "v1.2.3-rc.1"
        with tempfile.TemporaryDirectory() as work:
            output = Path(work) / "outputs"
            env = {
                "GITHUB_EVENT_NAME": "push", "GITHUB_SHA": source, "GITHUB_REF": f"refs/tags/{tag}",
                "GITHUB_OUTPUT": str(output), "RELEASE_TAG": tag, "RELEASE_SOURCE": "", "PROMOTE_FROM": "",
            }
            entries = [{"tag_name": tag, "draft": False}]
            with (
                patch.dict(os.environ, env),
                patch.object(release, "git_ref", return_value=source),
                patch.object(release, "check_release_branch"),
                patch.object(release, "releases", return_value=entries),
                patch.object(release, "read", return_value="0"),
            ):
                release.plan()
                self.assertFalse(output.exists())
                entries[0]["draft"] = True
                release.plan()
                self.assertIn(f"source_sha={source}\n", output.read_text())

    def test_published_release_builds_the_tagged_commit(self):
        source = "a" * 40
        tag = "v1.2.3-rc.1"
        with tempfile.TemporaryDirectory() as work:
            output = Path(work) / "outputs"
            env = {
                "GITHUB_EVENT_NAME": "release", "GITHUB_SHA": source, "GITHUB_REF": f"refs/tags/{tag}",
                "GITHUB_OUTPUT": str(output), "RELEASE_TAG": tag, "RELEASE_SOURCE": "", "PROMOTE_FROM": "",
            }
            with (
                patch.dict(os.environ, env),
                patch.object(release, "git_ref", return_value=source),
                patch.object(release, "check_release_branch") as branch_check,
                patch.object(release, "read", return_value="0"),
            ):
                release.plan()
                self.assertIn(f"source_sha={source}\n", output.read_text())
                branch_check.assert_called_once_with(release.parse_tag(tag), source)

    def test_promotion_records_candidate_commit_when_main_has_moved(self):
        current = "a" * 40
        candidate = "b" * 40
        candidate_tag = "v1.2.3-rc.2"
        with tempfile.TemporaryDirectory() as work:
            output = Path(work) / "outputs"
            env = {
                "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_SHA": current, "GITHUB_REF": "refs/heads/main",
                "GITHUB_OUTPUT": str(output), "RELEASE_TAG": "v1.2.3", "RELEASE_SOURCE": "", "PROMOTE_FROM": candidate_tag,
            }
            refs = {current: current, candidate: candidate, f"refs/tags/{candidate_tag}": candidate}
            receipt = {"tag": candidate_tag, "commit": candidate}
            with (
                patch.dict(os.environ, env),
                patch.object(release, "git_ref", side_effect=refs.get),
                patch.object(release, "read", side_effect=[
                    json.dumps({"isDraft": False, "isPrerelease": True, "assets": release_assets(candidate_tag[1:])}),
                    "0",
                ]),
                patch.object(release, "release_receipt", return_value=receipt),
                patch.object(release, "verify_published") as verify,
                patch.object(release, "check_release_branch") as branch_check,
            ):
                release.plan()
                verify.assert_called_once_with(release.parse_tag(candidate_tag), candidate, release_assets(candidate_tag[1:]), receipt)
                self.assertIn(f"source_sha={candidate}\n", output.read_text())
                self.assertIn(f"promoted_from={candidate_tag}\n", output.read_text())
                branch_check.assert_called_once_with(release.parse_tag("v1.2.3"), candidate)

    def test_a_manual_retry_cannot_retarget_an_existing_tag(self):
        current = "a" * 40
        existing = "b" * 40
        env = {
            "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_SHA": current, "GITHUB_REF": "refs/heads/main",
            "RELEASE_TAG": "v1.2.3", "RELEASE_SOURCE": current, "PROMOTE_FROM": "",
        }
        refs = {current: current, "refs/tags/v1.2.3": existing}
        with patch.dict(os.environ, env), patch.object(release, "git_ref", side_effect=refs.get):
            with self.assertRaisesRegex(release.ReleaseError, "different commit"):
                release.plan()


class PublicationTest(unittest.TestCase):
    def setUp(self):
        # These tests model the remote registry and GitHub state machine.
        # Local signature and file checks have dedicated integration tests.
        self.enterContext(patch.object(release, "signed_assets", return_value=[]))
        self.enterContext(patch.object(release, "verify_uploaded_files"))
        self.verify_published = self.enterContext(patch.object(release, "verify_published"))

    def test_candidate_requires_a_verified_registry_digest(self):
        sha = "a" * 40
        tag = "v1.2.3-rc.1"
        image = "ghcr.io/hortlund/tunnl-server"
        manifest = json.dumps({
            "manifests": [
                {"digest": "sha256:" + char * 64, "platform": {"os": "linux", "architecture": arch}}
                for arch, char in (("amd64", "b"), ("arm64", "c"))
            ],
        }).encode()
        index_digest = release.digest(manifest)
        other_digest = "sha256:" + "d" * 64
        env = {
            "GITHUB_EVENT_NAME": "workflow_dispatch", "RELEASE_TAG": tag, "RELEASE_SOURCE": sha,
            "PROMOTE_FROM": "", "GITHUB_REPOSITORY": "Hortlund/tunnl",
        }

        def view(*args):
            if args[0] == "skopeo":
                return json.dumps({
                    "os": "linux", "architecture": args[args.index("--override-arch") + 1],
                    "config": {"Labels": {
                        "org.opencontainers.image.version": tag[1:],
                        "org.opencontainers.image.revision": sha,
                    }},
                })
            return json.dumps({"isDraft": True, "assets": release_assets(tag[1:])})

        cases = [
            ("new version", [None, None, manifest], index_digest, None, index_digest, True),
            ("matching version tag", [manifest, manifest], index_digest, None, index_digest, False),
            ("unrecorded different image", [manifest], other_digest, None, None, False),
            ("different image than draft", [manifest], other_digest, other_digest, None, False),
            ("rebuilt image differs from signed draft", [manifest], other_digest, index_digest, None, False),
            ("retry with verified draft", [manifest, manifest], index_digest, index_digest, index_digest, False),
            ("retry before copy with matching receipt", [None, None, manifest], index_digest, index_digest, index_digest, True),
            ("retry interrupted receipt", [None, None, manifest], index_digest, "starter", index_digest, True),
            ("replace starter receipt for matching image", [manifest, manifest], index_digest, "starter", index_digest, False),
            ("starter receipt cannot authorize a different image", [manifest], other_digest, "starter", None, False),
            ("retry before image was copied", [None, None, manifest], index_digest, other_digest, index_digest, True),
            ("unexpected digest after copy", [None, None, manifest], other_digest, None, None, True),
            ("tag appears during upload", [None, manifest], other_digest, None, None, False),
        ]
        for scenario, manifests, staged, recorded, expected, should_copy in cases:
            with self.subTest(scenario=scenario), tempfile.TemporaryDirectory() as work, chdir(work):
                Path("release-binaries").mkdir()
                receipt_path = Path("release-binaries/release.json")
                entries = []
                previous = None
                if recorded == "starter":
                    entries = [{"tag_name": tag, "draft": True, "assets": [
                        {"name": "release.json", "state": "starter", "size": 0},
                    ]}]
                elif recorded:
                    entries = [{"tag_name": tag, "draft": True, "assets": [uploaded_asset("release.json")]}]
                    previous = {"tag": tag, "commit": sha, "image": f"{image}@{recorded}"}
                archive_path = Path("release-binaries/checksums.txt")
                with (
                    patch.dict(os.environ, env),
                    patch.object(release, "git_ref", return_value=sha),
                    patch.object(release, "check_release_branch"),
                    patch.object(release, "ensure_remote_tag") as tag_check,
                    patch.object(release, "releases", return_value=entries),
                    patch.object(release, "release_receipt", return_value=previous) as download_receipt,
                    patch.object(release, "package_files", return_value=[archive_path]),
                    patch.object(release, "verify_image", return_value=staged),
                    patch.object(release, "inspect_manifest", side_effect=manifests) as inspect,
                    patch.object(release, "read", side_effect=view),
                    patch.object(release, "run") as command,
                    patch.object(release, "copy_image") as copy,
                ):
                    if should_copy:
                        def verify_record_before_copy(*_):
                            self.assertEqual(command.call_args.args[:4], ("gh", "release", "upload", tag))
                            if recorded != staged:
                                self.assertEqual(json.loads(receipt_path.read_text())["image"], f"{image}@{staged}")

                        copy.side_effect = verify_record_before_copy
                    if expected is not None and recorded == expected:
                        def interrupt_archive_upload(*argv):
                            self.assertEqual(argv[:4], ("gh", "release", "upload", tag))
                            self.assertNotIn(str(receipt_path), argv)
                            raise subprocess.CalledProcessError(1, argv)

                        inspect.side_effect = [manifests[0], *manifests]
                        command.side_effect = interrupt_archive_upload
                        with self.assertRaises(subprocess.CalledProcessError):
                            release.publish()
                        self.assertFalse(receipt_path.exists())
                        command.reset_mock()
                        command.side_effect = None
                    if expected is None:
                        with self.assertRaisesRegex(release.ReleaseError, "verified release image|disappeared"):
                            release.publish()
                        if len(manifests) == 1:
                            tag_check.assert_not_called()
                            command.assert_not_called()
                        self.assertFalse(any(call.args[:3] == ("gh", "release", "edit")
                                             for call in command.call_args_list))
                    else:
                        release.publish()
                        if not entries:
                            self.assertIn("--draft", command.call_args_list[0].args)
                            self.assertIn("--prerelease", command.call_args_list[0].args)
                        self.assertEqual(command.call_args.args, (
                            "gh", "release", "edit", tag, "--draft=false", "--prerelease=true", "--latest=false",
                        ))
                        upload = next(call.args for call in command.call_args_list if call.args[:3] == ("gh", "release", "upload"))
                        self.assertIn(str(archive_path), upload)
                        if recorded == expected:
                            self.assertNotIn(str(receipt_path), upload)
                            self.assertFalse(receipt_path.exists())
                        else:
                            self.assertIn(str(receipt_path), upload)
                            self.assertEqual(json.loads(receipt_path.read_text())["image"], f"{image}@{expected}")
                    if recorded == "starter":
                        download_receipt.assert_not_called()
                    if should_copy:
                        copy.assert_called_once_with("oci-archive:release-image/tunnld.oci.tar", f"{image}:{tag[1:]}")
                    else:
                        copy.assert_not_called()

    def test_github_published_candidate_gets_missing_artifacts(self):
        sha = "a" * 40
        tag = "v1.2.3-rc.1"
        image = "ghcr.io/hortlund/tunnl-server"
        manifest = json.dumps({"manifests": [
            {"digest": "sha256:" + char * 64, "platform": {"os": "linux", "architecture": arch}}
            for arch, char in (("amd64", "b"), ("arm64", "c"))
        ]}).encode()
        index_digest = release.digest(manifest)
        existing = {"id": 1234, "tag_name": tag, "draft": False, "prerelease": True, "assets": []}
        env = {
            "GITHUB_EVENT_NAME": "release", "RELEASE_ID": "1234", "RELEASE_TAG": tag,
            "RELEASE_SOURCE": sha, "PROMOTE_FROM": "", "GITHUB_REPOSITORY": "Hortlund/tunnl",
        }

        def view(*argv):
            if argv[0] == "skopeo":
                return json.dumps({
                    "os": "linux", "architecture": argv[argv.index("--override-arch") + 1],
                    "config": {"Labels": {
                        "org.opencontainers.image.version": tag[1:],
                        "org.opencontainers.image.revision": sha,
                    }},
                })
            if argv[:2] == ("gh", "api"):
                self.assertEqual(argv[2], "repos/Hortlund/tunnl/releases/1234")
                return json.dumps(existing)
            return json.dumps({"assets": release_assets(tag[1:])})

        with tempfile.TemporaryDirectory() as work, chdir(work):
            directory = Path("release-binaries")
            directory.mkdir()
            archive = directory / "checksums.txt"
            with (
                patch.dict(os.environ, env),
                patch.object(release, "git_ref", return_value=sha),
                patch.object(release, "check_release_branch"),
                patch.object(release, "ensure_remote_tag") as tag_check,
                patch.object(release, "releases", return_value=[existing]),
                patch.object(release, "package_files", return_value=[archive]),
                patch.object(release, "verify_image", return_value=index_digest),
                patch.object(release, "inspect_manifest", side_effect=[None, None, manifest]),
                patch.object(release, "read", side_effect=view),
                patch.object(release, "run") as command,
                patch.object(release, "copy_image") as copy,
            ):
                release.publish()
                tag_check.assert_called_once_with(tag, sha)
                receipt = directory / "release.json"
                self.assertEqual(json.loads(receipt.read_text())["image"], f"{image}@{index_digest}")
                command.assert_called_once_with("gh", "release", "upload", tag, str(archive), str(receipt))
                copy.assert_called_once_with("oci-archive:release-image/tunnld.oci.tar", f"{image}:{tag[1:]}")

    def test_public_upload_keeps_verified_assets_and_replaces_only_failed_uploads(self):
        target = release.parse_tag("v1.2.3")
        env = {"GITHUB_REPOSITORY": "Hortlund/tunnl"}
        with tempfile.TemporaryDirectory() as work:
            complete, starter, missing = [Path(work) / name for name in ("done.zip", "checksums.txt", "release.json")]
            complete.write_bytes(b"verified archive")
            status = {"tag_name": target.tag, "draft": False, "prerelease": False, "assets": [
                {**uploaded_asset(complete.name), "id": 41, "digest": release.digest(complete.read_bytes())},
                {"name": starter.name, "id": 42, "state": "starter", "size": 0},
            ]}
            with patch.dict(os.environ, env), patch.object(release, "run") as command:
                with patch.object(release, "read", return_value=json.dumps(status)):
                    release.upload_published_assets(target, [complete, starter, missing], 1234)
                self.assertEqual([call.args for call in command.call_args_list], [
                    ("gh", "api", "--method", "DELETE", "repos/Hortlund/tunnl/releases/assets/42"),
                    ("gh", "release", "upload", target.tag, str(starter), str(missing)),
                ])
                command.reset_mock()
                complete.write_bytes(b"different content")
                with patch.object(release, "read", return_value=json.dumps(status)):
                    with self.assertRaisesRegex(release.ReleaseError, "does not match the verified build"):
                        release.upload_published_assets(target, [complete, starter, missing], 1234)
                command.assert_not_called()

    def test_published_release_retry_only_repairs_channels(self):
        sha = "a" * 40
        tag = "v1.2.3"
        manifest = b"existing image index"
        image = "ghcr.io/hortlund/tunnl-server"
        versioned_digest = f"{image}@{release.digest(manifest)}"
        receipt = {"tag": tag, "commit": sha, "image": versioned_digest}
        entries = [{"tag_name": tag, "draft": False, "prerelease": False, "assets": release_assets(tag[1:])}]
        env = {
            "GITHUB_EVENT_NAME": "workflow_dispatch", "RELEASE_TAG": tag, "RELEASE_SOURCE": sha,
            "PROMOTE_FROM": "", "GITHUB_REPOSITORY": "Hortlund/tunnl",
        }
        with (
            patch.dict(os.environ, env),
            patch.object(release, "git_ref", return_value=sha),
            patch.object(release, "check_release_branch"),
            patch.object(release, "ensure_remote_tag") as tag_check,
            patch.object(release, "releases", return_value=entries),
            patch.object(release, "release_receipt", return_value=receipt),
            patch.object(release, "inspect_manifest", return_value=manifest),
            patch.object(release, "run") as command,
            patch.object(release, "copy_image") as copy,
        ):
            release.publish()
            self.verify_published.assert_called_once_with(release.parse_tag(tag), sha, entries[0]["assets"], receipt)
            tag_check.assert_called_once_with(tag, sha)
            command.assert_not_called()
            self.assertEqual([call.args for call in copy.call_args_list], [
                (f"docker://{versioned_digest}", f"{image}:1.2"),
                (f"docker://{versioned_digest}", f"{image}:latest"),
            ])

    def test_published_release_requires_all_artifacts(self):
        with self.assertRaisesRegex(release.ReleaseError, "missing"):
            release.check_release_assets("1.2.3", release_assets("1.2.3")[1:])

    def test_published_release_requires_completed_uploads(self):
        assets = release_assets("1.2.3")
        assets[-1].update(state="starter", size=0)
        with self.assertRaisesRegex(release.ReleaseError, "missing"):
            release.check_release_assets("1.2.3", assets)


if __name__ == "__main__":
    unittest.main()
