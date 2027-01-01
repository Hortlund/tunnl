import io
import json
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import release
import release_evidence as evidence


TAG = "v1.0.0-rc.1"
SOURCE = "1" * 40


def oci_archive(path, *, missing=False, wrong_subject=False, corrupt=False):
    """Produce a tiny OCI archive with per-platform BuildKit attestations."""
    with tarfile.open(path, "w") as archive:
        def entry(name, data):
            item = tarfile.TarInfo(name)
            item.size = len(data)
            archive.addfile(item, io.BytesIO(data))

        written = set()

        def blob(value, damaged=False):
            data = json.dumps(value).encode()
            digest = release.digest(data)
            if digest not in written:
                entry("blobs/sha256/" + digest[7:], data + (b"!" if damaged else b""))
                written.add(digest)
            return {"digest": digest}

        manifests = []
        for arch in ["amd64", "arm64"]:
            platform = {"os": "linux", "architecture": arch}
            config = blob({**platform, "config": {"Labels": {
                "org.opencontainers.image.version": TAG[1:], "org.opencontainers.image.revision": SOURCE,
            }}})
            image = blob({"config": config, "layers": [blob(arch, damaged=corrupt)]})
            manifests.append({**image, "platform": platform})
            layers = []
            for kind, predicate in [
                ("https://spdx.dev/Document", {"spdxVersion": "SPDX-2.3", "packages": ["item"]}),
                ("https://slsa.dev/provenance/v1", {"buildDefinition": {"type": "x"}, "runDetails": {"builder": "y"}}),
            ]:
                if missing and arch == "arm64" and "slsa" in kind:
                    continue
                subject = "0" * 64 if wrong_subject else image["digest"][7:]
                statement = blob({"predicate": predicate, "predicateType": kind, "subject": [{"digest": {"sha256": subject}}]})
                layers.append({**statement, "mediaType": "application/vnd.in-toto+json", "annotations": {
                    "in-toto.io/predicate-type": kind,
                }})
            manifests.append({
                **blob({"config": blob({}), "layers": layers}),
                "platform": {"os": "unknown", "architecture": "unknown"},
                "annotations": {"vnd.docker.reference.digest": image["digest"],
                                "vnd.docker.reference.type": "attestation-manifest"},
            })
        index = blob({"manifests": manifests})
        entry("index.json", json.dumps({"manifests": [index]}).encode())
        return index["digest"]


class EvidenceTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.image = self.root / "release-image/tunnld.oci.tar"
        self.image.parent.mkdir()
        self.index = oci_archive(self.image)
        self.binaries = self.root / "release-binaries"
        self.binaries.mkdir()
        self.directory = self.root / "release-evidence"
        files = []
        for name in release.archive_names(TAG[1:]):
            path = self.binaries / name
            path.write_bytes(name.encode())
            files.append(f"{evidence.file_digest(path)[7:]}  {name}\n")
        (self.binaries / "checksums.txt").write_text("".join(files))
        info = {"Path": "app", "GoVersion": "go1.27.5", "Deps": [{"Path": "lib", "Version": "v1"}]}
        with patch.object(evidence, "build_info", return_value=(info, "a" * 64)):
            release.process_artifacts(TAG, SOURCE, self.root, create=True)

    def test_dry_run_checks_every_artifact_without_signing(self):
        with patch.object(evidence, "verify_identity") as verify:
            release.process_artifacts(TAG, SOURCE, self.root, dry_run=True)
            verify.assert_not_called()
        subjects = (self.directory / evidence.SUBJECTS).read_text().splitlines()
        self.assertIn(self.index[7:] + "  ghcr.io/hortlund/tunnl-server", subjects)
        self.assertEqual(len(subjects), 16)
        sbom = json.loads((self.directory / evidence.SBOM).read_text())
        self.assertEqual(len(sbom["dependencies"]), 12)
        self.assertEqual(sbom["dependencies"][0]["dependsOn"], ["lib@v1", "stdlib@go1.27.5"])
        next(self.binaries.glob("*.zip")).write_bytes(b"changed")
        with self.assertRaisesRegex(release.ReleaseError, "checksum"):
            release.process_artifacts(TAG, SOURCE, self.root, dry_run=True)

    def test_each_platform_requires_bound_sbom_provenance_and_intact_layers(self):
        for option in ("missing", "wrong_subject", "corrupt"):
            with self.subTest(option=option), self.assertRaises(release.ReleaseError):
                oci_archive(self.image, **{option: True})
                release.verify_image(self.image, TAG[1:], SOURCE)

    def test_published_verification_requires_signature_and_exact_manifest(self):
        for path in [*self.binaries.iterdir(), *self.directory.iterdir()]:
            path.rename(self.root / path.name)
        receipt = {"tag": TAG, "commit": SOURCE, "image": f"ghcr.io/hortlund/tunnl-server@{self.index}"}
        (self.root / "release.json").write_text(json.dumps(receipt))
        with patch.object(subprocess, "run") as verify:
            verify.side_effect = subprocess.CalledProcessError(1, ["gh"])
            with self.assertRaises(subprocess.CalledProcessError):
                release.process_artifacts(TAG, SOURCE, self.root)
            args = verify.call_args.args[0]
            self.assertTrue(verify.call_args.kwargs["check"])
            self.assertIn("--deny-self-hosted-runners", args)
            self.assertIn(str(self.root / evidence.BUNDLE), args)
            identity = args[args.index("--cert-identity-regex") + 1]
            prefix = "https://github.com/Hortlund/tunnl/.github/workflows/release.yml@refs/"
            self.assertTrue(re.fullmatch(identity, prefix + "tags/" + TAG))
            self.assertTrue(re.fullmatch(identity, prefix + "heads/main"))
            self.assertFalse(re.fullmatch(identity, prefix + "tags/v1.0.0-rc.2"))
            verify.side_effect = None
            release.process_artifacts(TAG, SOURCE, self.root)
            (self.root / evidence.SBOM).write_text("{}")
            with self.assertRaisesRegex(release.ReleaseError, "manifest"):
                release.process_artifacts(TAG, SOURCE, self.root)

    def test_upload_must_match_local_signature(self):
        path = self.directory / evidence.MANIFEST
        assets = [{"name": path.name, "state": "uploaded", "digest": evidence.file_digest(path)}]
        release.verify_uploaded_files([path], assets)
        path.write_text("{}")
        with self.assertRaisesRegex(release.ReleaseError, "digest mismatch"):
            release.verify_uploaded_files([path], assets)
