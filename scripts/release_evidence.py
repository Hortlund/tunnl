"""Generate native CycloneDX inventories and verify release attestations."""

import hashlib
import json
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile
import zipfile


class ReleaseError(Exception):
    pass


MANIFEST = "release-manifest.json"
SBOM = "native.cdx.json"
BUNDLE = "provenance.sigstore.json"
SUBJECTS = "subjects.txt"


def file_digest(path):
    if not path.is_file() or path.is_symlink():
        raise ReleaseError(f"Expected a regular release file: {path.name}")
    with path.open("rb") as stream:
        return "sha256:" + hashlib.file_digest(stream, "sha256").hexdigest()


def binary_bytes(archive, name):
    """Read only the expected executable. Never extract paths from a release."""
    if archive.suffix == ".zip":
        with zipfile.ZipFile(archive) as data:
            if data.namelist().count(name) != 1:
                raise ReleaseError(f"Expected one {name} in {archive.name}.")
            return data.read(name)
    with tarfile.open(archive, "r:gz") as data:
        members = [member for member in data if member.name == name]
        if len(members) != 1 or not members[0].isfile():
            raise ReleaseError(f"Expected one {name} in {archive.name}.")
        return data.extractfile(members[0]).read()


def build_info(archive, source):
    tool, _, system, arch = archive.name.split("_")
    arch = arch.split(".")[0]
    name = tool + (".exe" if system == "windows" else "")
    content = binary_bytes(archive, name)
    with tempfile.TemporaryDirectory() as work:
        binary = Path(work) / name
        binary.write_bytes(content)
        info = json.loads(subprocess.check_output(["go", "version", "-m", "-json", binary]))
    settings = {s["Key"]: s["Value"] for s in info["Settings"]}
    expected = {"GOOS": system, "GOARCH": arch, "vcs.revision": source, "vcs.modified": "false"}
    if info["Path"] != f"github.com/Hortlund/tunnl/cmd/{tool}" or any(
        settings.get(key) != value for key, value in expected.items()
    ):
        raise ReleaseError(f"Unexpected build origin or platform in {archive.name}.")
    return info, hashlib.sha256(content).hexdigest()


def native_sbom(archives, version, source):
    # Build info covers what actually linked on each target, including
    # platform-specific modules. The list includes transitive imports.
    modules = {}
    binaries = []
    relationships = []
    for archive in sorted(archives):
        info, checksum = build_info(archive, source)
        referenced = []
        for dep in [{"Path": "stdlib", "Version": info["GoVersion"]}, *info["Deps"]]:
            module = dep.get("Replace", dep)
            if not module.get("Version"):
                raise ReleaseError(f"Unversioned module in {archive.name}.")
            ref = f'{module["Path"]}@{module["Version"]}'
            item = {"type": "library", "bom-ref": ref, "name": module["Path"], "version": module["Version"]}
            if module.get("Sum"):
                item["properties"] = [{"name": "go:module:sum", "value": module["Sum"]}]
            if modules.setdefault(ref, item) != item:
                raise ReleaseError(f"Inconsistent module metadata for {ref}.")
            referenced.append(ref)
        binaries.append({
            "type": "application", "name": info["Path"], "version": version, "bom-ref": archive.name,
            "hashes": [{"alg": "SHA-256", "content": checksum}],
            "properties": [{"name": "tunnl:archive", "value": archive.name}],
        })
        relationships.append({"ref": archive.name, "dependsOn": sorted(set(referenced))})
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {"component": {"type": "application", "name": "tunnl", "version": version,
                                   "properties": [{"name": "tunnl:source", "value": source}]}},
        "components": binaries + [modules[key] for key in sorted(modules)],
        "dependencies": relationships,
    }


def create(directory, binaries, target, source, image):
    directory.mkdir(exist_ok=True)
    sbom = native_sbom([path for path in binaries if path.name != "checksums.txt"], target.version, source)
    (directory / SBOM).write_text(json.dumps(sbom, indent=2) + "\n")
    files = {path.name: file_digest(path) for path in [*binaries, directory / SBOM]}
    manifest = {"tag": target.tag, "commit": source, "image": image, "files": files}
    (directory / MANIFEST).write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    # actions/attest signs a single SLSA statement for all the subjects.
    name, digest = image.split("@")
    subjects = {**files, MANIFEST: file_digest(directory / MANIFEST), name: digest}
    (directory / SUBJECTS).write_text("".join(
        f"{value.removeprefix('sha256:')}  {key}\n" for key, value in sorted(subjects.items())
    ))


def verify_identity(directory, tag, repository):
    # Dispatch runs on main even when a different reviewed source was selected.
    # The signed manifest binds the selected source SHA, independently of the
    # workflow revision in the certificate.
    workflow = re.escape(f"https://github.com/{repository}/.github/workflows/release.yml")
    identity = f"^{workflow}@refs/(heads/main|tags/{re.escape(tag)})$"
    subprocess.run([
        "gh", "attestation", "verify", str(directory / MANIFEST), "--bundle", str(directory / BUNDLE),
        "--repo", repository, "--cert-identity-regex", identity, "--deny-self-hosted-runners",
    ], check=True)


def validate(directory, metadata, files, repository, *, dry_run=False):
    if not dry_run:
        verify_identity(directory, metadata["tag"], repository)
    value = json.loads((directory / MANIFEST).read_text())
    if value != {**metadata, "files": files}:
        raise ReleaseError("The release manifest does not match the selected source, artifacts or image.")
