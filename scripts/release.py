"""Plan, verify, and publish tunnl releases in GitHub Actions."""

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone

import release_evidence as evidence
from release_evidence import ReleaseError

TAG_PATTERN = re.compile(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?")
SHA_PATTERN = re.compile(r"[0-9a-f]{40}")
DIGEST_PATTERN = re.compile(r"sha256:[0-9a-f]{64}")
IMAGE_PLATFORMS = {("linux", "amd64"), ("linux", "arm64")}
NATIVE_SYSTEMS = {"darwin": "tar.gz", "linux": "tar.gz", "windows": "zip"}


REPOSITORY = "Hortlund/tunnl"


def image_name(repository):
    return f"ghcr.io/{repository.lower()}-server"


@dataclass(frozen=True)
class Version:
    tag: str
    number: tuple[int, int, int]
    suffix: str

    @property
    def version(self):
        return self.tag[1:]

    @property
    def series(self):
        major, minor, _ = self.number
        return f"{major}.{minor}"


def parse_tag(tag):
    match = TAG_PATTERN.fullmatch(tag)
    if not match or len(tag) > 129:
        raise ReleaseError("Use a v-prefixed SemVer tag such as v1.2.0 or v1.2.0-rc.1, without build metadata.")
    prerelease = match[4] or ""
    if any(part.isdecimal() and len(part) > 1 and part.startswith("0") for part in prerelease.split(".")):
        raise ReleaseError("Numeric prerelease identifiers cannot have leading zeroes.")
    return Version(tag, tuple(map(int, match.groups()[:3])), prerelease)


def promotion_candidate(target, candidate_tag):
    candidate = parse_tag(candidate_tag)
    if target.suffix or not candidate.suffix or target.number != candidate.number:
        raise ReleaseError("Promotion requires a prerelease with the same version as the target stable tag.")
    return candidate


def stable_aliases(target, published):
    if target.suffix:
        return []
    stable = [target, *(version for version in published if not version.suffix)]
    aliases = []
    if target.number == max(version.number for version in stable if version.series == target.series):
        aliases.append(target.series)
    if target.number == max(version.number for version in stable):
        aliases.append("latest")
    return aliases


def read(*command):
    return subprocess.check_output(command, text=True).strip()


def run(*command):
    subprocess.run(command, check=True)


def git_ref(ref):
    result = subprocess.run(["git", "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}"], capture_output=True, text=True)
    return result.stdout.strip() if result.returncode == 0 else None


def check_release_branch(target, source):
    for ref in ("refs/remotes/origin/main", f"refs/remotes/origin/release/{target.series}"):
        if git_ref(ref) and subprocess.run(["git", "merge-base", "--is-ancestor", source, ref]).returncode == 0:
            return
    raise ReleaseError(f"{source} must be reachable from main or release/{target.series}.")


def release_receipt(tag):
    return json.loads(read("gh", "release", "download", tag, "--pattern", "release.json", "--output", "-"))


def receipt_digest(receipt, tag, source, image):
    reference = receipt.get("image", "")
    prefix = f"{image}@"
    if not isinstance(reference, str) or not reference.startswith(prefix):
        raise ReleaseError("The release metadata does not match the requested release.")
    index_digest = reference.removeprefix(prefix)
    if receipt.get("tag") != tag or receipt.get("commit") != source or not DIGEST_PATTERN.fullmatch(index_digest):
        raise ReleaseError("The release metadata does not match the requested release.")
    return index_digest


def plan():
    target = parse_tag(os.environ["RELEASE_TAG"])
    event = os.environ["GITHUB_EVENT_NAME"]
    ref = os.environ["GITHUB_REF"]
    explicit = os.environ.get("RELEASE_SOURCE", "")
    candidate_tag = os.environ.get("PROMOTE_FROM", "")
    existing = git_ref(f"refs/tags/{target.tag}")
    if explicit and candidate_tag:
        raise ReleaseError("Choose either a source SHA or a promotion candidate.")
    if event == "workflow_dispatch":
        if ref != "refs/heads/main":
            raise ReleaseError("Run the Release workflow from main.")
    elif event not in ("push", "release") or ref != f"refs/tags/{target.tag}" or not existing:
        raise ReleaseError("A tag push or published release must reference an existing version tag.")

    event_commit = git_ref(os.environ["GITHUB_SHA"])
    source = existing or event_commit
    if explicit:
        if not SHA_PATTERN.fullmatch(explicit):
            raise ReleaseError("The source must be a full 40-character commit SHA.")
        source = explicit
    if candidate_tag:
        candidate = promotion_candidate(target, candidate_tag)
        status = json.loads(read("gh", "release", "view", candidate.tag, "--json", "assets,isDraft,isPrerelease"))
        source = git_ref(f"refs/tags/{candidate.tag}")
        if status["isDraft"] or not status["isPrerelease"] or not source:
            raise ReleaseError("The candidate must be a published GitHub prerelease with an existing tag.")
        check_release_assets(candidate.version, status["assets"])
        receipt = release_receipt(candidate.tag)
        if receipt["tag"] != candidate.tag or receipt["commit"] != source:
            raise ReleaseError("The candidate tag does not match its published release metadata.")
        verify_published(candidate, source, status["assets"], receipt)
    if not source or git_ref(source) != source:
        raise ReleaseError("The selected source commit does not exist.")
    if (existing and existing != source) or (event in ("push", "release") and source != event_commit):
        raise ReleaseError("The release tag already points to a different commit.")
    check_release_branch(target, source)
    if event == "push" and any(entry["tag_name"] == target.tag and not entry["draft"] for entry in releases()):
        print(f"The GitHub publication event handles the build for {target.tag}.")
        return
    timestamp = read("git", "show", "-s", "--format=%ct", source)
    date = datetime.fromtimestamp(int(timestamp), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    outputs = {"tag": target.tag, "version": target.version, "source_sha": source, "build_date": date, "promoted_from": candidate_tag}
    outputs["image"] = image_name(os.environ.get("GITHUB_REPOSITORY", REPOSITORY))
    with Path(os.environ["GITHUB_OUTPUT"]).open("a") as output:
        for name, value in outputs.items():
            output.write(f"{name}={value}\n")
    print(f"{target.tag} will build from {source}")


def digest(content):
    return "sha256:" + hashlib.sha256(content).hexdigest()


def image_descriptors(index):
    images = {}
    for entry in index["manifests"]:
        platform = entry.get("platform", {})
        os_arch = (platform.get("os"), platform.get("architecture"))
        if os_arch == ("unknown", "unknown"):
            continue  # BuildKit attestations
        if os_arch in images:
            raise ReleaseError(f"Duplicate OCI platform {os_arch}.")
        images[os_arch] = entry["digest"]
    if images.keys() != IMAGE_PLATFORMS or not all(DIGEST_PATTERN.fullmatch(value) for value in images.values()):
        raise ReleaseError("The OCI image must contain linux/amd64 and linux/arm64.")
    return images


def check_image_config(config, platform, target, source):
    if (config.get("os"), config.get("architecture")) != platform:
        raise ReleaseError(f"The OCI image config does not match platform {platform}.")
    labels = config.get("config", {}).get("Labels", {})
    if labels.get("org.opencontainers.image.version") != target or labels.get("org.opencontainers.image.revision") != source:
        raise ReleaseError(f"The OCI image does not identify version {target} at commit {source}.")


def check_attestations(index, images, blob):
    required = {image: {"sbom", "provenance"} for image in images.values()}
    for desc in index["manifests"]:
        if desc["digest"] in required:
            continue
        annotations = desc.get("annotations", {})
        subject = annotations.get("vnd.docker.reference.digest")
        if annotations.get("vnd.docker.reference.type") != "attestation-manifest" or subject not in required:
            raise ReleaseError("Unexpected OCI attestation manifest.")
        attachment = blob(desc["digest"])
        blob(attachment["config"]["digest"])
        for layer in attachment["layers"]:
            statement = blob(layer["digest"])
            kind = statement["predicateType"]
            if (layer["mediaType"] != "application/vnd.in-toto+json"
                    or layer["annotations"]["in-toto.io/predicate-type"] != kind
                    or not any(s["digest"].get("sha256") == subject[7:] for s in statement["subject"])):
                raise ReleaseError("OCI attestation does not match its platform image.")
            data = statement["predicate"]
            if kind == "https://spdx.dev/Document" and data.get("spdxVersion") and data.get("packages"):
                required[subject].discard("sbom")
            elif kind == "https://slsa.dev/provenance/v1" and data.get("buildDefinition") and data.get("runDetails"):
                required[subject].discard("provenance")
    if any(required.values()):
        raise ReleaseError("Each platform image must include an SPDX SBOM and SLSA build provenance.")


def verify_image(path, version, source):
    with tarfile.open(path, "r:") as archive:
        names = archive.getnames()
        if len(set(names)) != len(names):
            raise ReleaseError("Duplicate OCI archive entry.")

        def entry(name):
            if not archive.getmember(name).isfile():
                raise ReleaseError("Expected a regular file in the OCI archive.")
            with archive.extractfile(name) as file:
                return file.read()

        def blob_bytes(reference):
            if not DIGEST_PATTERN.fullmatch(reference):
                raise ReleaseError("Invalid OCI digest.")
            data = entry(f"blobs/{reference.replace(':', '/', 1)}")
            if digest(data) != reference:
                raise ReleaseError(f"Invalid digest for OCI blob {reference}.")
            return data

        def blob(reference):
            return json.loads(blob_bytes(reference))

        layout = json.loads(entry("index.json"))
        if len(layout["manifests"]) != 1:
            raise ReleaseError("Expected one multi-architecture image index in the OCI archive.")
        index_digest = layout["manifests"][0]["digest"]
        index = blob(index_digest)
        images = image_descriptors(index)
        for platform, image in images.items():
            manifest = blob(image)
            check_image_config(blob(manifest["config"]["digest"]), platform, version, source)
            for layer in manifest["layers"]:
                blob_bytes(layer["digest"])
        check_attestations(index, images, blob)
    return index_digest


def remote_tag_commit(tag):
    ref = f"refs/tags/{tag}"
    output = read("git", "ls-remote", "--tags", "origin", ref, f"{ref}^{{}}")
    refs = {name: sha for sha, name in (line.split() for line in output.splitlines())}
    return refs.get(f"{ref}^{{}}", refs.get(ref))


def ensure_remote_tag(tag, source, *, create=False):
    current = remote_tag_commit(tag)
    if not current and create and os.environ["GITHUB_EVENT_NAME"] == "workflow_dispatch":
        run("git", "push", "origin", f"{source}:refs/tags/{tag}")
        current = remote_tag_commit(tag)
    if current != source:
        raise ReleaseError(f"The remote tag {tag} must point to {source}. No existing tags are moved.")


def releases():
    endpoint = f"repos/{os.environ['GITHUB_REPOSITORY']}/releases?per_page=100"
    pages = json.loads(read("gh", "api", "--paginate", "--slurp", endpoint))
    return [release for page in pages for release in page]


def published_versions(entries):
    versions = []
    for release in entries:
        if not release["draft"] and not release["prerelease"]:
            try:
                versions.append(parse_tag(release["tag_name"]))
            except ReleaseError:
                continue  # Unrelated tags do not belong to these release channels.
    return versions


def inspect_manifest(reference, allow_missing=False):
    result = subprocess.run(["skopeo", "inspect", "--raw", f"docker://{reference}"], capture_output=True)
    if result.returncode:
        reason = result.stderr.decode(errors="replace").strip()
        if allow_missing and any(message in reason.lower() for message in ("manifest unknown", "name unknown", "status code: 404")):
            return None
        raise ReleaseError(reason)
    return result.stdout


def copy_image(source, destination):
    run("skopeo", "copy", "--all", "--preserve-digests", "--retry-times", "3", source, f"docker://{destination}")


def archive_names(version):
    return [
        f"{tool}_{version}_{system}_{arch}.{extension}"
        for tool in ("tunnl", "tunnld")
        for system, extension in NATIVE_SYSTEMS.items()
        for arch in ("amd64", "arm64")
    ]


def uploaded_asset_names(assets):
    return {asset["name"] for asset in assets if asset.get("state") == "uploaded" and asset.get("size", 0) > 0}


def missing_release_assets(version, assets):
    expected = {*archive_names(version), "checksums.txt", "release.json", evidence.MANIFEST, evidence.SBOM, evidence.BUNDLE}
    return expected - uploaded_asset_names(assets)


def check_release_assets(version, assets):
    if missing_release_assets(version, assets):
        raise ReleaseError("The GitHub release is missing one or more expected assets.")


def package_files(version, directory):
    names = archive_names(version)
    expected = [directory / name for name in names]
    checksum = directory / "checksums.txt"
    hashes = [line.split(maxsplit=1) for line in checksum.read_text().splitlines()]
    checksummed = {name for _, name in hashes}
    if not all(path.is_file() for path in expected) or checksummed != set(names) or len(hashes) != len(names):
        raise ReleaseError("Expected all 12 native archives and their checksums.")
    if {name: value for value, name in hashes} != {p.name: evidence.file_digest(p)[7:] for p in expected}:
        raise ReleaseError("Native archive checksum mismatch.")
    return [*expected, checksum]


def signed_assets(target, source, image, binaries, directory=Path("release-evidence"), *, dry_run=False, repository=REPOSITORY):
    files = {path.name: evidence.file_digest(path) for path in [*binaries, directory / evidence.SBOM]}
    metadata = {"tag": target.tag, "commit": source, "image": image}
    evidence.validate(directory, metadata, files, repository, dry_run=dry_run)
    return [directory / name for name in (evidence.MANIFEST, evidence.SBOM, evidence.BUNDLE)]


def verify_published(target, source, assets, receipt):
    repository = os.environ["GITHUB_REPOSITORY"]
    receipt_digest(receipt, target.tag, source, image_name(repository))
    digests = {asset["name"]: asset["digest"] for asset in assets if asset["state"] == "uploaded"}
    files = {name: digests[name] for name in [*archive_names(target.version), "checksums.txt", evidence.SBOM]}
    with tempfile.TemporaryDirectory() as work:
        run("gh", "release", "download", target.tag, "--dir", work,
            "--pattern", evidence.MANIFEST, "--pattern", evidence.BUNDLE)
        metadata = {"tag": target.tag, "commit": source, "image": receipt["image"]}
        evidence.validate(Path(work), metadata, files, repository)


def verify_uploaded_files(paths, assets):
    digests = {a["name"]: a.get("digest") for a in assets if a["state"] == "uploaded"}
    for path in paths:
        if digests.get(path.name) != evidence.file_digest(path):
            raise ReleaseError(f"GitHub asset digest mismatch for {path.name}.")


def process_artifacts(tag, source, root, *, create=False, dry_run=False, repository=REPOSITORY):
    target = parse_tag(tag)
    if not SHA_PATTERN.fullmatch(source):
        raise ReleaseError("Expected the full reviewed source SHA.")
    staged = create or dry_run
    directory = root / "release-evidence" if staged else root
    binaries = package_files(target.version, root / "release-binaries" if staged else root)
    image = image_name(repository)
    if staged:
        index = verify_image(root / "release-image/tunnld.oci.tar", target.version, source)
    else:
        receipt = json.loads((root / "release.json").read_text())
        index = receipt_digest(receipt, tag, source, image)
    reference = f"{image}@{index}"
    if create:
        evidence.create(directory, binaries, target, source, reference)
        return
    signed_assets(target, source, reference, binaries, directory, dry_run=dry_run, repository=repository)
    status = "Unsigned dry run" if dry_run else "Signed release"
    print(f"{status} verified for {tag} at {source} with {reference}")


def upload_published_assets(target, paths, release_id):
    endpoint = f"repos/{os.environ['GITHUB_REPOSITORY']}/releases"
    status = json.loads(read("gh", "api", f"{endpoint}/{release_id}"))
    if status["draft"] or status["prerelease"] != bool(target.suffix) or status["tag_name"] != target.tag:
        raise ReleaseError("The published GitHub release changed during publication.")
    assets = {asset["name"]: asset for asset in status["assets"]}
    uploaded = uploaded_asset_names(status["assets"])
    pending = []
    for path in paths:
        if path.name not in uploaded:
            pending.append(path)
            continue
        with path.open("rb") as file:
            expected = "sha256:" + hashlib.file_digest(file, "sha256").hexdigest()
        if assets[path.name].get("digest") != expected:
            raise ReleaseError(f"Published asset {path.name} does not match the verified build.")

    if pending and status.get("immutable"):
        raise ReleaseError("This GitHub release is immutable. Create a new draft for the next version and publish it through Actions.")
    for path in pending:
        placeholder = assets.get(path.name)
        if placeholder:
            run("gh", "api", "--method", "DELETE", f"{endpoint}/assets/{placeholder['id']}")
    if pending:
        run("gh", "release", "upload", target.tag, *(str(path) for path in pending))


def publish():
    target = parse_tag(os.environ["RELEASE_TAG"])
    source = os.environ["RELEASE_SOURCE"]
    candidate = os.environ.get("PROMOTE_FROM", "")
    if not SHA_PATTERN.fullmatch(source) or git_ref(source) != source:
        raise ReleaseError("Invalid release source commit.")
    check_release_branch(target, source)
    if candidate:
        promotion_candidate(target, candidate)
        if remote_tag_commit(candidate) != source:
            raise ReleaseError("The promotion candidate moved after the build was planned.")

    repository = os.environ["GITHUB_REPOSITORY"]
    image = image_name(repository)
    version_tag = f"{image}:{target.version}"
    entries = releases()
    existing = next((release for release in entries if release["tag_name"] == target.tag), None)
    published = bool(existing and not existing["draft"])
    if os.environ.get("GITHUB_EVENT_NAME") == "release" and (
        not published or str(existing["id"]) != os.environ["RELEASE_ID"]
    ):
        raise ReleaseError("The GitHub release that triggered this run is no longer published.")
    if published:
        ensure_remote_tag(target.tag, source)
        if existing["prerelease"] != bool(target.suffix):
            raise ReleaseError("The published release's pre-release setting must match its SemVer tag.")

    previous_digest = None
    if existing and "release.json" in uploaded_asset_names(existing["assets"]):
        previous = release_receipt(target.tag)
        previous_digest = receipt_digest(previous, target.tag, source, image)
        candidate = candidate or previous.get("promoted_from", "")
    raw = inspect_manifest(version_tag, allow_missing=True)
    if published and raw is not None and not missing_release_assets(target.version, existing["assets"]):
        index_digest = digest(raw)
        if index_digest != previous_digest:
            raise ReleaseError("The versioned image tag has changed since this release was published.")
        verify_published(target, source, existing["assets"], previous)
        print(f"{target.tag} is already published. Checking release channels.")
    else:
        directory = Path("release-binaries")
        assets = package_files(target.version, directory)
        archive = Path("release-image/tunnld.oci.tar")
        candidate_digest = verify_image(archive, target.version, source)
        index_digest = candidate_digest if raw is None else digest(raw)
        if index_digest != candidate_digest:
            raise ReleaseError(f"{version_tag} points to {index_digest}, which does not match a verified release image.")
        if published and previous_digest and index_digest != previous_digest:
            raise ReleaseError("The image does not match the published release receipt.")
        assets = assets + signed_assets(target, source, f"{image}@{index_digest}", assets, repository=repository)
        if not published:
            ensure_remote_tag(target.tag, source, create=True)
        if not existing:
            notes = [
                "gh", "release", "create", target.tag, "--verify-tag", "--draft",
                "--title", target.tag, "--generate-notes", "--latest=false",
            ]
            if target.suffix:
                notes.append("--prerelease")
            run(*notes)
        # Record the digest before copying the image, and keep a matching receipt through retries.
        if previous_digest != index_digest:
            receipt_path = directory / "release.json"
            receipt = {"tag": target.tag, "commit": source, "image": f"{image}@{index_digest}"}
            if candidate:
                receipt["promoted_from"] = candidate
            receipt_path.write_text(json.dumps(receipt, indent=2) + "\n")
            assets.append(receipt_path)
        if published:
            upload_published_assets(target, assets, existing["id"])
        else:
            status = json.loads(read("gh", "release", "view", target.tag, "--json", "isDraft"))
            if not status["isDraft"]:
                raise ReleaseError("The GitHub release was published before its artifacts were uploaded. Rerun publication to complete it.")
            run("gh", "release", "upload", target.tag, *(str(path) for path in assets), "--clobber")
        raw = inspect_manifest(version_tag, allow_missing=True)
        if raw is None:
            copy_image(f"oci-archive:{archive}", version_tag)
            raw = inspect_manifest(version_tag)
        if digest(raw) != index_digest:
            raise ReleaseError("The versioned image digest differs from the verified release image.")
        for platform, platform_image in image_descriptors(json.loads(raw)).items():
            system, arch = platform
            config = json.loads(read("skopeo", "--override-os", system, "--override-arch", arch,
                                     "inspect", "--config", f"docker://{image}@{platform_image}"))
            check_image_config(config, platform, target.version, source)
        status = json.loads(read("gh", "release", "view", target.tag, "--json", "assets"))
        check_release_assets(target.version, status["assets"])
        verify_uploaded_files(assets, status["assets"])
        if not published:
            latest = str("latest" in stable_aliases(target, published_versions(entries))).lower()
            prerelease = str(bool(target.suffix)).lower()
            run("gh", "release", "edit", target.tag, "--draft=false", f"--prerelease={prerelease}", f"--latest={latest}")

    for channel in stable_aliases(target, published_versions(releases())):
        copy_image(f"docker://{image}@{index_digest}", f"{image}:{channel}")
    print(f"{target.tag} published with {image}@{index_digest}")


if __name__ == "__main__":
    try:
        if sys.argv[1:] == ["plan"]:
            plan()
        elif sys.argv[1:] == ["publish"]:
            publish()
        elif sys.argv[1:] == ["evidence"]:
            process_artifacts(os.environ["RELEASE_TAG"], os.environ["RELEASE_SOURCE"], Path("."),
                              create=True, repository=os.environ["GITHUB_REPOSITORY"])
        elif len(sys.argv) == 5 and sys.argv[1] in ("verify-release", "verify-dry-run"):
            process_artifacts(sys.argv[2], sys.argv[3], Path(sys.argv[4]), dry_run=sys.argv[1] == "verify-dry-run")
        elif len(sys.argv) == 3 and sys.argv[1] == "verify-image":
            print(verify_image(sys.argv[2], os.environ["RELEASE_VERSION"], os.environ["RELEASE_SOURCE"]))
        elif len(sys.argv) == 3 and sys.argv[1] == "verify-binaries":
            package_files(os.environ["RELEASE_VERSION"], Path(sys.argv[2]))
        else:
            raise ReleaseError("Usage: release.py plan | publish | evidence | verify-image OCI_ARCHIVE | "
                               "verify-binaries DIRECTORY | {verify-release,verify-dry-run} TAG SOURCE_SHA DIRECTORY")
    except (ReleaseError, subprocess.CalledProcessError, KeyError, ValueError, OSError, tarfile.TarError, zipfile.BadZipFile) as exc:
        sys.exit(f"Release failed: {exc}")
