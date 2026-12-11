import hashlib
import io
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
PIN = "v0.2.0-rc.1"
IMAGE = f"ghcr.io/hortlund/tunnl-server:{PIN[1:]}"
PREVIOUS_IMAGE = "ghcr.io/hortlund/tunnl-server:0.1.0"
DIGEST_PIN = "ghcr.io/hortlund/tunnl-server@sha256:" + "a" * 64


class InstallerTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.mocks = self.root / "mocks"
        self.mocks.mkdir()
        self.downloads = self.root / "downloads"
        self.downloads.mkdir()
        self.env = {key: value for key, value in os.environ.items() if not key.startswith("TUNNL_")}
        self.env.update(
            PATH=f"{self.mocks}:{self.env['PATH']}",
            MOCK_DOWNLOADS=str(self.downloads),
            DOCKER_CALLS=str(self.root / "docker-calls"),
            TUNNL_BASE_DOMAIN="tunnl.example.test",
            TUNNL_ACME_EMAIL="operator@example.test",
            TUNNL_CLOUDFLARE_API_TOKEN="test-cloudflare-token",
        )
        self.mock("uname", 'case "$1" in -s) echo Linux ;; -m) echo x86_64 ;; esac')
        self.mock("id", 'test "$1" = -u && echo 0')
        self.mock("curl", 'cp "$MOCK_DOWNLOADS/${2##*/}" "$4"')
        self.mock(
            "docker",
            r"""
printf '%s\n' "$*" >> "$DOCKER_CALLS"
if [ "$1" = compose ] && [ "$2" != version ]; then
    project_dir=$(pwd -P)
    test "$2" = --project-directory && test "$3" = "$project_dir"
    test "$4" = -f
    case "$5" in "$project_dir/docker-compose.yml"|"$project_dir"/.update.*/rollback-compose.yml|"$project_dir"/.update.*/rollback-resolved.yml|"$project_dir"/.update.*/candidate-compose.yml|"$project_dir"/.update.*/candidate-resolved.yml|"$project_dir"/.update.*/candidate-env-input.json|"$project_dir"/.update.*/probe-compose.yml|"$project_dir"/.update.*/lifecycle-compose.yml|"$project_dir"/backups/update-*/candidate-compose.yml) compose_file=$5 ;; *) exit 1 ;; esac
    test "$6" = --env-file
    case "$7" in "$project_dir/.env"|"$project_dir"/.update.*/.env|"$project_dir"/.update.*/original.env|"$project_dir"/.update.*/rollback.env|"$project_dir"/backups/update-*/candidate.env) env_file=$7 ;; *) exit 1 ;; esac
    test -z "${TUNNL_ADMIN_PUBLIC+x}${TUNNL_ADMIN_TOKEN+x}${TUNNL_CLOUDFLARE_API_TOKEN+x}"
    test -z "${TUNNL_IMAGE+x}${TUNNL_BASE_DOMAIN+x}${COMPOSE_FILE+x}${COMPOSE_PROJECT_NAME+x}"
    shift 7
    set -- compose "$@"
fi
case "$*" in
    'compose config --no-env-resolution --no-path-resolution --no-normalize --help')
        test "${OLD_COMPOSE:-0}" = 0 ;;
    'compose config --images tunnld')
        sed -n "s/^TUNNL_IMAGE=//p" "$env_file" | tr -d "'" | tail -n 1 ;;
    'compose config --no-env-resolution --format json tunnld')
        case "$compose_file" in
            */candidate-compose.yml)
                image=$(sed -n '/^  tunnld:$/,/^  [^ ]/s/^    image: //p' "$compose_file") ;;
            *)
                case "$compose_file" in */rollback-compose.yml) grep -Fxq '    image: "${TUNNL_IMAGE:?set TUNNL_IMAGE}"' "$compose_file" ;; esac
                image=$(sed -n "s/^TUNNL_IMAGE=//p" "$env_file" | tr -d "'" | tail -n 1) ;;
        esac
        printf '%s\n' '{' '  "services": {'
        if [ "${PROFILED_RELAY:-0}" = 1 ]; then
            printf '%s\n' '    "sidecar": {' '      "scale": 2,' '      "image": "alpine:3.24"' '    },'
        fi
        printf '%s\n' '    "tunnld": {'
        case "$compose_file" in
            */candidate-compose.yml)
                if [ -n "${CANDIDATE_REPLICAS:-}" ]; then
                    printf '      "deploy": {\n        "replicas": %s\n      },\n' "$CANDIDATE_REPLICAS"
                fi
                if [ -n "${CANDIDATE_SCALE:-}" ]; then
                    printf '      "scale": %s,\n' "$CANDIDATE_SCALE"
                fi ;;
        esac
        printf '%s\n' "      \"image\": \"$image\"" '    }' '  }' '}' ;;
    'compose config --no-env-resolution --services')
        if [ "${PROFILED_RELAY:-0}" = 1 ]; then echo sidecar; else echo tunnld; fi ;;
    'compose config --no-normalize --no-env-resolution --format json tunnld'|'compose config --no-normalize --no-env-resolution --format json tunnld sidecar')
        test "$compose_file" = "$project_dir/docker-compose.yml"
        printf '%s\n' '{' '  "services": {' '    "tunnld": {' '      "env_file": ['
        if grep -Fxq '    env_file: .env' "$compose_file"; then
            printf '        {\n          "path": "%s/.env"\n        }\n' "$project_dir"
        elif grep -Fxq '    env_file: runtime.env' "$compose_file"; then
            printf '        {\n          "path": "%s/runtime.env"\n        }\n' "$project_dir"
        fi
        label_file=$(sed -n 's/^    label_file: //p' "$compose_file")
        if [ -n "$label_file" ]; then
            printf '%s\n' '      ],' '      "label_file": [' "        \"$project_dir/$label_file\""
        fi
        if [ "${DOLLAR_LABEL:-0}" = 1 ]; then
            printf '%s\n' '      ],' '      "labels": {' '        "org.example.$$$$key": "$$value"' '      }'
        else
            printf '%s\n' '      ]'
        fi
        printf '%s\n' '    }' '  }' '}' ;;
    'compose config --no-normalize --no-path-resolution tunnld'|'compose config --no-normalize --no-path-resolution tunnld sidecar')
        case "$compose_file" in */.update.*/candidate-env-input.json) ;; *) exit 1 ;; esac
        image=$(sed -n "s/^TUNNL_IMAGE=//p" "$env_file" | tr -d "'" | tail -n 1)
        printf '%s\n' services: '  tunnld:' "    image: $image"
        sed -En '/^    (command|entrypoint):/p' "$project_dir/docker-compose.yml"
        if [ "${DOLLAR_LABEL:-0}" = 1 ]; then
            grep -Fq '"org.example.$$key": "$$value"' "$compose_file"
        fi
        if grep -Fxq '    env_file: .env' "$project_dir/docker-compose.yml" || [ "${EXPECT_ALIAS_PIN:-0}" = 1 ]; then
            grep -Fxq "          \"path\": \"$env_file\"" "$compose_file"
            printf '    environment:\n      TUNNL_IMAGE: %s\n' "$image"
        elif [ -f runtime.env ]; then
            printf '    environment:\n'
            sed -En 's/^(RELAY_NOTE|TUNNL_DATABASE)=/      \1: /p' runtime.env
        fi
        if [ -f labels.env ]; then
            printf '%s\n' '    label_file:' '      - labels.env' '    labels:'
            sed -En 's/^org\.example\.relay=/      org.example.relay: /p' labels.env
        fi
        if [ "${LIFECYCLE_HOOKS:-0}" = 1 ]; then
            printf '%s\n' '    post_start:' '      - command: after-start' '    pre_stop:' '      - command: before-stop'
        fi
        if [ "${DOLLAR_LABEL:-0}" = 1 ]; then
            printf '%s\n' '    labels:' "      'org.example.\$\$\$\$key: quoted': \$\$value"
        fi
        if [ "${PROFILED_RELAY:-0}" = 1 ]; then
            test "$*" = 'compose config --no-normalize --no-path-resolution tunnld sidecar'
            printf '%s\n' '    profiles:' '      - relay' '  sidecar:' '    image: alpine:3.24'
        fi ;;
    'compose config --format json tunnld')
        printf '%s\n' '{' '  "services": {' '    "tunnld": {'
        if grep -q '^      org.example.relay:' "$compose_file"; then
            printf '%s\n' '      "labels": {' '        "org.example.relay": "saved-label"' '      }'
        fi
        printf '%s\n' '    }' '  }' '}' ;;
    'compose -f - config --no-normalize --no-path-resolution tunnld'|'compose -f - config --no-normalize --no-path-resolution tunnld sidecar')
        override=$(cat)
        printf '%s\n' "$override" | grep -Fxq '    image: tunnl-rollback-snapshot-placeholder'
        printf '%s\n' services: '  tunnld:' '    image: tunnl-rollback-snapshot-placeholder'
        if [ "${IMAGE_LABEL:-0}" = 1 ]; then
            pin=$(sed -n "s/^TUNNL_IMAGE=//p" "$env_file" | tr -d "'" | tail -n 1)
            printf '%s\n' '    labels:' "      org.example.image: $pin"
        fi
        if [ "${LIFECYCLE_HOOKS:-0}" = 1 ]; then
            printf '%s\n' '    post_start:' '      - command: after-start' '    pre_stop:' '      - command: before-stop'
        fi
        if [ "${DOLLAR_LABEL:-0}" = 1 ]; then
            printf '%s\n' '    labels:' "      'org.example.\$\$\$\$key: quoted': \$\$value"
        fi
        if [ -f runtime.env ]; then
            printf '    environment:\n'
            sed -n 's/^RELAY_NOTE=/      RELAY_NOTE: /p' runtime.env
        fi
        if [ -f labels.env ]; then
            printf '%s\n' '    label_file:' '      - labels.env'
            if [ "${OMIT_ROLLBACK_LABEL_AFTER_PULL:-0}" = 1 ] && grep -q 'pull tunnld' "$DOCKER_CALLS"; then
                exit 0
            fi
            printf '%s\n' '    labels:'
            sed -En 's/^org\.example\.relay=/      org.example.relay: /p' labels.env
        fi
        if [ "${PROFILED_RELAY:-0}" = 1 ]; then
            test "$*" = 'compose -f - config --no-normalize --no-path-resolution tunnld sidecar'
            printf '%s\n' '    profiles:' '      - relay' '  sidecar:' '    image: alpine:3.24'
        fi ;;
    'compose --profile * config --hash tunnld')
        if grep -Eq '^    (command|entrypoint):' "$compose_file"; then
            echo 'tunnld custom-startup'
        else
            echo 'tunnld default-startup'
        fi ;;
    'compose --profile * -f - config --hash tunnld')
        override=$(cat)
        case "$override" in
            *"    image: '${RUNNING_IMAGE:-ghcr.io/hortlund/tunnl-server:0.1.0}'")
                if grep -Fxq 'TUNNL_ACME=true' "$env_file" ||
                   ( [ "${DRIFT_AFTER_PULL:-0}" = 1 ] && grep -q 'pull tunnld' "$DOCKER_CALLS" ) ||
                   ( [ "${IMAGE_LABEL:-0}" = 1 ] && ! grep -Fxq "      org.example.image: ${RUNNING_IMAGE:-ghcr.io/hortlund/tunnl-server:0.1.0}" "$compose_file" ); then
                    echo 'tunnld changed-settings'
                elif grep -q '^    label_file:' "$compose_file"; then
                    echo 'tunnld startup-with-label-file'
                else
                    echo 'tunnld default-startup'
                fi ;;
            *)
                printf '%s\n' "$override" | grep -Fxq '    entrypoint: !reset null'
                printf '%s\n' "$override" | grep -Fxq '    command: !reset null'
                echo 'tunnld default-startup' ;;
        esac ;;
    'compose ps --all -q tunnld')
        printf '%s\n' aabbccdd "${ADDITIONAL_CONTAINER:-}" ;;
    'compose stop tunnld'|'compose start tunnld')
        case "$compose_file:$env_file" in */.update.*/lifecycle-compose.yml:*/.update.*/rollback.env) ;; *) exit 1 ;; esac
        ! grep -Fxq '  sidecar:' "$compose_file" || exit 1
        if [ "${LIFECYCLE_HOOKS:-0}" = 1 ]; then
            grep -Fxq '    post_start:' "$compose_file"
            grep -Fxq '    pre_stop:' "$compose_file"
        fi ;;
    'compose pull tunnld')
        if [ "${CHMOD_DURING_PULL:-0}" = 1 ]; then chmod 600 .env; fi
        if [ "${EDIT_ENV_DURING_PULL:-0}" = 1 ]; then printf '# operator edit\n' >> .env; fi ;;
    'compose run -d --no-deps --pull never --entrypoint /usr/local/bin/tunnld tunnld --version')
        case "$compose_file" in */.update.*/probe-compose.yml) ;; *) exit 1 ;; esac
        ! grep -Eq 'post_start|pre_stop|after-start|before-stop' "$compose_file" || exit 1
        echo ddeeff00
        test "${FAIL_PROBE:-0}" = 0 ;;
    'compose run --rm --no-deps -T --interactive=false --pull never --volume staging-volume:/data tunnld --check-config')
        case "$compose_file:$env_file" in */.update.*/probe-compose.yml:*/backups/update-*/candidate.env) ;; *) exit 1 ;; esac
        ! grep -Eq 'post_start|pre_stop|after-start|before-stop' "$compose_file" || exit 1
        grep -Fxq "TUNNL_IMAGE='${EXPECTED_IMAGE:-ghcr.io/hortlund/tunnl-server:0.2.0-rc.1}'" "$env_file"
        test "${FAIL_VALIDATION:-0}" = 0
        if [ "${CHOWN_DURING_CHECK:-0}" = 1 ]; then chown 12347:12348 .env; fi
        if [ "${CHMOD_DURING_CHECK:-0}" = 1 ]; then chmod 600 .env; fi
        if [ "${EDIT_RUNTIME_AFTER_VALIDATION:-0}" = 1 ]; then printf 'TUNNL_DATABASE=/data/unvalidated.db\n' > runtime.env; fi ;;
    'compose up -d --no-deps --pull never --wait --wait-timeout 240 tunnld')
        case "$compose_file:$env_file" in */backups/update-*/candidate-compose.yml:*/backups/update-*/candidate.env) ;; *) exit 1 ;; esac
        test "${FAIL_STARTUP:-0}" = 0 ;;
    'compose up '*) test "${FAIL_STARTUP:-0}" = 0 ;;
    'inspect --type container --format '*com.docker.compose.oneoff*' aabbccdd c0ffee00')
        printf 'aabbccdd\n\n' ;;
    'inspect --type container --format '*com.docker.compose.oneoff*' aabbccdd eeddccbb')
        printf '%s\n' aabbccdd eeddccbb ;;
    'inspect --type container --format '*com.docker.compose.oneoff*' aabbccdd') echo aabbccdd ;;
    'inspect --type container --format '*'.HostConfig "Mounts"'*' aabbccdd') echo "${ORIGINAL_SUBPATH:-}" ;;
    'inspect --type container --format '*'.HostConfig "Mounts"'*' ddeeff00') echo "${CANDIDATE_SUBPATH:-}" ;;
    'inspect --type container --format '*'.Path'*'.Args'*' aabbccdd') echo "${ORIGINAL_STARTUP:-default}" ;;
    'inspect --type container --format '*'.Config "Labels"'*'com.docker.compose.config-hash'*' aabbccdd') echo "${RUNNING_CONFIG_HASH-default-startup}" ;;
    'inspect --type container --format '*'.Config.Env'*'"TUNNL_DATABASE"'*' aabbccdd') printf 'TUNNL_DATABASE=%s;\n' "${ORIGINAL_DATABASE:-/data/tunnl.db}" ;;
    'inspect --type container --format '*'.Config.Env'*'"TUNNL_DATABASE"'*' ddeeff00') printf 'TUNNL_DATABASE=%s;\n' "${CANDIDATE_DATABASE:-/data/tunnl.db}" ;;
    'inspect --type container --format '*'.Config.Env'*'"TUNNL_ACME"'*' aabbccdd') printf 'TUNNL_ACME=%s;\n' "${ORIGINAL_ACME:-}" ;;
    'inspect --type container --format '*'.Config.Env'*'"TUNNL_ACME"'*' ddeeff00') printf 'TUNNL_ACME=%s;\n' "${CANDIDATE_ACME:-}" ;;
    'inspect --type container --format '*'.Config.Env'*'"TUNNL_ADMIN_PUBLIC"'*' aabbccdd') printf 'TUNNL_ADMIN_PUBLIC=%s;\n' "${ORIGINAL_PUBLIC:-false}" ;;
    'inspect --type container --format '*'.Config.Env'*'"TUNNL_ADMIN_PUBLIC"'*' ddeeff00') printf 'TUNNL_ADMIN_PUBLIC=%s;\n' "${CANDIDATE_PUBLIC:-false}" ;;
    'inspect --type container --format '*'.Config.Env'*'"TUNNL_ACME_STORAGE"'*' aabbccdd') printf 'TUNNL_ACME_STORAGE=%s;\n' "${ORIGINAL_ACME_STORAGE:-/data/acme}" ;;
    'inspect --type container --format '*'.Config.Env'*'"TUNNL_ACME_STORAGE"'*' ddeeff00') printf 'TUNNL_ACME_STORAGE=%s;\n' "${CANDIDATE_ACME_STORAGE:-/data/acme}" ;;
    'inspect --type container --format '*'.HostConfig "Tmpfs"'*' aabbccdd') printf '/data\n%s\n' "${ORIGINAL_NESTED_MOUNT:-}" ;;
    'inspect --type container --format '*'.HostConfig "Tmpfs"'*' ddeeff00') printf '/data\n%s\n' "${CANDIDATE_NESTED_MOUNT:-}" ;;
    'inspect --type container --format '*'.Mounts'*' aabbccdd') echo original-volume ;;
    'inspect --type container --format '*'.Mounts'*' ddeeff00') echo "${CANDIDATE_VOLUME:-original-volume}" ;;
    'wait ddeeff00') echo 0 ;;
    'inspect --format {{.Config.Image}} aabbccdd') echo "${RUNNING_IMAGE:-ghcr.io/hortlund/tunnl-server:0.1.0}" ;;
    'image inspect --format '*'.Config "Labels"'*' sha256:old-image-id') echo "${RUNNING_VERSION_LABEL:-}" ;;
    'image inspect --format '*'.Config.Labels'*' sha256:old-image-id')
        printf '%s\n' '"org.example.relay": "image-label"' '"org.example.inherited": "image-default"' ;;
    'inspect --type container --format '*'.Config.Labels'*' aabbccdd')
        printf '%s\n' '"org.example.relay": "saved-label"' '"org.example.inherited": "image-default"' '"com.docker.compose.project": "deployment"' ;;
    'inspect --format '*'.State "Health"'*' aabbccdd') echo healthy ;;
    'inspect --type container --format '*'.Config "Healthcheck"'*)
        case "${HEALTHCHECK:-enabled}" in
            disabled) echo '["NONE"]' ;;
            missing) echo '' ;;
            enabled) echo '["CMD","/usr/local/bin/tunnld","healthcheck"]' ;;
        esac ;;
    'inspect --format {{.Image}} aabbccdd') echo sha256:old-image-id ;;
    'inspect --format {{.Image}} ddeeff00') echo sha256:new-image-id ;;
    'run --rm --network none --pull never --entrypoint /usr/local/bin/tunnld sha256:new-image-id --admin-public --version')
        test "${UNSUPPORTED_ADMIN:-0}" = 0 ;;
    'exec aabbccdd /usr/local/bin/tunnld healthcheck') test "${FAIL_READINESS:-0}" = 0 ;;
    'inspect --format {{.State.Running}} aabbccdd') echo true ;;
    'run --rm --network none --mount type=volume,source='*'-volume,target=/data,readonly alpine:3.24 sh -eu -c '* )
        # Run the actual volume check against an isolated directory.
        cd "$(mktemp -d "$MOCK_DOWNLOADS/volume.XXXXXX")"
        mkdir data
        case "$6" in
            *source=original-volume,*) state=${LIVE_DATABASE:-present} ;;
            *source=staging-volume,*) state=${STAGED_DATABASE:-present} ;;
            *) exit 1 ;;
        esac
        case "$state" in
            missing) ;;
            empty) touch data/tunnl.db ;;
            directory) mkdir data/tunnl.db ;;
            symlink) echo existing > saved.db; ln -s ../saved.db data/tunnl.db ;;
            present) echo existing > data/tunnl.db ;;
        esac
        if [ "${SYMLINK_ACME:-0}" = 1 ]; then ln -s .. data/acme; fi
        shift 10
        check=$(printf '%s\n' "$1" | sed 's|/data|./data|g')
        sh -eu -c "$check" sh ".$3" "${4:+.$4}" ;;
    'run --rm --network none --mount type=volume,source=original-volume,target=/data,readonly alpine:3.24 tar -C /data -czf - .')
        printf 'existing relay data' | gzip ;;
    'volume create') echo staging-volume ;;
    'run --rm -i --network none --mount type=volume,source=staging-volume,target=/data alpine:3.24 tar -C /data -xzpf -') gzip -t ;;
    *) exit 0 ;;
esac
""",
        )

    def mock(self, name, script):
        path = self.mocks / name
        path.write_text("#!/bin/sh\nset -eu\n" + script + "\n")
        path.chmod(0o755)

    def install(self, *args, **env):
        return subprocess.run(
            ["sh", str(ROOT / "scripts" / "install.sh"), *args],
            env=self.env | env,
            capture_output=True,
            text=True,
            timeout=10,
        )

    def client_archive(self, program):
        archive = self.downloads / f"tunnl_{PIN[1:]}_linux_amd64.tar.gz"
        data = program.encode()
        with tarfile.open(archive, "w:gz") as tar:
            entry = tarfile.TarInfo("tunnl")
            entry.size = len(data)
            entry.mode = 0o755
            tar.addfile(entry, io.BytesIO(data))
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        (self.downloads / "checksums.txt").write_text(f"{digest}  {archive.name}\n")

    def test_incompatible_client_does_not_replace_installed_binary(self):
        bin_dir = self.root / "bin"
        bin_dir.mkdir()
        existing = bin_dir / "tunnl"
        existing.write_text("existing installation")
        self.client_archive("#!/bin/sh\nprintf 'Usage: tunnl [flags]\\n'\n")

        result = self.install("client", "--version", PIN, "--bin-dir", str(bin_dir))

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("does not support guided client setup", result.stderr)
        self.assertEqual(existing.read_text(), "existing installation")

    def test_compatible_client_can_be_installed(self):
        bin_dir = self.root / "bin"
        program = "#!/bin/sh\ntest \"$*\" = 'configure --help' && printf '%s\\n' '-token-stdin'\n"
        self.client_archive(program)

        result = self.install("client", "--version", PIN, "--bin-dir", str(bin_dir))

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((bin_dir / "tunnl").read_text(), program)

    def test_client_update_preserves_existing_directory_permissions(self):
        bin_dir = self.root / "private"
        bin_dir.mkdir(mode=0o700)
        (bin_dir / "tunnl").write_text("previous")
        program = "#!/bin/sh\necho -token-stdin\n"
        self.client_archive(program)

        result = self.install("client", "--version", PIN, "--bin-dir", str(bin_dir))

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((bin_dir / "tunnl").read_text(), program)
        self.assertEqual(bin_dir.stat().st_mode & 0o777, 0o700)

    def deployment_to_update(self, image=PREVIOUS_IMAGE):
        deployment = self.root / "deployment"
        deployment.mkdir()
        (deployment / "docker-compose.yml").write_bytes((ROOT / "deploy" / "docker-compose.yml").read_bytes())
        original = f"# Local settings\nTUNNL_IMAGE='{image}'\nTUNNL_ADMIN_TOKEN='private'\n"
        env_file = deployment / ".env"
        env_file.write_text(original)
        if os.geteuid() == 0:
            os.chown(env_file, 12345, 12346)
        env_file.chmod(0o640)
        return deployment, original

    def env_metadata(self, path):
        metadata = path.stat()
        return metadata.st_uid, metadata.st_gid, metadata.st_mode

    def test_server_update_backs_up_before_switching_images(self):
        deployment, original = self.deployment_to_update()
        env_file = deployment / ".env"
        original_metadata = self.env_metadata(env_file)
        result = self.install(
            "server", "--update", "--version", PIN, "--install-dir", str(deployment),
            ORIGINAL_ACME="true", CANDIDATE_ACME="1",
            ORIGINAL_PUBLIC="1", CANDIDATE_PUBLIC="True", CANDIDATE_REPLICAS="1",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(env_file.read_text(), original.replace(PREVIOUS_IMAGE, IMAGE))
        self.assertEqual(self.env_metadata(env_file), original_metadata)
        [backup] = (deployment / "backups").iterdir()
        self.assertEqual((backup / ".env").read_text(), original)
        self.assertEqual((backup / "rollback.env").read_text(), original.replace(PREVIOUS_IMAGE, "tunnl-rollback:old-image-id"))
        self.assertEqual((backup / "docker-compose.yml").read_bytes(), (deployment / "docker-compose.yml").read_bytes())
        self.assertIn('image: "${TUNNL_IMAGE:?set TUNNL_IMAGE}"', (backup / "rollback-compose.yml").read_text())
        self.assertIn(f"image: {IMAGE}", (backup / "candidate-compose.yml").read_text())
        self.assertEqual((backup / "candidate.env").read_bytes(), env_file.read_bytes())
        self.assertEqual((backup / "image").read_text().strip(), PREVIOUS_IMAGE)
        self.assertEqual((backup / "image-id").read_text().strip(), "sha256:old-image-id")
        self.assertTrue((backup / "tunnl-data.tar.gz").is_file())
        self.assertFalse((deployment / ".tunnl-deployment-lock").exists())
        calls = Path(self.env["DOCKER_CALLS"]).read_text()
        self.assertLess(calls.index("wait ddeeff00"), calls.index("stop tunnld"))
        self.assertLess(calls.index("sha256:new-image-id --admin-public --version"), calls.index("stop tunnld"))
        self.assertIn("sh /data/tunnl.db /data/acme", calls)
        self.assertLess(calls.index("original-volume,target=/data,readonly alpine:3.24 sh"), calls.index("stop tunnld"))
        self.assertLess(calls.index("stop tunnld"), calls.index("original-volume,target=/data,readonly alpine:3.24 tar"))
        self.assertLess(calls.index("--volume staging-volume:/data"), calls.index(" up -d"))
        self.assertLess(calls.index(" up -d"), calls.index("exec aabbccdd /usr/local/bin/tunnld healthcheck"))
        self.assertNotIn("start tunnld", calls)

    def test_second_update_replaces_the_existing_pin(self):
        deployment, original = self.deployment_to_update()
        args = ("server", "--update", "--install-dir", str(deployment), "--version")
        first = self.install(*args, PIN)
        self.assertEqual(first.returncode, 0, first.stderr)
        next_image = "ghcr.io/hortlund/tunnl-server:0.2.0-rc.2"
        second = self.install(*args, "v0.2.0-rc.2", EXPECTED_IMAGE=next_image)
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertEqual((deployment / ".env").read_text(), original.replace(PREVIOUS_IMAGE, next_image))

    def test_update_consolidates_legacy_pins_without_changing_multiline_values(self):
        deployment, original = self.deployment_to_update()
        multiline = "NOTE='line with an escaped \\'quote\nTUNNL_IMAGE=literal text\n# Image pin managed by tunnl update\nend'\n"
        legacy = (
            multiline + original + "# Image pin managed by tunnl update\n"
            f"TUNNL_IMAGE={PREVIOUS_IMAGE}\nOTHER_SETTING=keep\n export TUNNL_IMAGE : {PREVIOUS_IMAGE}\n"
        )
        env_file = deployment / ".env"
        env_file.write_text(legacy)

        result = self.install("server", "--update", "--version", PIN, "--install-dir", str(deployment))

        self.assertEqual(result.returncode, 0, result.stderr)
        expected = multiline + original.replace(PREVIOUS_IMAGE, IMAGE) + "OTHER_SETTING=keep\n"
        self.assertEqual(env_file.read_text(), expected)
        [backup] = (deployment / "backups").iterdir()
        self.assertEqual((backup / ".env").read_text(), legacy)
        self.assertEqual((backup / "rollback.env").read_text(), expected.replace(IMAGE, "tunnl-rollback:old-image-id"))

    def test_latest_server_already_installed_does_not_stop_or_back_up(self):
        deployment, original = self.deployment_to_update()
        self.mock("curl", "echo https://github.com/Hortlund/tunnl/releases/tag/v0.1.0")
        result = self.install("server", "--update", "--install-dir", str(deployment))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("already running and healthy", result.stdout)
        self.assertEqual((deployment / ".env").read_text(), original)
        self.assertFalse((deployment / "backups").exists())
        self.assertNotIn("stop tunnld", Path(self.env["DOCKER_CALLS"]).read_text())

    def test_current_relay_consolidates_legacy_pins_without_restarting(self):
        deployment, original = self.deployment_to_update()
        env_file = deployment / ".env"
        env_file.write_text(original.replace(PREVIOUS_IMAGE, IMAGE) + f"# Image pin managed by tunnl update\nTUNNL_IMAGE={PREVIOUS_IMAGE}\n")
        original_metadata = self.env_metadata(env_file)

        result = self.install("server", "--update", "--version", "v0.1.0", "--install-dir", str(deployment))

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("already running and healthy", result.stdout)
        self.assertEqual(env_file.read_text(), original)
        self.assertEqual(self.env_metadata(env_file), original_metadata)
        self.assertFalse((deployment / "backups").exists())
        self.assertNotIn("stop tunnld", Path(self.env["DOCKER_CALLS"]).read_text())

    def test_digest_pinned_relay_blocks_an_implicit_downgrade(self):
        deployment, original = self.deployment_to_update(DIGEST_PIN)
        self.mock("curl", "echo https://github.com/Hortlund/tunnl/releases/tag/v0.1.0")
        result = self.install(
            "server", "--update", "--install-dir", str(deployment),
            RUNNING_IMAGE=DIGEST_PIN, RUNNING_VERSION_LABEL="v0.2.0-rc.1",
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("is newer than v0.1.0", result.stderr)
        self.assertEqual((deployment / ".env").read_text(), original)
        self.assertNotIn("pull tunnld", Path(self.env["DOCKER_CALLS"]).read_text())

    def test_digest_pinned_relay_updates_to_a_newer_stable_release(self):
        deployment, _ = self.deployment_to_update(DIGEST_PIN)
        self.mock("curl", "echo https://github.com/Hortlund/tunnl/releases/tag/v0.2.0")
        result = self.install(
            "server", "--update", "--install-dir", str(deployment),
            RUNNING_IMAGE=DIGEST_PIN, RUNNING_VERSION_LABEL="0.1.0",
            EXPECTED_IMAGE="ghcr.io/hortlund/tunnl-server:0.2.0",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Updated tunnld to v0.2.0", result.stdout)

    def test_unlabeled_digest_with_a_tag_requires_an_explicit_version(self):
        digest_ref = DIGEST_PIN.replace("@", ":0.1.0@")
        deployment, original = self.deployment_to_update(digest_ref)
        self.mock("curl", "echo https://github.com/Hortlund/tunnl/releases/tag/v0.1.0")
        args = ("server", "--update", "--install-dir", str(deployment))
        result = self.install(*args, RUNNING_IMAGE=digest_ref)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Specify --version", result.stderr)
        self.assertEqual((deployment / ".env").read_text(), original)
        self.assertNotIn("pull tunnld", Path(self.env["DOCKER_CALLS"]).read_text())

        explicit = self.install(*args, "--version", PIN, RUNNING_IMAGE=digest_ref)
        self.assertEqual(explicit.returncode, 0, explicit.stderr)

    def test_server_update_preserves_settings_edited_during_download(self):
        deployment, original = self.deployment_to_update()
        result = self.install("server", "--update", "--version", PIN, "--install-dir", str(deployment), EDIT_ENV_DURING_PULL="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("deployment settings changed", result.stderr)
        self.assertEqual((deployment / ".env").read_text(), original + "# operator edit\n")
        self.assertNotIn("stop tunnld", Path(self.env["DOCKER_CALLS"]).read_text())

    def test_server_update_rejects_settings_drift_before_stopping(self):
        deployment, original = self.deployment_to_update()
        env_file = deployment / ".env"
        for contents, overrides in (
            (original + "TUNNL_ACME=true\n", {}),
            (original, {"DRIFT_AFTER_PULL": "1"}),
        ):
            with self.subTest(overrides=overrides):
                env_file.write_text(contents)
                result = self.install("server", "--update", "--version", PIN, "--install-dir", str(deployment), **overrides)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("settings do not match the running relay", result.stderr)
                self.assertEqual(env_file.read_text(), contents)
                self.assertFalse((deployment / "backups").exists())
                self.assertNotIn("stop tunnld", Path(self.env["DOCKER_CALLS"]).read_text())

    def test_server_update_respects_permission_changes_before_and_after_stop(self):
        deployment, original = self.deployment_to_update()
        env_file = deployment / ".env"
        for edit in ("CHMOD_DURING_PULL", "CHMOD_DURING_CHECK"):
            with self.subTest(edit=edit):
                env_file.chmod(0o640)
                result = self.install("server", "--update", "--version", PIN, "--install-dir", str(deployment), **{edit: "1"})
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("deployment settings changed", result.stderr)
                self.assertEqual(env_file.read_text(), original)
                self.assertEqual(env_file.stat().st_mode & 0o777, 0o600)
                calls = Path(self.env["DOCKER_CALLS"]).read_text()
                if edit == "CHMOD_DURING_PULL":
                    self.assertNotIn("stop tunnld", calls)
                else:
                    self.assertIn("start tunnld", calls)
                self.assertNotIn(" up -d", calls)

    @unittest.skipUnless(os.geteuid() == 0, "changing file ownership requires root")
    def test_server_update_preserves_changed_env_owner(self):
        deployment, original = self.deployment_to_update()
        result = self.install(
            "server", "--update", "--version", PIN, "--install-dir", str(deployment), CHOWN_DURING_CHECK="1",
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("deployment settings changed", result.stderr)
        self.assertEqual(self.env_metadata(deployment / ".env")[:2], (12347, 12348))
        self.assertEqual((deployment / ".env").read_text(), original)
        self.assertIn("start tunnld", Path(self.env["DOCKER_CALLS"]).read_text())

    def test_server_update_restarts_previous_relay_on_late_env_file_change(self):
        deployment, original = self.deployment_to_update()
        compose = deployment / "docker-compose.yml"
        compose.write_text(compose.read_text().replace("  tunnld:\n", "  tunnld:\n    env_file: runtime.env\n", 1))
        runtime_env = deployment / "runtime.env"
        runtime_env.write_text("TUNNL_DATABASE=/data/tunnl.db\n")

        result = self.install(
            "server", "--update", "--version", PIN, "--install-dir", str(deployment),
            EDIT_RUNTIME_AFTER_VALIDATION="1",
        )

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("deployment settings changed during the update", result.stderr)
        self.assertEqual((deployment / ".env").read_text(), original)
        self.assertEqual(runtime_env.read_text(), "TUNNL_DATABASE=/data/unvalidated.db\n")
        [backup] = (deployment / "backups").iterdir()
        self.assertIn("TUNNL_DATABASE: /data/tunnl.db", (backup / "candidate-compose.yml").read_text())
        calls = Path(self.env["DOCKER_CALLS"]).read_text()
        self.assertIn("start tunnld", calls)
        self.assertNotIn(" up -d", calls)

    def test_candidate_service_env_file_uses_the_prospective_project_env(self):
        deployment, original = self.deployment_to_update()
        compose = deployment / "docker-compose.yml"
        compose.write_text(compose.read_text().replace("  tunnld:\n", "  tunnld:\n    env_file: .env\n", 1))

        result = self.install("server", "--update", "--version", PIN, "--install-dir", str(deployment))

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((deployment / ".env").read_text(), original.replace(PREVIOUS_IMAGE, IMAGE))
        [backup] = (deployment / "backups").iterdir()
        self.assertIn(f"TUNNL_IMAGE: {IMAGE}", (backup / "candidate-compose.yml").read_text())
        self.assertIn("env_file: .env", compose.read_text())

    def test_candidate_env_file_link_to_project_env_uses_the_new_pin(self):
        deployment, original = self.deployment_to_update()
        compose = deployment / "docker-compose.yml"
        compose.write_text(compose.read_text().replace("  tunnld:\n", "  tunnld:\n    env_file: runtime.env\n", 1))
        runtime_env = deployment / "runtime.env"
        runtime_env.symlink_to(".env")

        result = self.install("server", "--update", "--version", PIN, "--install-dir", str(deployment), EXPECT_ALIAS_PIN="1")

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(runtime_env.readlink(), Path(".env"))
        self.assertEqual(runtime_env.read_text(), original.replace(PREVIOUS_IMAGE, IMAGE))
        [backup] = (deployment / "backups").iterdir()
        self.assertIn(f"TUNNL_IMAGE: {IMAGE}", (backup / "candidate-compose.yml").read_text())

    def test_server_update_accepts_a_changed_image_pin_with_matching_settings(self):
        deployment, original = self.deployment_to_update(IMAGE)

        result = self.install("server", "--update", "--version", PIN, "--install-dir", str(deployment))

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((deployment / ".env").read_text(), original)
        [backup] = (deployment / "backups").iterdir()
        self.assertEqual((backup / "rollback.env").read_text(), original.replace(IMAGE, "tunnl-rollback:old-image-id"))
        self.assertEqual((backup / "image").read_text().strip(), PREVIOUS_IMAGE)

    def test_server_update_resolves_rollback_labels_with_the_original_image_pin(self):
        deployment, _ = self.deployment_to_update()

        result = self.install(
            "server", "--update", "--version", PIN, "--install-dir", str(deployment), IMAGE_LABEL="1",
        )

        self.assertEqual(result.returncode, 0, result.stderr)
        [backup] = (deployment / "backups").iterdir()
        self.assertIn(f"org.example.image: {PREVIOUS_IMAGE}", (backup / "rollback-compose.yml").read_text())

    def test_server_update_preserves_dollars_in_label_keys_and_values(self):
        deployment, _ = self.deployment_to_update()

        result = self.install(
            "server", "--update", "--version", PIN, "--install-dir", str(deployment), DOLLAR_LABEL="1",
        )

        self.assertEqual(result.returncode, 0, result.stderr)
        [backup] = (deployment / "backups").iterdir()
        for filename in ("candidate-compose.yml", "rollback-compose.yml"):
            self.assertIn("'org.example.$$key: quoted': $$value", (backup / filename).read_text())

    def test_server_update_skips_hooks_in_both_probes_and_preserves_them_in_snapshots(self):
        deployment, _ = self.deployment_to_update()

        result = self.install(
            "server", "--update", "--version", PIN, "--install-dir", str(deployment), LIFECYCLE_HOOKS="1",
        )

        self.assertEqual(result.returncode, 0, result.stderr)
        [backup] = (deployment / "backups").iterdir()
        for filename in ("candidate-compose.yml", "rollback-compose.yml"):
            snapshot = (backup / filename).read_text()
            self.assertIn("post_start:\n      - command: after-start", snapshot)
            self.assertIn("pre_stop:\n      - command: before-stop", snapshot)

    def test_server_update_keeps_a_profiled_relay_and_other_active_services(self):
        deployment, _ = self.deployment_to_update()

        result = self.install(
            "server", "--update", "--version", PIN, "--install-dir", str(deployment), PROFILED_RELAY="1",
        )

        self.assertEqual(result.returncode, 0, result.stderr)
        [backup] = (deployment / "backups").iterdir()
        for filename in ("candidate-compose.yml", "rollback-compose.yml"):
            snapshot = (backup / filename).read_text()
            self.assertIn("profiles:\n      - relay", snapshot)
            self.assertIn("  sidecar:", snapshot)

    def test_server_update_ignores_a_stopped_oneoff_container(self):
        deployment, _ = self.deployment_to_update()

        result = self.install(
            "server", "--update", "--version", PIN, "--install-dir", str(deployment), ADDITIONAL_CONTAINER="c0ffee00",
        )

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("stop tunnld", Path(self.env["DOCKER_CALLS"]).read_text())

    def test_server_update_rejects_multiple_service_containers(self):
        deployment, original = self.deployment_to_update()

        result = self.install(
            "server", "--update", "--version", PIN, "--install-dir", str(deployment), ADDITIONAL_CONTAINER="eeddccbb",
        )

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("expected exactly one tunnld service container", result.stderr)
        self.assertEqual((deployment / ".env").read_text(), original)
        self.assertNotIn("stop tunnld", Path(self.env["DOCKER_CALLS"]).read_text())

    def test_server_update_rejects_non_singleton_candidate_before_pull(self):
        deployment, original = self.deployment_to_update()
        for option in ("CANDIDATE_SCALE", "CANDIDATE_REPLICAS"):
            for count in ("0", "2"):
                with self.subTest(option=option, count=count):
                    result = self.install(
                        "server", "--update", "--version", PIN, "--install-dir", str(deployment), **{option: count},
                    )
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("exactly one tunnld replica", result.stderr)
                    self.assertEqual((deployment / ".env").read_text(), original)
                    calls = Path(self.env["DOCKER_CALLS"]).read_text()
                    self.assertNotIn("pull tunnld", calls)
                    self.assertNotIn("stop tunnld", calls)

    def test_server_update_requires_healthcheck_and_public_admin_compatibility(self):
        deployment, original = self.deployment_to_update()
        for overrides, message in (
            ({"HEALTHCHECK": "disabled"}, "enabled tunnld health check"),
            ({"HEALTHCHECK": "missing"}, "enabled tunnld health check"),
            ({"ORIGINAL_PUBLIC": "TRUE", "CANDIDATE_PUBLIC": "0"}, "disable HTTPS admin"),
            ({"ORIGINAL_PUBLIC": "1", "CANDIDATE_PUBLIC": "true", "UNSUPPORTED_ADMIN": "1"}, "supports --admin-public"),
        ):
            with self.subTest(overrides=overrides):
                result = self.install("server", "--update", "--version", PIN, "--install-dir", str(deployment), **overrides)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)
                self.assertEqual((deployment / ".env").read_text(), original)
                calls = Path(self.env["DOCKER_CALLS"]).read_text()
                self.assertIn("rm -f ddeeff00", calls)
                self.assertNotIn("stop tunnld", calls)
                self.assertFalse((deployment / "backups").exists())

    def test_server_update_checks_readiness_even_after_compose_success(self):
        deployment, _ = self.deployment_to_update()
        result = self.install("server", "--update", "--version", PIN, "--install-dir", str(deployment), FAIL_READINESS="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("Updated tunnld", result.stdout)
        [backup] = (deployment / "backups").iterdir()
        self.assertIn(str(backup.resolve()), result.stderr)
        self.assertNotIn("start tunnld", Path(self.env["DOCKER_CALLS"]).read_text())

    def test_already_installed_relay_must_pass_readiness(self):
        deployment, original = self.deployment_to_update(IMAGE)
        result = self.install(
            "server", "--update", "--version", PIN, "--install-dir", str(deployment),
            RUNNING_IMAGE=IMAGE, FAIL_READINESS="1",
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("readiness check", result.stderr)
        self.assertEqual((deployment / ".env").read_text(), original)
        self.assertNotIn("stop tunnld", Path(self.env["DOCKER_CALLS"]).read_text())

    def test_server_update_removes_a_failed_probe_that_returned_a_container_id(self):
        deployment, original = self.deployment_to_update()

        result = self.install(
            "server", "--update", "--version", PIN, "--install-dir", str(deployment), FAIL_PROBE="1",
        )

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("could not check the new relay container", result.stderr)
        self.assertEqual((deployment / ".env").read_text(), original)
        self.assertFalse((deployment / "backups").exists())
        calls = Path(self.env["DOCKER_CALLS"]).read_text()
        self.assertIn("rm -f ddeeff00", calls)
        self.assertNotIn("stop tunnld", calls)

    def test_server_update_backs_up_settings_from_compose_env_file(self):
        deployment, _ = self.deployment_to_update()
        compose = deployment / "docker-compose.yml"
        compose.write_text(compose.read_text().replace("  tunnld:\n", "  tunnld:\n    env_file: runtime.env\n", 1))
        (deployment / "runtime.env").write_text("RELAY_NOTE=snapshot-setting\n")

        result = self.install("server", "--update", "--version", PIN, "--install-dir", str(deployment))

        self.assertEqual(result.returncode, 0, result.stderr)
        [backup] = (deployment / "backups").iterdir()
        self.assertIn("env_file: runtime.env", (backup / "docker-compose.yml").read_text())
        snapshot = (backup / "rollback-compose.yml").read_text()
        self.assertIn("RELAY_NOTE: snapshot-setting", snapshot)
        self.assertNotIn("runtime.env", snapshot)
        self.assertEqual((backup / "rollback-compose.yml").stat().st_mode & 0o777, 0o600)

    def test_server_update_rejects_deployment_env_as_label_file(self):
        deployment, original = self.deployment_to_update()
        compose = deployment / "docker-compose.yml"
        template = compose.read_text()
        (deployment / "alias.env").symlink_to(".env")
        for label_file in (".env", "alias.env"):
            with self.subTest(label_file=label_file):
                compose.write_text(template.replace("  tunnld:\n", f"  tunnld:\n    label_file: {label_file}\n", 1))
                result = self.install("server", "--update", "--version", PIN, "--install-dir", str(deployment))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("Use a separate label_file", result.stderr)
                self.assertEqual((deployment / ".env").read_text(), original)
                self.assertNotIn("pull tunnld", Path(self.env["DOCKER_CALLS"]).read_text())
                self.assertNotIn("stop tunnld", Path(self.env["DOCKER_CALLS"]).read_text())

    def test_server_update_freezes_compose_label_file_values(self):
        deployment, _ = self.deployment_to_update()
        compose = deployment / "docker-compose.yml"
        compose.write_text(compose.read_text().replace("  tunnld:\n", "  tunnld:\n    label_file: labels.env\n", 1))
        (deployment / "labels.env").write_text("org.example.relay=saved-label\n")

        result = self.install(
            "server", "--update", "--version", PIN, "--install-dir", str(deployment),
            RUNNING_CONFIG_HASH="startup-with-label-file",
        )

        self.assertEqual(result.returncode, 0, result.stderr)
        [backup] = (deployment / "backups").iterdir()
        self.assertIn("label_file: labels.env", (backup / "docker-compose.yml").read_text())
        for filename in ("candidate-compose.yml", "rollback-compose.yml"):
            snapshot = (backup / filename).read_text()
            self.assertIn("org.example.relay: saved-label", snapshot)
            self.assertNotIn("label_file:", snapshot)
            self.assertNotIn("labels.env", snapshot)

    def test_server_update_rejects_a_rollback_snapshot_missing_running_labels(self):
        deployment, original = self.deployment_to_update()
        compose = deployment / "docker-compose.yml"
        compose.write_text(compose.read_text().replace("  tunnld:\n", "  tunnld:\n    label_file: labels.env\n", 1))
        (deployment / "labels.env").write_text("org.example.relay=saved-label\n")

        result = self.install(
            "server", "--update", "--version", PIN, "--install-dir", str(deployment),
            RUNNING_CONFIG_HASH="startup-with-label-file", OMIT_ROLLBACK_LABEL_AFTER_PULL="1",
        )

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("the saved Compose labels do not match the running relay", result.stderr)
        self.assertEqual((deployment / ".env").read_text(), original)
        self.assertFalse((deployment / "backups").exists())
        calls = Path(self.env["DOCKER_CALLS"]).read_text()
        self.assertIn("pull tunnld", calls)
        self.assertNotIn("stop tunnld", calls)

    def test_server_update_rejects_a_different_data_volume_before_stopping(self):
        deployment, original = self.deployment_to_update()
        result = self.install("server", "--update", "--version", PIN, "--install-dir", str(deployment), CANDIDATE_VOLUME="another-volume")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("would not use the existing writable data volume original-volume", result.stderr)
        self.assertEqual((deployment / ".env").read_text(), original)
        self.assertFalse((deployment / "backups").exists())
        calls = Path(self.env["DOCKER_CALLS"]).read_text()
        self.assertIn("rm ddeeff00", calls)
        self.assertNotIn("stop tunnld", calls)

    def test_server_update_rejects_a_data_volume_subpath_before_stopping(self):
        deployment, original = self.deployment_to_update()
        args = ("server", "--update", "--version", PIN, "--install-dir", str(deployment))
        for mount in ("ORIGINAL_SUBPATH", "CANDIDATE_SUBPATH"):
            with self.subTest(mount=mount):
                result = self.install(*args, **{mount: "instance"})
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("Use the manual update procedure for a volume subpath", result.stderr)
                self.assertEqual((deployment / ".env").read_text(), original)
                self.assertFalse((deployment / "backups").exists())
                self.assertNotIn("stop tunnld", Path(self.env["DOCKER_CALLS"]).read_text())
        self.assertIn("rm -f ddeeff00", Path(self.env["DOCKER_CALLS"]).read_text())

    def test_server_update_rejects_compose_startup_overrides_before_stopping(self):
        deployment, original = self.deployment_to_update()
        compose_path = deployment / "docker-compose.yml"
        compose = compose_path.read_text()
        for override in ('command: ["--database", "/data/custom.db"]', 'entrypoint: ["/custom-start"]'):
            with self.subTest(override=override):
                compose_path.write_text(compose.replace("  tunnld:\n", f"  tunnld:\n    {override}\n", 1))
                result = self.install("server", "--update", "--version", PIN, "--install-dir", str(deployment))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("manual update procedure for Compose startup overrides", result.stderr)
                self.assertEqual((deployment / ".env").read_text(), original)
                self.assertFalse((deployment / "backups").exists())
                calls = Path(self.env["DOCKER_CALLS"]).read_text()
                self.assertNotIn("pull tunnld", calls)
                self.assertNotIn("stop tunnld", calls)

    def test_server_update_rejects_old_compose_before_inspecting_deployment(self):
        deployment, original = self.deployment_to_update()
        result = self.install("server", "--update", "--install-dir", str(deployment), OLD_COMPOSE="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Upgrade the Compose plugin", result.stderr)
        self.assertEqual((deployment / ".env").read_text(), original)
        self.assertNotIn("ps --all", Path(self.env["DOCKER_CALLS"]).read_text())

    def test_server_update_restarts_previous_relay_if_backup_lacks_database(self):
        deployment, original = self.deployment_to_update()
        result = self.install(
            "server", "--update", "--version", PIN, "--install-dir", str(deployment),
            STAGED_DATABASE="missing",
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("existing, non-empty SQLite file", result.stderr)
        self.assertEqual((deployment / ".env").read_text(), original)
        calls = Path(self.env["DOCKER_CALLS"]).read_text()
        self.assertLess(calls.index("stop tunnld"), calls.index("start tunnld"))
        self.assertIn("volume rm staging-volume", calls)
        self.assertNotIn("tunnld --check-config", calls)
        self.assertNotIn(" up -d", calls)

    def test_server_update_rejects_uncovered_database_paths_before_stopping(self):
        deployment, original = self.deployment_to_update()
        cases = (
            ({"ORIGINAL_DATABASE": "/state/relay.db"}, "SQLite database to be inside /data"),
            ({"CANDIDATE_DATABASE": "/state/relay.db"}, "SQLite database to be inside /data"),
            ({"CANDIDATE_DATABASE": "/data/new.db"}, "use the existing SQLite database path"),
            ({"ORIGINAL_NESTED_MOUNT": "/data/sqlite"}, "mounts inside /data"),
            ({"CANDIDATE_NESTED_MOUNT": "/data/sqlite"}, "mounts inside /data"),
            ({"ORIGINAL_STARTUP": "custom"}, "existing relay to use the image command and entrypoint"),
            ({"LIVE_DATABASE": "symlink"}, "symlinked SQLite files"),
            ({"LIVE_DATABASE": "missing"}, "existing, non-empty SQLite file"),
            ({"LIVE_DATABASE": "empty"}, "existing, non-empty SQLite file"),
            ({"LIVE_DATABASE": "directory"}, "existing, non-empty SQLite file"),
        )
        for overrides, message in cases:
            with self.subTest(overrides=overrides):
                result = self.install("server", "--update", "--version", PIN, "--install-dir", str(deployment), **overrides)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)
                self.assertEqual((deployment / ".env").read_text(), original)
                self.assertFalse((deployment / "backups").exists())
                self.assertNotIn("stop tunnld", Path(self.env["DOCKER_CALLS"]).read_text())

    def test_server_update_rejects_uncovered_acme_paths_before_stopping(self):
        deployment, original = self.deployment_to_update()
        cases = (
            ({"ORIGINAL_ACME": "true", "ORIGINAL_ACME_STORAGE": "/certs/acme"}, "ACME storage to be inside /data"),
            ({"CANDIDATE_ACME": "1", "CANDIDATE_ACME_STORAGE": "/certs/acme"}, "ACME storage to be inside /data"),
            ({"ORIGINAL_ACME": "True", "CANDIDATE_ACME": "TRUE", "CANDIDATE_ACME_STORAGE": "/data/new-acme"}, "use the existing ACME storage directory"),
            ({"CANDIDATE_ACME": "true", "SYMLINK_ACME": "1"}, "symlinked SQLite files or ACME storage"),
        )
        for overrides, message in cases:
            with self.subTest(overrides=overrides):
                result = self.install("server", "--update", "--version", PIN, "--install-dir", str(deployment), **overrides)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)
                self.assertEqual((deployment / ".env").read_text(), original)
                self.assertFalse((deployment / "backups").exists())
                self.assertNotIn("stop tunnld", Path(self.env["DOCKER_CALLS"]).read_text())

    def test_server_install_and_update_honor_the_same_lock(self):
        deployment, original = self.deployment_to_update()
        (deployment / ".tunnl-deployment-lock").mkdir()
        for args in ([], ["--update"]):
            result = self.install("server", "--install-dir", str(deployment), *args)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("deployment lock", result.stderr)
        self.assertEqual((deployment / ".env").read_text(), original)
        self.assertFalse(Path(self.env["DOCKER_CALLS"]).exists())

    def test_relay_restarts_on_preflight_failure_and_keeps_old_settings(self):
        deployment, original = self.deployment_to_update()
        result = self.install(
            "server", "--update", "--version", PIN, "--install-dir", str(deployment),
            FAIL_VALIDATION="1", LIFECYCLE_HOOKS="1",
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("failed validation against the backup copy", result.stderr)
        self.assertEqual((deployment / ".env").read_text(), original)
        calls = Path(self.env["DOCKER_CALLS"]).read_text()
        self.assertIn("start tunnld", calls)
        self.assertNotIn(" up -d", calls)

    def test_failed_live_update_preserves_backup_and_reports_recovery_location(self):
        deployment, original = self.deployment_to_update()
        result = self.install("server", "--update", "--version", PIN, "--install-dir", str(deployment), FAIL_STARTUP="1")
        self.assertNotEqual(result.returncode, 0)
        [backup] = (deployment / "backups").iterdir()
        self.assertIn(str(backup.resolve()), result.stderr)
        self.assertEqual((backup / ".env").read_text(), original)
        self.assertTrue((backup / "tunnl-data.tar.gz").is_file())
        self.assertNotIn("start tunnld", Path(self.env["DOCKER_CALLS"]).read_text())

    @unittest.skipUnless(sys.platform.startswith("linux"), "server installer targets Linux")
    def test_incompatible_compose_is_rejected_before_credentials_or_docker(self):
        deployment = self.root / "deployment"
        (self.downloads / "docker-compose.yml").write_text("services: {}\n")

        result = self.install("server", "--version", PIN, "--install-dir", str(deployment))

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("does not support guided server setup", result.stderr)
        self.assertFalse((deployment / ".env").exists())
        self.assertFalse(Path(self.env["DOCKER_CALLS"]).exists())

    @unittest.skipUnless(sys.platform.startswith("linux"), "server installer targets Linux")
    def test_server_retries_same_pin_with_original_credentials(self):
        deployment = self.root / "deployment"
        (self.downloads / "docker-compose.yml").write_bytes(
            (ROOT / "deploy" / "docker-compose.yml").read_bytes()
        )
        self.mock("openssl", 'head -c 32 /dev/urandom | od -An -v -tx1 | tr -d " \\n"')
        args = ("server", "--version", PIN, "--install-dir", str(deployment))

        first = self.install(*args, FAIL_STARTUP="1")
        self.assertNotEqual(first.returncode, 0)
        config = deployment / ".env"
        original = config.read_text()
        self.assertIn(f"TUNNL_IMAGE='{IMAGE}'", original)
        self.assertRegex(original, r"TUNNL_ADMIN_TOKEN='[a-f0-9]{64}'")
        self.assertRegex(original, r"TUNNL_AUTH_TOKENS='[a-f0-9]{64}'")

        (deployment / "compose.yaml").write_text("services: {}\n")
        second = self.install(
            *args,
            FAIL_STARTUP="0",
            TUNNL_IMAGE="unrelated:override",
            TUNNL_ADMIN_PUBLIC="false",
            TUNNL_ADMIN_TOKEN="unrelated-token",
            COMPOSE_FILE=str(deployment / "compose.yaml"),
            COMPOSE_PROJECT_NAME="unrelated-project",
        )
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertEqual(config.read_text(), original)
        self.assertIn(f"run --rm {IMAGE} --admin-public --version", Path(self.env["DOCKER_CALLS"]).read_text())

        different = self.install("server", "--version", "v0.2.0-rc.2", "--install-dir", str(deployment))
        self.assertNotEqual(different.returncode, 0)
        self.assertIn("pinned to a different image", different.stderr)
        self.assertEqual(config.read_text(), original)


if __name__ == "__main__":
    unittest.main()
