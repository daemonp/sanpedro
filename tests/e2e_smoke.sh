#!/usr/bin/env bash
# Repeatable end-to-end smoke test for the seven design-spec checks:
#   1. sanpedro image build (skip with SANPEDRO_SMOKE_SKIP_BUILD=1 if base exists)
#   2. sanpedro init test-a and sanpedro init test-b
#      (SANPEDRO_SMOKE_A / SANPEDRO_SMOKE_B override the names; defaults stay test-a / test-b)
#   3. toolchains and AI/GitHub CLIs inside test-a
#   4. configured RO mount visible and read-only; test-a $HOME isolated from test-b
#   5. opencode serve on distinct authenticated ports
#   6. native Hyprland Chromium window --class=sanpedro-test-a (when Hyprland is up)
#   7. stop removes PIDs/sockets, leaves vm.lock reusable; trap deletes only projects this run created
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SANPEDRO="${REPO_ROOT}/target/release/sanpedro"
SKIP_BUILD="${SANPEDRO_SMOKE_SKIP_BUILD:-0}"
# Spec names. Override only when those projects already exist on this machine.
TEST_A="${SANPEDRO_SMOKE_A:-test-a}"
TEST_B="${SANPEDRO_SMOKE_B:-test-b}"
# Projects this run created. cleanup never stops or removes anything else.
CREATED_PROJECTS=()

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

expand_tilde() {
    local raw="$1"
    if [[ "${raw}" == "~" ]]; then
        printf '%s\n' "${HOME}"
    elif [[ "${raw}" == "~/"* ]]; then
        printf '%s\n' "${HOME}/${raw:2}"
    else
        printf '%s\n' "${raw}"
    fi
}

# Quoted or bare TOML value, ignoring a trailing comment.
value_of() {
    local raw="$1"
    raw="${raw#"${raw%%[![:space:]]*}"}"
    if [[ "${raw}" =~ ^\"([^\"]*)\" ]]; then
        printf '%s\n' "${BASH_REMATCH[1]}"
    elif [[ "${raw}" =~ ^\'([^\']*)\' ]]; then
        printf '%s\n' "${BASH_REMATCH[1]}"
    elif [[ "${raw}" =~ ^([^[:space:]#]+) ]]; then
        printf '%s\n' "${BASH_REMATCH[1]}"
    fi
}

read_project_field() {
    local file="$1" key="$2" line value=""
    while IFS= read -r line || [[ -n "${line}" ]]; do
        [[ "${line}" =~ ^[[:space:]]*${key}[[:space:]]*=[[:space:]]*(.*)$ ]] || continue
        value="$(value_of "${BASH_REMATCH[1]}")"
        break
    done < "${file}"
    [[ -n "${value}" ]] || fail "could not read ${key} from ${file}"
    printf '%s\n' "${value}"
}

# Top-level `key = "value"` (toml pretty-printer and the spec sample).
read_key() {
    local file="$1" key="$2" line
    [[ -f "${file}" ]] || return 1
    while IFS= read -r line || [[ -n "${line}" ]]; do
        [[ "${line}" =~ ^[[:space:]]*${key}[[:space:]]*=[[:space:]]*(.*)$ ]] || continue
        value_of "${BASH_REMATCH[1]}"
        return 0
    done < "${file}"
    return 1
}

config_file() {
    if [[ -n "${XDG_CONFIG_HOME:-}" ]]; then
        printf '%s\n' "${XDG_CONFIG_HOME}/sanpedro/config.toml"
    else
        printf '%s\n' "${HOME}/.config/sanpedro/config.toml"
    fi
}

# Print host<TAB>guest<TAB>ro for each [[mounts]] table. ro defaults to true.
parse_mounts() {
    local file="$1" line host="" guest="" ro="true" in_mount=0
    flush() {
        if [[ "${in_mount}" == "1" && -n "${guest}" ]]; then
            printf '%s\t%s\t%s\n' "${host}" "${guest}" "${ro}"
        fi
    }
    [[ -f "${file}" ]] || return 0
    while IFS= read -r line || [[ -n "${line}" ]]; do
        [[ "${line}" =~ ^[[:space:]]*# ]] && continue
        if [[ "${line}" =~ ^\[\[mounts\]\] ]]; then
            flush
            in_mount=1
            host=""
            guest=""
            ro="true"
            continue
        fi
        if [[ "${line}" =~ ^\[ ]]; then
            flush
            in_mount=0
            continue
        fi
        [[ "${in_mount}" == "1" ]] || continue
        if [[ "${line}" =~ ^[[:space:]]*host[[:space:]]*=[[:space:]]*(.*)$ ]]; then
            host="$(value_of "${BASH_REMATCH[1]}")"
        elif [[ "${line}" =~ ^[[:space:]]*guest[[:space:]]*=[[:space:]]*(.*)$ ]]; then
            guest="$(value_of "${BASH_REMATCH[1]}")"
        elif [[ "${line}" =~ ^[[:space:]]*ro[[:space:]]*=[[:space:]]*(.*)$ ]]; then
            ro="$(value_of "${BASH_REMATCH[1]}")"
            ro="${ro,,}"
        fi
    done < "${file}"
    flush
}

# Prefer ~/.agents/skills when configured; otherwise the first ro = true mount.
select_ro_mount() {
    local host guest ro host_exp skills="" first_ro=""
    while IFS=$'\t' read -r host guest ro; do
        [[ -n "${guest}" ]] || continue
        host_exp="$(expand_tilde "${host}")"
        if [[ "${host}" == "~/.agents/skills" || "${host_exp}" == "${HOME}/.agents/skills" || "${guest}" == "/home/sanpedro/.agents/skills" ]]; then
            skills="${host}"$'\t'"${guest}"$'\t'"${ro}"
        fi
        if [[ "${ro}" == "true" && -z "${first_ro}" ]]; then
            first_ro="${host}"$'\t'"${guest}"$'\t'"${ro}"
        fi
    done
    if [[ -n "${skills}" ]]; then
        printf '%s\n' "${skills}"
    elif [[ -n "${first_ro}" ]]; then
        printf '%s\n' "${first_ro}"
    else
        return 1
    fi
}

ensure_config() {
    CONFIG_FILE="$(config_file)"
    if [[ ! -f "${CONFIG_FILE}" ]]; then
        mkdir -p "$(dirname "${CONFIG_FILE}")"
        cat > "${CONFIG_FILE}" <<'EOF'
[[mounts]]
host = "~/.agents/skills"
guest = "/home/sanpedro/.agents/skills"
ro = true
EOF
        echo "  wrote default RO skills mount to ${CONFIG_FILE}"
    else
        echo "  using existing config ${CONFIG_FILE}"
    fi
    resolve_data_dir
}

# Read data_dir without creating config or touching projects.
resolve_data_dir() {
    CONFIG_FILE="$(config_file)"
    if [[ -f "${CONFIG_FILE}" ]] && data_dir_raw="$(read_key "${CONFIG_FILE}" data_dir)"; then
        DATA_DIR="$(expand_tilde "${data_dir_raw}")"
    else
        DATA_DIR="${HOME}/.local/share/sanpedro"
    fi
}

# test -e follows symlinks and misses a dangling link; test -L catches that too.
project_path_taken() {
    local path="${DATA_DIR}/projects/$1"
    test -e "${path}" || test -L "${path}"
}

# Fail before init/stop/rm if a target path is already present.
refuse_existing_projects() {
    local name found=0
    local -a names=("${TEST_A}")
    if [[ "${TEST_B}" != "${TEST_A}" ]]; then
        names+=("${TEST_B}")
    fi
    for name in "${names[@]}"; do
        if project_path_taken "${name}"; then
            echo "FAIL: project '${name}' already exists at ${DATA_DIR}/projects/${name}" >&2
            found=1
        fi
    done
    if [[ "${found}" == "1" ]]; then
        fail "refusing to modify existing projects; remove them or rerun with SANPEDRO_SMOKE_A and SANPEDRO_SMOKE_B set to unused names (defaults: test-a and test-b)"
    fi
}

cleanup() {
    local name
    # Only names appended after the pre-existence check, immediately before init.
    # Never stop or rm a project this run did not create.
    if [[ ! -x "${SANPEDRO}" ]] || ((${#CREATED_PROJECTS[@]} == 0)); then
        return 0
    fi
    for name in "${CREATED_PROJECTS[@]}"; do
        "${SANPEDRO}" "${name}" stop --force >/dev/null 2>&1 || true
        "${SANPEDRO}" "${name}" rm --yes >/dev/null 2>&1 || true
    done
}

echo "=== 0. Build sanpedro release binary ==="
# Resolve the store and refuse taken names before compiling, writing config,
# building an image, or calling stop/rm/init.
[[ -n "${TEST_A}" && -n "${TEST_B}" ]] || fail "SANPEDRO_SMOKE_A and SANPEDRO_SMOKE_B must be non-empty"
[[ "${TEST_A}" != "${TEST_B}" ]] || fail "SANPEDRO_SMOKE_A and SANPEDRO_SMOKE_B must name two different projects"
resolve_data_dir
refuse_existing_projects
cargo build --manifest-path "${REPO_ROOT}/Cargo.toml" --release -p sanpedro
[[ -x "${SANPEDRO}" ]] || fail "release binary missing at ${SANPEDRO}"
trap cleanup EXIT

ensure_config
BASE_ROOTFS="${DATA_DIR}/rootfs/base"

if [[ "${SKIP_BUILD}" == "1" ]]; then
    echo "=== 1. sanpedro image build (skipped: SANPEDRO_SMOKE_SKIP_BUILD=1) ==="
    [[ -f "${BASE_ROOTFS}/init.sanpedro" ]] || fail "base rootfs ${BASE_ROOTFS} has no init.sanpedro; unset SANPEDRO_SMOKE_SKIP_BUILD to build it"
    echo "  base rootfs present: ${BASE_ROOTFS}"
else
    echo "=== 1. sanpedro image build ==="
    "${SANPEDRO}" image build
    [[ -f "${BASE_ROOTFS}/init.sanpedro" ]] || fail "image build did not produce ${BASE_ROOTFS}/init.sanpedro"
fi

echo "=== 2. sanpedro init ${TEST_A} and ${TEST_B} ==="
# Re-check each name immediately before recording it. A project that appears
# during the image build, or between the two inits, is not appended and is
# never stopped or removed.
for project in "${TEST_A}" "${TEST_B}"; do
    if project_path_taken "${project}"; then
        echo "FAIL: project '${project}' already exists at ${DATA_DIR}/projects/${project}" >&2
        fail "refusing to modify existing projects; remove them or rerun with SANPEDRO_SMOKE_A and SANPEDRO_SMOKE_B set to unused names (defaults: test-a and test-b)"
    fi
    CREATED_PROJECTS+=("${project}")
    "${SANPEDRO}" init "${project}"
done

echo "=== 3. Verify toolchains and AI/GitHub CLIs inside ${TEST_A} ==="
for cmd in \
    "python --version" \
    "rustc --version" \
    "llvm-config --version" \
    "gh --version" \
    "opencode --version" \
    "claude --version" \
    "agy --version" \
    "uv --version" \
    "cargo --version" \
    "rustfmt --version" \
    "cargo clippy --version" \
    "rust-analyzer --version" \
    "clang --version"; do
    echo "  checking: ${cmd}"
    "${SANPEDRO}" "${TEST_A}" exec -- /bin/bash -lc "${cmd}"
done

echo "=== 4. Verify RO mount and home isolation between ${TEST_A} and ${TEST_B} ==="
mount_line="$(parse_mounts "${CONFIG_FILE}" | select_ro_mount)" || fail "no ~/.agents/skills mount and no ro = true [[mounts]] in ${CONFIG_FILE}"
IFS=$'\t' read -r mount_host mount_guest mount_ro <<< "${mount_line}"
[[ "${mount_ro}" == "true" ]] || fail "mount ${mount_host} -> ${mount_guest} is not read-only (ro = ${mount_ro})"
mount_host_path="$(expand_tilde "${mount_host}")"
[[ -e "${mount_host_path}" ]] || fail "RO mount host path does not exist: ${mount_host_path}"
guest_q="$(printf '%q' "${mount_guest}")"
echo "  checking RO mount host=${mount_host_path} guest=${mount_guest}"
if [[ -d "${mount_host_path}" ]]; then
    "${SANPEDRO}" "${TEST_A}" exec -- /bin/bash -lc "test -d ${guest_q}"
    if "${SANPEDRO}" "${TEST_A}" exec -- /bin/bash -lc "touch ${guest_q}/.sanpedro-ro-probe" 2>/dev/null; then
        rm -f "${mount_host_path}/.sanpedro-ro-probe" || true
        fail "${mount_guest} was writable inside ${TEST_A}"
    fi
elif [[ -f "${mount_host_path}" ]]; then
    "${SANPEDRO}" "${TEST_A}" exec -- /bin/bash -lc "test -f ${guest_q}"
    if "${SANPEDRO}" "${TEST_A}" exec -- /bin/bash -lc "echo sanpedro-ro-probe >> ${guest_q}" 2>/dev/null; then
        fail "${mount_guest} was writable inside ${TEST_A}"
    fi
else
    fail "RO mount host path is neither a file nor a directory: ${mount_host_path}"
fi

"${SANPEDRO}" "${TEST_A}" exec -- /bin/bash -lc 'echo secret-a > "$HOME/.isolation-probe"'
"${SANPEDRO}" "${TEST_A}" exec -- /bin/bash -lc 'grep -qx secret-a "$HOME/.isolation-probe"'
"${SANPEDRO}" "${TEST_B}" exec -- /bin/bash -lc 'true'
if "${SANPEDRO}" "${TEST_B}" exec -- /bin/bash -lc 'test -e "$HOME/.isolation-probe"' 2>/dev/null; then
    fail "${TEST_A} home marker leaked into ${TEST_B}"
fi
echo "  ${TEST_A} home marker is not visible in ${TEST_B}"

echo "=== 5. Verify headless opencode serve on distinct authenticated ports ==="
command -v curl >/dev/null 2>&1 || fail "curl is required to probe opencode"
"${SANPEDRO}" "${TEST_A}" opencode start
"${SANPEDRO}" "${TEST_B}" opencode start

PROJ_A="${DATA_DIR}/projects/${TEST_A}/project.toml"
PROJ_B="${DATA_DIR}/projects/${TEST_B}/project.toml"
PORT_A="$(read_project_field "${PROJ_A}" port)"
PORT_B="$(read_project_field "${PROJ_B}" port)"
PW_A="$(read_project_field "${PROJ_A}" password)"
PW_B="$(read_project_field "${PROJ_B}" password)"
[[ "${PORT_A}" != "${PORT_B}" ]] || fail "ports collided (${PORT_A})"

# Authenticated 2xx/3xx on /api/info or /. Unauthenticated must be an auth
# error (401 or 403): 000 is a connection failure, and 2xx/3xx was accepted.
wait_for_opencode() {
    local name="$1" port="$2" password="$3"
    local _ path code unauth_code
    for _ in $(seq 1 60); do
        for path in /api/info /; do
            code="$(printf 'user = "opencode:%s"\n' "${password}" | curl -s -o /dev/null -w '%{http_code}' --max-time 2 -K - "http://127.0.0.1:${port}${path}" || true)"
            if [[ "${code}" =~ ^[23] ]]; then
                unauth_code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 "http://127.0.0.1:${port}${path}" || true)"
                if [[ "${unauth_code}" == "000" ]]; then
                    fail "${name} opencode on port ${port}${path} unauthenticated probe did not connect (HTTP 000); expected 401 or 403"
                fi
                if [[ "${unauth_code}" =~ ^[23] ]]; then
                    fail "${name} opencode on port ${port}${path} accepted an unauthenticated request (HTTP ${unauth_code})"
                fi
                if [[ ! "${unauth_code}" =~ ^40[13]$ ]]; then
                    fail "${name} opencode on port ${port}${path} unauthenticated probe returned HTTP ${unauth_code}; expected 401 or 403"
                fi
                echo "  opencode ${name} HTTP ${code} on port ${port}${path} (unauthenticated ${unauth_code})"
                return 0
            fi
        done
        sleep 0.5
    done
    fail "${name} opencode did not respond on authenticated port ${port} (last HTTP ${code:-000})"
}

wait_for_opencode "${TEST_A}" "${PORT_A}" "${PW_A}"
wait_for_opencode "${TEST_B}" "${PORT_B}" "${PW_B}"

echo "=== 6. Verify native Hyprland Chromium window with --class=sanpedro-${TEST_A} ==="
WINDOW_CLASS="$(read_project_field "${PROJ_A}" class 2>/dev/null || true)"
WINDOW_CLASS="${WINDOW_CLASS:-sanpedro-${TEST_A}}"
if [[ -n "${HYPRLAND_INSTANCE_SIGNATURE:-}" ]] && command -v hyprctl >/dev/null 2>&1; then
    command -v jq >/dev/null 2>&1 || fail "jq is required to inspect hyprctl clients"
    "${SANPEDRO}" "${TEST_A}" chrome https://example.com
    FOUND_WINDOW=0
    for _ in $(seq 1 20); do
        if hyprctl clients -j | jq -e --arg class "${WINDOW_CLASS}" '.[] | select(.class == $class or .initialClass == $class)' >/dev/null 2>&1; then
            FOUND_WINDOW=1
            break
        fi
        sleep 0.5
    done
    [[ "${FOUND_WINDOW}" == "1" ]] || fail "Hyprland window ${WINDOW_CLASS} not found"
    echo "  found Hyprland window class ${WINDOW_CLASS}"
else
    echo "  skipping Hyprland window check (HYPRLAND_INSTANCE_SIGNATURE or hyprctl unavailable)"
fi

echo "=== 7. Verify clean stop and socket/PID/lockfile cleanup ==="
command -v flock >/dev/null 2>&1 || fail "flock is required to prove vm.lock is reusable"
"${SANPEDRO}" "${TEST_A}" stop
"${SANPEDRO}" "${TEST_B}" stop
for project in "${TEST_A}" "${TEST_B}"; do
    run_dir="${DATA_DIR}/projects/${project}/run"
    [[ ! -e "${run_dir}/agent.sock" ]] || fail "stale agent.sock in ${project}"
    [[ ! -e "${run_dir}/waypipe.sock" ]] || fail "stale waypipe.sock in ${project}"
    [[ ! -e "${run_dir}/fido.sock" ]] || fail "stale fido.sock in ${project}"
    [[ ! -e "${run_dir}/passt.sock" ]] || fail "stale passt.sock in ${project}"
    [[ ! -e "${run_dir}/vm.pid" ]] || fail "stale vm.pid in ${project}"
    [[ -f "${run_dir}/vm.lock" ]] || fail "vm.lock missing in ${project}; flock must keep the same inode"
    flock -n "${run_dir}/vm.lock" true || fail "vm.lock in ${project} is not reusable"
    [[ -f "${run_dir}/vm.lock" ]] || fail "vm.lock in ${project} disappeared after re-acquire"
    echo "  ${project}: sockets and vm.pid gone; vm.lock reusable"
done

echo "=== ALL SANPEDRO E2E SMOKE CHECKS PASSED ==="
