"""Read-only Docker container hardening posture checks."""

from __future__ import annotations

import json
from typing import Any

from auditor._exec import run_readonly_command
from auditor.models import CheckResult

ALLOWED_RESTART_POLICIES = {"unless-stopped", "always", "on-failure"}

SENSITIVE_MOUNT_PREFIXES = (
    "/var/run/docker.sock",
    "/run/docker.sock",
    "/etc",
    "/root",
    "/proc",
    "/sys",
    "/boot",
)


def _normalize_inspect_container(raw: dict[str, Any]) -> dict[str, Any]:
    host_cfg = raw.get("HostConfig") or {}
    cfg = raw.get("Config") or {}
    restart_cfg = host_cfg.get("RestartPolicy") or {}
    mounts = []
    for m in raw.get("Mounts") or []:
        mounts.append(
            {
                "source": m.get("Source", ""),
                "destination": m.get("Destination", ""),
                "rw": bool(m.get("RW", True)),
                "type": m.get("Type", ""),
            }
        )
    env_map: dict[str, str] = {}
    for entry in cfg.get("Env") or []:
        if "=" in entry:
            key, val = entry.split("=", 1)
            env_map[key] = val

    return {
        "name": str(raw.get("Name", "")).lstrip("/"),
        "image": cfg.get("Image", ""),
        "security_opt": list(host_cfg.get("SecurityOpt") or []),
        "restart_policy": str(restart_cfg.get("Name", "")),
        "readonly_rootfs": bool(host_cfg.get("ReadonlyRootfs", False)),
        "privileged": bool(host_cfg.get("Privileged", False)),
        "user": str(cfg.get("User", "")),
        "mounts": mounts,
        "env": env_map,
    }


def collect_docker_snapshot() -> dict[str, Any]:
    """Collect running container hardening attributes via read-only docker inspect."""
    ps_res = run_readonly_command(["docker", "ps", "-q"])
    if not ps_res.ok:
        return {"_unavailable": ps_res.error or "docker CLI unavailable"}

    ids = [line.strip() for line in ps_res.stdout.splitlines() if line.strip()]
    if not ids:
        return {"containers": []}

    insp_res = run_readonly_command(["docker", "inspect", *ids])
    if not insp_res.ok:
        return {"_unavailable": insp_res.error or "docker inspect failed"}

    try:
        raw_list = json.loads(insp_res.stdout)
    except json.JSONDecodeError as exc:
        return {"_unavailable": f"Failed to parse docker inspect output: {exc}"}

    return {"containers": [_normalize_inspect_container(item) for item in raw_list]}


def _has_no_new_privileges(security_opt: list[str] | None) -> bool:
    for opt in security_opt or []:
        normalized = str(opt).strip().lower()
        if normalized in {"no-new-privileges", "no-new-privileges:true", "no-new-privileges=true"}:
            return True
    return False


def _is_sensitive_rw_mount(mount: dict[str, Any]) -> bool:
    if not mount.get("rw", True):
        return False
    source = str(mount.get("source", "")).rstrip("/") or "/"
    if source == "/":
        return True
    for prefix in SENSITIVE_MOUNT_PREFIXES:
        if source == prefix or source.startswith(f"{prefix}/"):
            return True
    return False


def evaluate_docker_posture(docker_data: dict[str, Any] | list[dict[str, Any]] | None) -> list[CheckResult]:
    """Evaluate Docker container posture for no-new-privileges, restart policies, and mounts."""
    if isinstance(docker_data, list):
        containers = docker_data
    elif isinstance(docker_data, dict):
        if docker_data.get("_unavailable"):
            return [
                CheckResult(
                    check_id="DOCKER-000",
                    category="docker",
                    title="Docker inspection availability",
                    status="SKIP",
                    severity="INFO",
                    summary=f"Docker checks skipped: {docker_data['_unavailable']}.",
                    remediation="Ensure Docker is running and accessible read-only, or pass an offline snapshot.",
                )
            ]
        containers = docker_data.get("containers", []) or []
    else:
        return [
            CheckResult(
                check_id="DOCKER-000",
                category="docker",
                title="Docker inspection availability",
                status="SKIP",
                severity="INFO",
                summary="Docker checks skipped: no snapshot data provided.",
            )
        ]

    if not containers:
        return [
            CheckResult(
                check_id="DOCKER-000",
                category="docker",
                title="Docker running containers",
                status="PASS",
                severity="INFO",
                summary="No running Docker containers detected.",
                evidence={"container_count": 0},
            )
        ]

    results: list[CheckResult] = []
    missing_nnp: list[str] = []
    weak_restart: list[dict[str, str]] = []
    writable_rootfs: list[str] = []
    sensitive_rw_mounts: list[dict[str, Any]] = []
    privileged_containers: list[str] = []
    root_user_containers: list[str] = []

    for c in containers:
        name = str(c.get("name", "unknown"))
        if not _has_no_new_privileges(c.get("security_opt")):
            missing_nnp.append(name)

        policy = str(c.get("restart_policy", "")).strip().lower()
        if policy not in ALLOWED_RESTART_POLICIES:
            weak_restart.append({"container": name, "policy": policy or "none"})

        if not bool(c.get("readonly_rootfs", False)):
            writable_rootfs.append(name)

        for mount in c.get("mounts") or []:
            if _is_sensitive_rw_mount(mount):
                sensitive_rw_mounts.append(
                    {
                        "container": name,
                        "source": str(mount.get("source", "")),
                        "destination": str(mount.get("destination", "")),
                        "rw": True,
                    }
                )

        if bool(c.get("privileged", False)):
            privileged_containers.append(name)

        user = str(c.get("user", "")).strip().lower()
        if user in {"", "0", "root", "0:0"}:
            root_user_containers.append(name)

    if missing_nnp:
        results.append(
            CheckResult(
                check_id="DOCKER-001",
                category="docker",
                title="Enforce no-new-privileges",
                status="FAIL",
                severity="HIGH",
                summary=f"{len(missing_nnp)}/{len(containers)} container(s) missing no-new-privileges: {', '.join(missing_nnp)}.",
                evidence={"missing_no_new_privileges": missing_nnp, "total": len(containers)},
                remediation="Add 'security_opt: [no-new-privileges:true]' to container definitions.",
            )
        )
    else:
        results.append(
            CheckResult(
                check_id="DOCKER-001",
                category="docker",
                title="Enforce no-new-privileges",
                status="PASS",
                severity="HIGH",
                summary=f"All {len(containers)} container(s) set no-new-privileges.",
                evidence={"total": len(containers)},
            )
        )

    if weak_restart:
        summary_items = ", ".join(f"{item['container']}={item['policy']}" for item in weak_restart)
        results.append(
            CheckResult(
                check_id="DOCKER-002",
                category="docker",
                title="Configure container restart policies",
                status="WARN",
                severity="MEDIUM",
                summary=f"{len(weak_restart)} container(s) lack explicit restart policy: {summary_items}.",
                evidence={"weak_restart_policies": weak_restart, "total": len(containers)},
                remediation="Set restart policy to 'unless-stopped' (or 'on-failure' for finite jobs).",
            )
        )
    else:
        results.append(
            CheckResult(
                check_id="DOCKER-002",
                category="docker",
                title="Configure container restart policies",
                status="PASS",
                severity="MEDIUM",
                summary=f"All {len(containers)} container(s) define resilient restart policies.",
                evidence={"total": len(containers)},
            )
        )

    if sensitive_rw_mounts:
        results.append(
            CheckResult(
                check_id="DOCKER-003",
                category="docker",
                title="Read-only rootfs and safe bind mounts",
                status="FAIL",
                severity="CRITICAL",
                summary=(
                    f"{len(sensitive_rw_mounts)} writable sensitive mount(s) detected; "
                    f"{len(writable_rootfs)} container(s) have writable rootfs."
                ),
                evidence={
                    "sensitive_rw_mounts": sensitive_rw_mounts,
                    "writable_rootfs": writable_rootfs,
                },
                remediation="Mount host paths read-only (:ro), avoid mounting docker.sock writable, and enable read_only: true.",
            )
        )
    elif writable_rootfs:
        results.append(
            CheckResult(
                check_id="DOCKER-003",
                category="docker",
                title="Read-only rootfs and safe bind mounts",
                status="WARN",
                severity="MEDIUM",
                summary=f"{len(writable_rootfs)}/{len(containers)} container(s) have writable rootfs: {', '.join(writable_rootfs)}.",
                evidence={"writable_rootfs": writable_rootfs, "sensitive_rw_mounts": []},
                remediation="Enable 'read_only: true' and use tmpfs or scoped volumes for writable paths.",
            )
        )
    else:
        results.append(
            CheckResult(
                check_id="DOCKER-003",
                category="docker",
                title="Read-only rootfs and safe bind mounts",
                status="PASS",
                severity="MEDIUM",
                summary=f"All {len(containers)} container(s) use read-only rootfs with no sensitive writable mounts.",
                evidence={"total": len(containers)},
            )
        )

    if privileged_containers:
        results.append(
            CheckResult(
                check_id="DOCKER-004",
                category="docker",
                title="Avoid privileged and root containers",
                status="FAIL",
                severity="CRITICAL",
                summary=f"Privileged container(s) running: {', '.join(privileged_containers)}.",
                evidence={
                    "privileged": privileged_containers,
                    "root_user": root_user_containers,
                },
                remediation="Remove 'privileged: true', drop unnecessary capabilities, and run as a non-root UID.",
            )
        )
    elif root_user_containers:
        results.append(
            CheckResult(
                check_id="DOCKER-004",
                category="docker",
                title="Avoid privileged and root containers",
                status="WARN",
                severity="MEDIUM",
                summary=f"{len(root_user_containers)} container(s) run as root: {', '.join(root_user_containers)}.",
                evidence={"privileged": [], "root_user": root_user_containers},
                remediation="Configure a dedicated non-root USER in container images or runtime config.",
            )
        )
    else:
        results.append(
            CheckResult(
                check_id="DOCKER-004",
                category="docker",
                title="Avoid privileged and root containers",
                status="PASS",
                severity="HIGH",
                summary=f"All {len(containers)} container(s) are unprivileged and run as non-root.",
                evidence={"total": len(containers)},
            )
        )

    return results


def run_checks(snapshot: dict[str, Any] | None = None) -> list[CheckResult]:
    """Run Docker hardening checks from a snapshot or live host inspection."""
    data = snapshot.get("docker") if snapshot is not None else collect_docker_snapshot()
    return evaluate_docker_posture(data)
