#!/usr/bin/env python3
"""Collect representative, sanitized pod log samples with explicit collection status."""

import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import uuid

from network_isolation import now

LEVELS = {
    "TRACE": "TRACE", "DEBUG": "DEBUG", "INFO": "INFO", "NOTICE": "INFO",
    "WARN": "WARN", "WARNING": "WARN", "ERROR": "ERROR", "ERR": "ERROR",
    "SEVERE": "ERROR", "FATAL": "FATAL", "CRITICAL": "FATAL", "PANIC": "FATAL",
}
LEVEL_RE = re.compile(
    r"(?:\blevel[=:\"' ]+|[\[(<:]|\s|^)(" + "|".join(LEVELS) + r")(?:[\])>:\s\"',]|$)", re.IGNORECASE)
TIMESTAMP_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}T[\d:.]+(?:Z|[+-]\d{2}:\d{2}))\s?(.*)$")
STARTUP_RE = re.compile(r"\b(starting|started|startup|listening on|server running|ready to accept)\b", re.IGNORECASE)
SHUTDOWN_RE = re.compile(r"\b(shutting down|shutdown|stopping|stopped|terminating|sigterm|graceful)\b", re.IGNORECASE)
STACK_START_RE = re.compile(
    r"(Traceback \(most recent call last\)|^\s*Exception in thread|^\s*panic:|goroutine \d+ \[|"
    r"\b[\w.$]+(?:Exception|Error)\b.*:|^\s+at [\w.$<>]+\()")
STACK_CONT_RE = re.compile(r"^(\s+(at |File |\.\.\. )|\s*Caused by:|\s+\S+\.go:\d+|\s+\S+\(\))")
SECRET_PATTERNS = (
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)", re.DOTALL),
     "[REDACTED]"),
    (re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]+"), "Bearer [REDACTED]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*"), "[REDACTED]"),
    (re.compile(r"(?i)\b((?:[\w.-]*(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|"
                r"access[_-]?key|private[_-]?key|credential|authorization)[\w.-]*)[\"']?\s*[=:]\s*)"
                r"(?:\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|\S+)"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(://[^/\s:@]+:)[^@\s/]+@"), r"\1[REDACTED]@"),
    (re.compile(r"\b(?:sha256~|ghp_|gho_|xox[bap]-|AKIA)[A-Za-z0-9_-]{8,}"), "[REDACTED]"),
    (re.compile(r"\b(?:sk-[A-Za-z0-9_-]{20,}|sk-ant-[A-Za-z0-9_-]{20,}|"
                r"AIza[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
                r"glpat-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|"
                r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{20,}|"
                r"(?:AKIA|ASIA)[A-Z0-9]{16})\b"), "[REDACTED]"),
)
MAX_EVENTS = 5
MAX_STACK_LINES = 15


def redact(text):
    for pattern, replacement in SECRET_PATTERNS:
        text = pattern.sub(replacement, text)
    return text


def safe_name(value):
    return re.sub(r"[^A-Za-z0-9._-]", "_", value) or "_"


def run_oc(arguments):
    result = subprocess.run(["oc", *arguments], capture_output=True, text=True, check=False)
    return result.returncode, result.stdout, result.stderr.strip()


def failure_reason(stderr):
    text = stderr.lower()
    if re.search(r"\b(forbidden|unauthorized)\b", text):
        return "failed", "forbidden_or_unauthorized"
    if "not found" in text or "expired" in text or "gone" in text:
        return "expired", "logs_unavailable_or_pod_removed"
    if "waiting to start" in text or "is not available" in text or "containercreating" in text:
        return "not_enabled", "container_not_started"
    if "timeout" in text or "timed out" in text:
        return "failed", "timeout"
    return "failed", "oc_logs_error"


def workload_of(pod):
    metadata = pod.get("metadata", {})
    owners = metadata.get("ownerReferences") or []
    owner = next((o for o in owners if o.get("controller")), owners[0] if owners else None)
    if not owner:
        return {"kind": "Pod", "name": metadata.get("name")}
    name, kind = owner.get("name", ""), owner.get("kind", "")
    if kind == "ReplicaSet":
        name, kind = re.sub(r"-[a-z0-9]{6,10}$", "", name), "Deployment"
    elif kind == "ReplicationController":
        name, kind = re.sub(r"-\d+$", "", name), "DeploymentConfig"
    elif kind == "Job":
        name = re.sub(r"-\d{6,}$", "", name)
    return {"kind": kind, "name": name}


def container_state(pod, name, init=False):
    key = "initContainerStatuses" if init else "containerStatuses"
    for status in pod.get("status", {}).get(key) or []:
        if status.get("name") == name:
            return status
    return {}


def analyze(text, tail_lines):
    levels, startup, shutdown, stacks = {}, [], [], []
    first_ts = last_ts = None
    lines = text.splitlines()
    stack = None
    for raw in lines:
        match = TIMESTAMP_RE.match(raw)
        timestamp, body = (match.group(1), match.group(2)) if match else (None, raw)
        if timestamp:
            first_ts = first_ts or timestamp
            last_ts = timestamp
        if stack is not None:
            if STACK_CONT_RE.match(body) and len(stack) < MAX_STACK_LINES:
                stack.append(body)
                continue
            if len(stack) > 1 or STACK_START_RE.search(stack[0]):
                stacks.append(stack)
            stack = None
        level_match = LEVEL_RE.search(body)
        level = LEVELS[level_match.group(1).upper()] if level_match else "UNKNOWN"
        levels[level] = levels.get(level, 0) + 1
        if len(stacks) < MAX_EVENTS and (
                level in ("ERROR", "FATAL") or STACK_START_RE.search(body)):
            stack = [body]
            continue
        if STARTUP_RE.search(body) and len(startup) < MAX_EVENTS:
            startup.append({"timestamp": timestamp, "message": body[:300]})
        elif SHUTDOWN_RE.search(body) and len(shutdown) < MAX_EVENTS:
            shutdown.append({"timestamp": timestamp, "message": body[:300]})
    if stack is not None and (len(stack) > 1 or STACK_START_RE.search(stack[0])):
        stacks.append(stack)
    return {
        "line_count": len(lines),
        "truncated": len(lines) >= tail_lines,
        "first_timestamp": first_ts,
        "last_timestamp": last_ts,
        "levels": dict(sorted(levels.items())),
        "startup_events": startup,
        "shutdown_events": shutdown,
        "stack_traces": stacks[:MAX_EVENTS],
    }


def collect_container(namespace, pod, container, tail_lines, previous, out_file):
    arguments = ["logs", pod, "-n", namespace, "-c", container, "--timestamps", f"--tail={tail_lines}"]
    if previous:
        arguments.append("--previous")
    code, stdout, stderr = run_oc(arguments)
    entry = {"container": container, "previous": previous}
    if code:
        status, reason = failure_reason(stderr)
        return {**entry, "status": status, "reason": reason}
    text = redact(stdout)
    if not text.strip():
        return {**entry, "status": "empty", "reason": "no_log_output"}
    out_file.parent.mkdir(parents=True, exist_ok=True)
    out_file.write_text(text, encoding="utf-8")
    return {**entry, "status": "collected", "reason": None, "artifact": str(out_file),
            **analyze(text, tail_lines)}


def collect_pod(namespace, pod, ns_dir, tail_lines):
    metadata = pod.get("metadata", {})
    name = metadata["name"]
    labels = metadata.get("labels") or {}
    app = safe_name(labels.get("app") or labels.get("app.kubernetes.io/name") or labels.get("name") or "__no_app__")
    base = ns_dir / "apps" / app / "pod-logs" / safe_name(name)
    containers = []
    specs = [(c["name"], True) for c in pod.get("spec", {}).get("initContainers") or []]
    specs += [(c["name"], False) for c in pod.get("spec", {}).get("containers") or []]
    for container, init in specs:
        state = container_state(pod, container, init=init)
        started = state.get("state", {})
        if "waiting" in started and not state.get("lastState", {}).get("terminated"):
            containers.append({"container": container, "previous": False, "status": "not_enabled",
                               "reason": f"container_waiting:{started['waiting'].get('reason', 'unknown')}"})
            continue
        containers.append(collect_container(
            namespace, name, container, tail_lines, False, base / f"{safe_name(container)}.log"))
        if state.get("restartCount"):
            containers.append(collect_container(
                namespace, name, container, tail_lines, True, base / f"{safe_name(container)}.previous.log"))
    return {
        "namespace": namespace, "pod": name, "phase": pod.get("status", {}).get("phase"),
        "app": app, "workload": workload_of(pod), "containers": containers,
    }


def summarize(pods):
    counts = {}
    for pod in pods:
        for container in pod["containers"]:
            counts[container["status"]] = counts.get(container["status"], 0) + 1
    return {
        "containers": counts,
        "truncated_containers": sum(1 for p in pods for c in p["containers"] if c.get("truncated")),
        "failures": [
            {"pod": p["pod"], "container": c["container"], "reason": c["reason"]}
            for p in pods for c in p["containers"] if c["status"] == "failed"
        ],
        "expired": [
            {"pod": p["pod"], "container": c["container"]}
            for p in pods for c in p["containers"] if c["status"] == "expired"
        ],
    }


def collect(namespace, output_dir, tail_lines):
    ns_dir = output_dir / namespace
    code, stdout, stderr = run_oc(["get", "pods", "-n", namespace, "-o", "json"])
    report = {"schema_version": 1, "collected_at": now(), "namespace": namespace,
              "tail_lines": tail_lines, "pods": []}
    if code:
        status, reason = failure_reason(stderr)
        report.update(status="failed", reason=reason if status == "failed" else "pod_list_failed")
        return report, ns_dir
    try:
        items = json.loads(stdout).get("items", [])
    except ValueError:
        report.update(status="failed", reason="invalid_pod_list")
        return report, ns_dir
    if not items:
        report.update(status="not_enabled", reason="no_pods_in_namespace")
        return report, ns_dir
    report["pods"] = [collect_pod(namespace, pod, ns_dir, tail_lines) for pod in items]
    report["summary"] = summarize(report["pods"])
    counts = report["summary"]["containers"]
    if counts.get("failed"):
        report.update(status="partial" if counts.get("collected") else "failed", reason="container_log_failures")
    elif counts.get("collected"):
        expired = counts.get("expired")
        report.update(status="collected", reason="some_logs_expired" if expired else None)
    elif counts.get("empty"):
        report.update(status="empty", reason="all_logs_empty")
    else:
        report.update(status="not_enabled", reason="no_container_started")
    return report, ns_dir


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-n", "--namespace", required=True)
    parser.add_argument("-o", "--output-dir", type=Path, default=Path("/app/data/assessment"))
    parser.add_argument("--tail-lines", type=int, default=300)
    args = parser.parse_args()
    if not re.fullmatch(r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?", args.namespace):
        parser.error("invalid namespace")
    if args.tail_lines < 1:
        parser.error("--tail-lines must be positive")
    try:
        report, ns_dir = collect(args.namespace, args.output_dir, args.tail_lines)
        path = ns_dir / "resources" / "log-sampling" / f"run-{uuid.uuid4().hex}" / "summary.json"
        path.parent.mkdir(parents=True, exist_ok=False)
        path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    except OSError as exc:
        print(f"ERROR: Log sampling failed: {exc}", file=sys.stderr)
        return 1
    if report["status"] in ("failed", "partial"):
        print(f"ERROR: Log sampling {report['status']}: {report['reason']}", file=sys.stderr)
        return 2
    print(f"[INFO] Log sampling status={report['status']} namespace={args.namespace}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
