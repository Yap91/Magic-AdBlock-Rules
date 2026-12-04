#!/usr/bin/env python3
"""Extract safe, data-only rules from the upstream stable release.

This script intentionally parses only three known Swift literal tables. It
never imports, executes, or merges upstream code. Any unknown structure or
unsafe path stops the release and leaves the previous package untouched.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path


UPSTREAM_OWNER = "Kianuni"
UPSTREAM_REPO = "Erosion-CN"
SOURCE_FILE = "Erosion/Tweaks/CacheCleaner/AdCacheBlockerView.swift"
ALLOWED_ROOTS = ("Documents", "Library/Caches", "Library/Application Support", "Library/DownloadCenter", "tmp")
HIGH_RISK = {
    "webkit", "cookies", "httpstorages", "database", "databases",
    "downloads", "download", "uploads", "upload", "snapshots",
    "preferences", "cloudkit", "metadata", "payload", "preload",
}
MAX_RULES = 2_000
MAX_CHANGES = 500
MAX_CHANGE_DELTA = 200
MAX_PER_APP_DELTA = 50


def die(message: str) -> None:
    print(f"::error::{message}", file=sys.stderr)
    raise SystemExit(1)


def fetch_json(url: str) -> dict:
    request = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json", "User-Agent": "Magic-AdBlock-rules-sync"})
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.load(response)
    except (urllib.error.URLError, json.JSONDecodeError) as exc:
        die(f"upstream API request failed: {exc}")


def fetch_text(url: str) -> str:
    request = urllib.request.Request(url, headers={"User-Agent": "Magic-AdBlock-rules-sync"})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.read().decode("utf-8")
    except (urllib.error.URLError, UnicodeDecodeError) as exc:
        die(f"upstream source request failed: {exc}")


def swift_string(raw: str) -> str:
    try:
        return json.loads('"' + raw.replace('"', '\\"') + '"')
    except json.JSONDecodeError as exc:
        die(f"cannot decode upstream Swift string: {raw!r}: {exc}")


def safe_leaf(value: str) -> bool:
    return bool(value) and len(value) <= 512 and "/" not in value and "\\" not in value and value not in {".", ".."}


def safe_path(value: str) -> bool:
    if not value or len(value) > 512 or value.startswith("/") or "\\" in value:
        return False
    parts = value.split("/")
    if any(not part or part in {".", ".."} for part in parts):
        return False
    if not any(value == root or value.startswith(root + "/") for root in ALLOWED_ROOTS):
        return False
    return not any(part.lower() in HIGH_RISK for part in parts)


def add_rule(rules: dict[str, dict], rule: dict) -> None:
    existing = rules.get(rule["id"])
    if existing is not None and existing != rule:
        die(f"conflicting duplicate rule: {rule['id']}")
    rules[rule["id"]] = rule


def extract_rules(source: str) -> list[dict]:
    rules: dict[str, dict] = {}
    app_start = source.find("static let appSpecificAdPaths:")
    sdk_start = source.find("static let exactAdSDKMap:")
    config_start = source.find("static let exactAdConfigFiles:")
    if min(app_start, sdk_start, config_start) < 0:
        die("known rule table markers are missing; manual review required")

    app_end = source.find("// Critical guard:", app_start)
    sdk_end = source.find("// Curated lowercased single splash/ad config filenames", sdk_start)
    config_end = source.find("\n    ]", config_start)
    if min(app_end, sdk_end, config_end) < 0:
        die("known rule table boundaries are missing; manual review required")

    app_block = source[app_start:app_end]
    app_pattern = re.compile(r'"([^"\\]+)"\s*:\s*\[(.*?)\n\s*\]', re.S)
    tuple_pattern = re.compile(r'\("([^"\\]+)",\s*"((?:\\.|[^"\\])*)",\s*"((?:\\.|[^"\\])*)"\)')
    app_count = 0
    for bundle_id, body in app_pattern.findall(app_block):
        tuples = tuple_pattern.findall(body)
        if not tuples:
            die(f"app rule table entry could not be parsed: {bundle_id}")
        for path_raw, zh_raw, en_raw in tuples:
            path = swift_string(path_raw)
            if not safe_path(path):
                die(f"unsafe app rule path from upstream: {path}")
            add_rule(rules, {
                "id": f"app:{bundle_id}:{path}",
                "kind": "appRelativePath",
                "bundleID": bundle_id,
                "relativePath": path,
                "name": None,
                "displayNameZH": swift_string(zh_raw),
                "displayNameEN": swift_string(en_raw),
            })
            app_count += 1

    sdk_block = source[sdk_start:sdk_end]
    pair_pattern = re.compile(r'"([^"\\]+)"\s*:\s*\("((?:\\.|[^"\\])*)",\s*"((?:\\.|[^"\\])*)"\)')
    sdk_count = 0
    for name_raw, zh_raw, en_raw in pair_pattern.findall(sdk_block):
        name = swift_string(name_raw)
        if not safe_leaf(name) or name.lower() in HIGH_RISK:
            die(f"unsafe SDK rule name from upstream: {name}")
        add_rule(rules, {
            "id": f"sdk:{name.lower()}",
            "kind": "sdkFolderName",
            "bundleID": None,
            "relativePath": None,
            "name": name,
            "displayNameZH": swift_string(zh_raw),
            "displayNameEN": swift_string(en_raw),
        })
        sdk_count += 1

    config_block = source[config_start:config_end]
    config_count = 0
    for name_raw, zh_raw, en_raw in pair_pattern.findall(config_block):
        name = swift_string(name_raw)
        if not safe_leaf(name) or name.lower() in HIGH_RISK:
            die(f"unsafe config rule name from upstream: {name}")
        add_rule(rules, {
            "id": f"config:{name.lower()}",
            "kind": "configFileName",
            "bundleID": None,
            "relativePath": None,
            "name": name,
            "displayNameZH": swift_string(zh_raw),
            "displayNameEN": swift_string(en_raw),
        })
        config_count += 1

    if not (app_count and sdk_count and config_count):
        die("one or more known rule tables parsed zero entries; manual review required")
    if len(rules) > MAX_RULES:
        die(f"rule count exceeds limit: {len(rules)}")
    return [rules[key] for key in sorted(rules)]


def read_json(path: Path, fallback):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return fallback
    except json.JSONDecodeError as exc:
        die(f"invalid existing JSON {path}: {exc}")


def compact_json(value) -> bytes:
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def changes(previous: list[dict], current: list[dict]) -> list[dict]:
    before = {item["id"]: item for item in previous}
    after = {item["id"]: item for item in current}
    result: list[dict] = []
    for rule_id in sorted(set(after) - set(before)):
        result.append({"type": "added", "ruleID": rule_id, "summary": "新增数据型广告识别规则"})
    for rule_id in sorted(set(before) - set(after)):
        result.append({"type": "removed", "ruleID": rule_id, "summary": "移除数据型广告识别规则"})
    for rule_id in sorted(set(before) & set(after)):
        if before[rule_id] != after[rule_id]:
            result.append({"type": "modified", "ruleID": rule_id, "summary": "更新规则路径或显示信息"})
    if len(result) > MAX_CHANGES:
        die(f"changelog is too large ({len(result)}); manual review required")
    return result


def sign(payload: bytes) -> str:
    private_key = os.environ.get("RULES_SIGNING_PRIVATE_KEY")
    if not private_key:
        die("RULES_SIGNING_PRIVATE_KEY is not configured")
    script = """
const crypto = require('crypto');
let data = [];
process.stdin.on('data', chunk => data.push(chunk));
process.stdin.on('end', () => {
  const key = crypto.createPrivateKey(process.env.RULES_SIGNING_PRIVATE_KEY);
  const signature = crypto.sign(null, Buffer.concat(data), key);
  process.stdout.write(signature.toString('base64'));
});
"""
    result = subprocess.run(["node", "-e", script], input=payload, capture_output=True, check=False)
    if result.returncode != 0:
        die("Ed25519 signing failed")
    return result.stdout.decode("ascii").strip()


def set_output(name: str, value: str) -> None:
    output = os.environ.get("GITHUB_OUTPUT")
    if not output:
        return
    with open(output, "a", encoding="utf-8") as handle:
        handle.write(f"{name}={value}\n")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo-root", default=".")
    args = parser.parse_args()
    root = Path(args.repo_root).resolve()

    release = fetch_json(f"https://api.github.com/repos/{UPSTREAM_OWNER}/{UPSTREAM_REPO}/releases/latest")
    tag = release.get("tag_name", "")
    if release.get("prerelease") or not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag):
        die(f"latest upstream release is not a stable semantic tag: {tag!r}")
    tag_ref = fetch_json(f"https://api.github.com/repos/{UPSTREAM_OWNER}/{UPSTREAM_REPO}/git/ref/tags/{tag}")
    obj = tag_ref.get("object", {})
    commit = obj.get("sha", "")
    if obj.get("type") == "tag":
        tag_object = fetch_json(f"https://api.github.com/repos/{UPSTREAM_OWNER}/{UPSTREAM_REPO}/git/tags/{commit}")
        commit = tag_object.get("object", {}).get("sha", "")
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        die("could not resolve a 40-character upstream commit")

    source_url = f"https://raw.githubusercontent.com/{UPSTREAM_OWNER}/{UPSTREAM_REPO}/{tag}/{SOURCE_FILE}"
    current_rules = extract_rules(fetch_text(source_url))
    old_manifest = read_json(root / "manifest.json", {})
    if old_manifest.get("upstreamCommit") == commit and old_manifest.get("upstreamTag") == tag:
        set_output("changed", "false")
        print("No upstream rule change; no release generated.")
        return

    previous_rules = read_json(root / "rules.json", [])
    if not isinstance(previous_rules, list):
        die("existing rules.json is not an array")
    changelog = changes(previous_rules, current_rules)
    delta = len([item for item in changelog if item["type"] != "modified"])
    if delta > MAX_CHANGE_DELTA:
        die(f"single release changes {delta} rules; manual review required")
    per_app: dict[str, int] = {}
    for item in changelog:
        if item["type"] == "added" and item["ruleID"].startswith("app:"):
            bundle_id = item["ruleID"].split(":", 2)[1]
            per_app[bundle_id] = per_app.get(bundle_id, 0) + 1
    if max(per_app.values(), default=0) > MAX_PER_APP_DELTA:
        die("one application received too many new paths; manual review required")

    whitelist = read_json(root / "whitelist.json", [])
    if not isinstance(whitelist, list):
        die("whitelist.json is not an array")
    for item in whitelist:
        if item.get("kind") == "relativePath" and not safe_path(item.get("value", "")):
            die("whitelist contains an unsafe path")

    rules_bytes = compact_json(current_rules)
    whitelist_bytes = compact_json(whitelist)
    changelog_bytes = compact_json(changelog)
    summary = "初始发布" if not previous_rules else f"新增 {sum(x['type'] == 'added' for x in changelog)}，修改 {sum(x['type'] == 'modified' for x in changelog)}，删除 {sum(x['type'] == 'removed' for x in changelog)}"
    generated_at = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    short_commit = commit[:8]
    manifest = {
        "schema": "magic-adblock-rules-v2",
        "rulesVersion": f"{tag}-{short_commit}",
        "generatedAt": generated_at,
        "upstreamRepository": f"https://github.com/{UPSTREAM_OWNER}/{UPSTREAM_REPO}",
        "upstreamCommit": commit,
        "upstreamTag": tag,
        "rulesSHA256": sha256(rules_bytes),
        "whitelistSHA256": sha256(whitelist_bytes),
        "changelogSHA256": sha256(changelog_bytes),
        "minimumAppVersion": "0.2.0",
        "ruleCount": len(current_rules),
        "whitelistCount": len(whitelist),
        "changelogSummary": summary,
        "releaseSignature": "",
        "signingKeyID": "magic-adblock-rules-2026-12",
    }
    header = "\n".join([
        manifest["schema"], manifest["rulesVersion"], manifest["generatedAt"],
        manifest["upstreamRepository"], manifest["upstreamCommit"], manifest["upstreamTag"],
        manifest["rulesSHA256"], manifest["whitelistSHA256"], manifest["changelogSHA256"],
        manifest["minimumAppVersion"], str(manifest["ruleCount"]), str(manifest["whitelistCount"]),
        manifest["changelogSummary"], manifest["signingKeyID"], "",
    ]).encode("utf-8")
    manifest["releaseSignature"] = sign(header + rules_bytes + b"\n" + whitelist_bytes + b"\n" + changelog_bytes)

    (root / "rules.json").write_bytes(rules_bytes)
    (root / "whitelist.json").write_bytes(whitelist_bytes)
    (root / "changelog.json").write_bytes(changelog_bytes)
    (root / "manifest.json").write_bytes(compact_json(manifest))
    set_output("changed", "true")
    print(json.dumps({"tag": tag, "commit": commit, "rules": len(current_rules), "changes": len(changelog)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
