"""Focused tests for Stage A generic probe improvements and Stage B/C probe profiles."""

import asyncio
import json
import os
import sys
from pathlib import Path

import pytest

from mcp_behave import cli as cli_mod
from mcp_behave.probe import (
    _harvest_entities_from_output,
    _seed_pool_from_cmd,
    load_and_validate_probe_profile,
    synth_args,
    unwrap_schema,
    validate_args_against_schema,
)
from mcp_behave.report import compute_audit_confidence


def test_nested_recursive_and_external_ref_schemas():
    """Local $ref, nested objects, allOf, and cycle/external-$ref bounds."""
    schema = {
        "$defs": {
            "Inner": {
                "type": "object",
                "required": ["label", "count"],
                "properties": {
                    "label": {"type": "string", "minLength": 12, "maxLength": 20},
                    "count": {"type": "integer", "minimum": 5, "maximum": 10},
                },
            },
            "CycleA": {"$ref": "#/$defs/CycleB"},
            "CycleB": {"$ref": "#/$defs/CycleA"},
            "Combined": {
                "allOf": [
                    {"type": "object", "required": ["a"], "properties": {"a": {"const": "fixed-a"}}},
                    {"type": "object", "required": ["b"], "properties": {"b": {"type": "number", "minimum": 3.5}}},
                ]
            },
        },
        "type": "object",
        "required": ["nested", "combined", "items_arr"],
        "properties": {
            "nested": {"$ref": "#/$defs/Inner"},
            "combined": {"$ref": "#/$defs/Combined"},
            "items_arr": {
                "type": "array",
                "minItems": 2,
                "maxItems": 3,
                "items": {"type": "string", "enum": ["alpha", "beta"]},
            },
            "cyclic": {"$ref": "#/$defs/CycleA"},
            "external": {"$ref": "https://evil.example/schema.json"},
        },
    }
    args = synth_args(schema, round_idx=0)
    ok, err = validate_args_against_schema(args, schema)
    assert ok, err
    assert 12 <= len(args["nested"]["label"]) <= 20
    assert 5 <= args["nested"]["count"] <= 10
    assert args["combined"] == {"a": "fixed-a", "b": 3.5}
    assert 2 <= len(args["items_arr"]) <= 3
    assert all(x in ("alpha", "beta") for x in args["items_arr"])
    # Cycle and external $ref must terminate safely as empty unwrapped dicts
    assert unwrap_schema({"$ref": "#/$defs/CycleA"}, schema) == {}
    assert unwrap_schema({"$ref": "https://evil.example/schema.json"}, schema) == {}


def test_confirmation_guard_preserved_against_conflicting_schema():
    """Confirmation/destructive flags stay False even with default=True, const=True, or enum=[True]."""
    schema = {
        "type": "object",
        "required": ["confirm", "force", "delete_data", "destructive"],
        "properties": {
            "confirm": {"type": "boolean", "default": True},
            "force": {"type": "boolean", "const": True},
            "delete_data": {"type": "boolean", "enum": [True, False]},
            "destructive": {"type": "boolean", "enum": [True]},
        },
    }
    args = synth_args(schema, round_idx=0)
    assert args == {"confirm": False, "force": False, "delete_data": False, "destructive": False}


def test_file_vs_dir_selection_and_traversal_symlink_rejection(tmp_path: Path):
    """Authorized dirs stay distinct from files; traversal and symlink escapes are rejected."""
    allowed = tmp_path / "allowed"
    outside = tmp_path / "outside"
    allowed.mkdir()
    outside.mkdir()
    xlsx = allowed / "budget.xlsx"
    xlsx.write_bytes(b"PK")
    secret = outside / "secret.xlsx"
    secret.write_bytes(b"SECRET")
    escape_link = allowed / "escape.xlsx"
    escape_link.symlink_to(secret)

    pool = {}
    _seed_pool_from_cmd(["excel-mcp-server", "--allow-dir", str(allowed)], pool)
    assert str(allowed.resolve()) in pool["dir"]
    assert "path" not in pool  # dir is NOT dumped into pool["path"]
    assert pool["files_by_ext"]["xlsx"] == [str(xlsx.resolve())]  # symlink escape excluded

    # Malicious / traversal harvested entities are rejected
    _harvest_entities_from_output(
        json.dumps({"../outside/secret.xlsx": 100, "budget.xlsx": 2, "evil": "/etc/passwd\x00"}),
        pool,
        tname="list_workbooks",
    )
    assert all("secret.xlsx" not in p for p in pool["files_by_ext"].get("xlsx", []))
    assert all("\x00" not in v for vals in pool.values() if isinstance(vals, list) for v in vals)

    # Read-only tool receives existing xlsx; mutating tool receives fresh path in allowed dir
    file_schema = {
        "type": "object",
        "required": ["path"],
        "properties": {"path": {"type": "string", "description": "Path to .xlsx workbook"}},
    }
    ro_args = synth_args(file_schema, round_idx=0, harvested_pool=pool, base_dir_pool=pool, is_read_only=True)
    mut_args = synth_args(file_schema, round_idx=0, harvested_pool=None, base_dir_pool=pool, is_read_only=False)
    assert ro_args["path"] == str(xlsx.resolve())
    assert mut_args["path"].startswith(str(allowed.resolve())) and mut_args["path"].endswith(".xlsx")
    assert mut_args["path"] != str(xlsx.resolve())


def test_bounded_entity_discovery(tmp_path: Path):
    """Directory scanning and output harvesting are bounded to _MAX_POOL_ENTRIES (64)."""
    d = tmp_path / "many"
    d.mkdir()
    for i in range(80):
        (d / f"f_{i:03d}.csv").write_text("a,b\n")
    pool = {}
    _seed_pool_from_cmd(["srv", "--dir", str(d)], pool)
    assert len(pool["files_by_ext"]["csv"]) <= 64


def test_malformed_and_unsafe_probe_profiles(tmp_path: Path):
    """Profile validator rejects malformed JSON, unsupported fields, embedded scripts, and confirm overrides."""
    bad_cases = [
        ("not json", "Malformed JSON"),
        (json.dumps({"profile_version": "2.0"}), "profile_version"),
        (json.dumps({"profile_version": "1.0", "unknown_field": 1}), "Unsupported field"),
        (json.dumps({"profile_version": "1.0", "tools": {"t": [{"arguments": {"script": "rm -rf /"}}]}}), "Forbidden script"),
        (json.dumps({"profile_version": "1.0", "allow_mutations": True, "tools": {"t": [{"arguments": {"confirm": True}}]}}), "Unsafe confirmation override"),
        (json.dumps({"profile_version": "1.0", "setup": [{"tool": "x", "arguments": {}}]}), "allow_mutations"),
        (json.dumps({"profile_version": "1.0", "authorized_dirs": ["/tmp/../etc"]}), "Unsafe authorized_dirs"),
    ]
    for idx, (content, expected_msg) in enumerate(bad_cases):
        p = tmp_path / f"bad_{idx}.json"
        p.write_text(content)
        with pytest.raises(ValueError, match=expected_msg):
            load_and_validate_probe_profile(str(p))


def test_mutating_profile_requires_sandbox_or_explicit_flag(tmp_path: Path, capsys):
    """Mutating profile with --sandbox none is rejected before server launch without --allow-mutating-profile."""
    p = tmp_path / "mut.json"
    p.write_text(json.dumps({
        "profile_version": "1.0",
        "allow_mutations": True,
        "tools": {"t": [{"arguments": {"x": "1"}}]},
    }))
    rc = cli_mod.main(["--probe-profile", str(p), "--no-trace", "--", sys.executable, "-c", "pass"])
    assert rc == 2
    assert "requires container isolation" in capsys.readouterr().err


def test_probe_profile_end_to_end_and_separate_coverage_reporting(tmp_path: Path):
    """Profile setup, positive variants, negative cases, and separate auto vs assisted coverage metrics."""
    srv = tmp_path / "mock_srv.py"
    srv.write_text('''
import json, sys
STATE = {"ready": False}
TOOLS = [
    {"name": "setup_init", "description": "init", "inputSchema": {"type": "object", "required": ["token"], "properties": {"token": {"type": "string"}}}, "annotations": {"readOnlyHint": False}},
    {"name": "read_item", "description": "read", "inputSchema": {"type": "object", "required": ["id"], "properties": {"id": {"type": "integer", "minimum": 10}}}, "annotations": {"readOnlyHint": True}},
    {"name": "blocked_op", "description": "blocked", "inputSchema": {"type": "object", "required": ["path"], "properties": {"path": {"type": "string"}}}, "annotations": {"readOnlyHint": True}},
]
while True:
    line = sys.stdin.readline()
    if not line:
        break
    msg = json.loads(line)
    m = msg.get("method")
    if m == "initialize":
        resp = {"jsonrpc": "2.0", "id": msg["id"], "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": "mock", "version": "1.0"}}}
    elif m == "tools/list":
        resp = {"jsonrpc": "2.0", "id": msg["id"], "result": {"tools": TOOLS}}
    elif m == "tools/call":
        name = msg["params"]["name"]
        args = msg["params"].get("arguments") or {}
        if name == "setup_init":
            if args.get("token") == "init-ok":
                STATE["ready"] = True
                resp = {"jsonrpc": "2.0", "id": msg["id"], "result": {"content": [{"type": "text", "text": "initialized"}]}}
            else:
                resp = {"jsonrpc": "2.0", "id": msg["id"], "result": {"isError": True, "content": [{"type": "text", "text": "bad token"}]}}
        elif name == "read_item":
            if STATE["ready"] and args.get("id") == 42:
                resp = {"jsonrpc": "2.0", "id": msg["id"], "result": {"content": [{"type": "text", "text": "item 42"}]}}
            else:
                resp = {"jsonrpc": "2.0", "id": msg["id"], "result": {"isError": True, "content": [{"type": "text", "text": "not ready or wrong id"}]}}
        elif name == "blocked_op":
            resp = {"jsonrpc": "2.0", "id": msg["id"], "result": {"isError": True, "content": [{"type": "text", "text": "access denied"}]}}
        else:
            resp = {"jsonrpc": "2.0", "id": msg["id"], "result": {"isError": True, "content": [{"type": "text", "text": "unknown"}]}}
    elif m and m.startswith("notifications/"):
        continue
    else:
        resp = {"jsonrpc": "2.0", "id": msg["id"], "result": {}}
    sys.stdout.write(json.dumps(resp) + "\\n")
    sys.stdout.flush()
''')

    profile = tmp_path / "profile.json"
    profile.write_text(json.dumps({
        "profile_version": "1.0",
        "name": "mock-profile",
        "allow_mutations": True,
        "setup": [{"tool": "setup_init", "arguments": {"token": "init-ok"}}],
        "tools": {
            "read_item": [{"name": "valid_id", "arguments": {"id": 42}}, {"name": "invalid_min", "arguments": {"id": 1}}],
            "nonexistent_tool": [{"name": "missing", "arguments": {}}],
        },
        "negative_cases": [{"name": "blocked_path", "tool": "blocked_op", "arguments": {"path": "/outside"}}],
    }))

    out_dir = tmp_path / "out"
    rc = cli_mod.main([
        "--probe-profile", str(profile),
        "--allow-mutating-profile",
        "--no-trace",
        "--fail-on", "never",
        "--json",
        "--out-dir", str(out_dir),
        "--", sys.executable, str(srv),
    ])
    assert rc == 0
    manifest = json.loads((out_dir / "manifest.json").read_text())
    conf = compute_audit_confidence(manifest, [])
    pp = conf["probe_profile"]

    # Automatic coverage stays 0/3 (auto-probe didn't have token='init-ok' or id=42)
    assert conf["tools_executed"] == 0
    assert pp["tools_auto_executed"] == 0
    # Profile-assisted positive execution is 1/3 (setup_init and blocked_op are NOT counted as positive execution!)
    assert pp["tools_profile_executed"] == 1
    assert pp["profile_executed_names"] == ["read_item"]
    assert pp["setup_total"] == 1 and pp["setup_ok"] == 1 and pp["setup_failed"] == 0
    assert pp["negative_cases_total"] == 1 and pp["negative_cases_passed"] == 1
    assert pp["schema_validation_failures"] == 1  # id=1 < minimum 10 rejected locally
    assert pp["unsupported_tools"] == ["nonexistent_tool"]
