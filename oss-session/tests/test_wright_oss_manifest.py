"""Unit tests for the Wright OSS artifact attestation manifest CLI.

Run from the repository root:

    pytest -v oss-session/tests/test_wright_oss_manifest.py

The tests never read a real credential store and never touch the Konektika
database. Live smoke cases only stat/hash the configured artifact paths.
"""

import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

# Under strict file ownership there is no conftest.py, so make the module under
# test importable regardless of the invocation directory.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import wright_oss_manifest as wom  # noqa: E402

FIXED_TIME = datetime(2026, 12, 15, 12, 0, 0, tzinfo=timezone.utc)
LATER_TIME = datetime(2027, 1, 1, 0, 0, 0, tzinfo=timezone.utc)


def make_spec(component: str, name: str, path: Path) -> wom.ArtifactSpec:
    return wom.ArtifactSpec(component=component, name=name, path=str(path))


def write_artifact(
    path: Path, content: bytes = b"artifact-content\n", mode: int = 0o644
) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    path.chmod(mode)
    return path


def generate_manifest(tmp_path: Path, specs, name: str = "manifest.json") -> Path:
    manifest = wom.build_manifest(specs, timestamp=FIXED_TIME)
    return wom.write_manifest(manifest, tmp_path / "manifests" / name)


# ---------------------------------------------------------------------------
# Secret-path denylist
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "name",
    [".env", ".env.local", ".secrets.env", "production.env", "id_rsa", ".redis_password"],
)
def test_secret_denylist_env_and_credentials(name: str) -> None:
    assert wom.is_secret_path(Path("/tmp/example") / name)


@pytest.mark.parametrize(
    "name",
    ["server.key", "backup.gpg", "cert.pem", "tls.p12", ".autonomous_secret.key"],
)
def test_secret_denylist_key_material(name: str) -> None:
    assert wom.is_secret_path(Path("/tmp/example") / name)


@pytest.mark.parametrize(
    "name",
    [
        "wright-kerneld",
        "blockchain.py",
        "maia_runtime.c",
        "saas_dex_mcp.py",
        "tensa-decoy.service",
    ],
)
def test_secret_denylist_allows_regular_artifacts(name: str) -> None:
    assert not wom.is_secret_path(Path("/tmp/example") / name)


def test_secret_artifact_is_never_hashed(tmp_path: Path, monkeypatch) -> None:
    secret = write_artifact(tmp_path / ".secrets.env", b"FAKE=1\n", 0o600)

    def forbidden_hash(path, chunk_size=wom.HASH_CHUNK_SIZE):
        raise AssertionError(f"stream_sha256 must not be called for {path}")

    monkeypatch.setattr(wom, "stream_sha256", forbidden_hash)
    entry = wom.collect_artifact(make_spec("secure", "secrets", secret))

    assert entry.exists is True
    assert entry.secret_denied is True
    assert entry.sha256 is None


def test_stream_sha256_refuses_secret_path(tmp_path: Path) -> None:
    secret = write_artifact(tmp_path / "id_ed25519", b"private-key\n", 0o600)
    with pytest.raises(wom.SecretPathError):
        wom.stream_sha256(secret)


def test_load_manifest_refuses_secret_path(tmp_path: Path) -> None:
    secret = write_artifact(tmp_path / ".env", b"FAKE=1\n", 0o600)
    with pytest.raises(wom.SecretPathError):
        wom.load_manifest(secret)


# ---------------------------------------------------------------------------
# Hashing and entry metadata
# ---------------------------------------------------------------------------


def test_stream_sha256_matches_hashlib_reference(tmp_path: Path) -> None:
    payload = bytes(range(256)) * 17
    artifact = write_artifact(tmp_path / "blob.bin", payload)
    assert wom.stream_sha256(artifact, chunk_size=7) == hashlib.sha256(payload).hexdigest()


def test_stream_sha256_rejects_nonpositive_chunk(tmp_path: Path) -> None:
    artifact = write_artifact(tmp_path / "blob.bin", b"x")
    with pytest.raises(ValueError):
        wom.stream_sha256(artifact, chunk_size=0)


def test_artifact_entry_records_metadata(tmp_path: Path) -> None:
    payload = b"attested bytes\n"
    artifact = write_artifact(tmp_path / "bin" / "tool", payload, 0o750)
    entry = wom.collect_artifact(make_spec("demo", "tool", artifact))

    assert entry.exists is True
    assert entry.entry_type == "file"
    assert entry.size_bytes == len(payload)
    assert entry.mode_octal == "0750"
    assert entry.sha256 == hashlib.sha256(payload).hexdigest()
    assert entry.is_symlink is False
    assert entry.secret_denied is False
    assert entry.error is None


def test_missing_artifact_is_recorded(tmp_path: Path) -> None:
    entry = wom.collect_artifact(make_spec("demo", "absent", tmp_path / "nope.bin"))
    assert entry.exists is False
    assert entry.entry_type == "missing"
    assert entry.sha256 is None
    assert entry.mode_octal is None


def test_symlink_entry_is_not_followed_for_hashing(tmp_path: Path) -> None:
    target = write_artifact(tmp_path / "target.bin", b"target\n")
    link = tmp_path / "link.bin"
    link.symlink_to(target)

    entry = wom.collect_artifact(make_spec("demo", "link", link))
    assert entry.exists is True
    assert entry.is_symlink is True
    assert entry.entry_type == "symlink"
    assert entry.sha256 is None


@pytest.mark.skipif(not hasattr(os, "O_NOFOLLOW"), reason="O_NOFOLLOW unavailable")
def test_stream_sha256_refuses_symlink(tmp_path: Path) -> None:
    target = write_artifact(tmp_path / "target.bin", b"target\n")
    link = tmp_path / "link.bin"
    link.symlink_to(target)
    with pytest.raises(OSError):
        wom.stream_sha256(link)


# ---------------------------------------------------------------------------
# Deterministic manifest digest
# ---------------------------------------------------------------------------


def test_manifest_sha256_is_deterministic_across_timestamps(tmp_path: Path) -> None:
    specs = [
        make_spec("demo", "a", write_artifact(tmp_path / "a.bin", b"a")),
        make_spec("demo", "b", write_artifact(tmp_path / "b.bin", b"b")),
    ]
    first = wom.build_manifest(specs, timestamp=FIXED_TIME)
    second = wom.build_manifest(specs, timestamp=LATER_TIME)

    assert first.timestamp_utc != second.timestamp_utc
    assert first.manifest_sha256 == second.manifest_sha256
    assert [entry.to_dict() for entry in first.artifacts] == [
        entry.to_dict() for entry in second.artifacts
    ]


def test_manifest_sha256_is_order_independent(tmp_path: Path) -> None:
    specs = [
        make_spec("zeta", "z", write_artifact(tmp_path / "z.bin", b"z")),
        make_spec("alpha", "a", write_artifact(tmp_path / "a.bin", b"a")),
    ]
    forward = wom.build_manifest(specs, timestamp=FIXED_TIME)
    reverse = wom.build_manifest(list(reversed(specs)), timestamp=FIXED_TIME)

    assert forward.manifest_sha256 == reverse.manifest_sha256
    assert forward.artifacts == reverse.artifacts


def test_manifest_sha256_changes_with_content(tmp_path: Path) -> None:
    artifact = write_artifact(tmp_path / "a.bin", b"one")
    specs = [make_spec("demo", "a", artifact)]

    before = wom.build_manifest(specs, timestamp=FIXED_TIME).manifest_sha256
    artifact.write_bytes(b"two")
    after = wom.build_manifest(specs, timestamp=FIXED_TIME).manifest_sha256

    assert before != after


def test_manifest_dict_round_trips_through_json(tmp_path: Path) -> None:
    specs = [make_spec("demo", "a", write_artifact(tmp_path / "a.bin", b"a"))]
    manifest = wom.build_manifest(specs, timestamp=FIXED_TIME)
    payload = json.loads(json.dumps(manifest.to_dict()))

    assert payload["manifest_sha256"] == wom.manifest_digest(payload["artifacts"])
    assert payload["schema_version"] == wom.SCHEMA_VERSION


# ---------------------------------------------------------------------------
# Verification: clean pass and drift detection
# ---------------------------------------------------------------------------


def test_verify_clean_manifest_exits_zero(tmp_path: Path) -> None:
    specs = [
        make_spec("demo", "a", write_artifact(tmp_path / "a.bin", b"alpha")),
        make_spec("demo", "b", write_artifact(tmp_path / "b.bin", b"beta", 0o600)),
    ]
    manifest_path = generate_manifest(tmp_path, specs)
    result = wom.verify_manifest(manifest_path, specs)

    assert result.exit_code == 0
    assert result.status == "MATCH"
    assert result.integrity_valid is True
    assert result.summary == {
        "VERIFIED": 2,
        "MODIFIED": 0,
        "MISSING": 0,
        "ADDED": 0,
    }
    assert all(entry.status == "VERIFIED" for entry in result.entries)


def test_verify_absent_artifact_that_stays_absent_matches(tmp_path: Path) -> None:
    specs = [make_spec("demo", "never", tmp_path / "never.bin")]
    manifest_path = generate_manifest(tmp_path, specs)
    result = wom.verify_manifest(manifest_path, specs)

    assert result.exit_code == 0
    assert result.entries[0].status == "VERIFIED"
    assert result.entries[0].actual is not None
    assert result.entries[0].actual["exists"] is False


def test_verify_detects_modified_file_exit_2(tmp_path: Path) -> None:
    artifact = write_artifact(tmp_path / "a.bin", b"original")
    specs = [make_spec("demo", "a", artifact)]
    manifest_path = generate_manifest(tmp_path, specs)

    artifact.write_bytes(b"tampered")
    result = wom.verify_manifest(manifest_path, specs)

    assert result.exit_code == 2
    assert result.status == "DRIFT"
    assert result.summary["MODIFIED"] == 1
    assert result.entries[0].status == "MODIFIED"
    assert "sha256" in result.entries[0].reasons


def test_verify_detects_deleted_file_exit_2(tmp_path: Path) -> None:
    artifact = write_artifact(tmp_path / "a.bin", b"gone")
    specs = [make_spec("demo", "a", artifact)]
    manifest_path = generate_manifest(tmp_path, specs)

    artifact.unlink()
    result = wom.verify_manifest(manifest_path, specs)

    assert result.exit_code == 2
    assert result.summary["MISSING"] == 1
    assert result.entries[0].status == "MISSING"


def test_verify_detects_permission_change_exit_2(tmp_path: Path) -> None:
    artifact = write_artifact(tmp_path / "a.bin", b"mode", 0o644)
    specs = [make_spec("demo", "a", artifact)]
    manifest_path = generate_manifest(tmp_path, specs)

    artifact.chmod(0o600)
    result = wom.verify_manifest(manifest_path, specs)

    assert result.exit_code == 2
    assert result.summary["MODIFIED"] == 1
    assert result.entries[0].reasons == ("mode_octal",)


def test_verify_detects_added_artifact_exit_2(tmp_path: Path) -> None:
    artifact = tmp_path / "late.bin"
    specs = [make_spec("demo", "late", artifact)]
    manifest_path = generate_manifest(tmp_path, specs)

    write_artifact(artifact, b"appeared")
    result = wom.verify_manifest(manifest_path, specs)

    assert result.exit_code == 2
    assert result.summary["ADDED"] == 1
    assert result.entries[0].status == "ADDED"


def test_verify_detects_tampered_manifest_digest_exit_2(tmp_path: Path) -> None:
    artifact = write_artifact(tmp_path / "a.bin", b"stable")
    specs = [make_spec("demo", "a", artifact)]
    manifest_path = generate_manifest(tmp_path, specs)

    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    data["manifest_sha256"] = "0" * 64
    manifest_path.write_text(json.dumps(data, indent=2), encoding="utf-8")

    result = wom.verify_manifest(manifest_path, specs)
    assert result.exit_code == 2
    assert result.integrity_valid is False
    assert result.status == "DRIFT"


# ---------------------------------------------------------------------------
# Manifest loading validation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "payload",
    [
        "not json",
        '{"schema_version": "wrong", "artifacts": []}',
        '{"schema_version": "wright-oss-manifest-v1", "artifacts": []}',
        '{"schema_version": "wright-oss-manifest-v1", "artifacts": [{"path": "relative"}]}',
    ],
)
def test_load_manifest_rejects_malformed_input(tmp_path: Path, payload: str) -> None:
    path = tmp_path / "bad.json"
    path.write_text(payload, encoding="utf-8")
    with pytest.raises(wom.ManifestError):
        wom.load_manifest(path)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def test_cli_generate_json(capsys) -> None:
    code = wom.main(["--generate", "--json"])
    assert code == 0

    payload = json.loads(capsys.readouterr().out)
    assert payload["schema_version"] == wom.SCHEMA_VERSION
    assert payload["artifact_count"] == len(wom.DEFAULT_ARTIFACTS)
    assert len(payload["artifacts"]) == payload["artifact_count"]
    assert payload["manifest_sha256"] == wom.manifest_digest(payload["artifacts"])
    for entry in payload["artifacts"]:
        assert {
            "component",
            "name",
            "path",
            "exists",
            "size_bytes",
            "mode_octal",
            "sha256",
            "is_symlink",
        } <= set(entry)


def test_cli_verify_json_clean_exit_zero(tmp_path: Path, capsys) -> None:
    manifest = wom.build_manifest(timestamp=FIXED_TIME)
    manifest_path = wom.write_manifest(manifest, tmp_path / "live.json")

    code = wom.main(["--verify", str(manifest_path), "--json"])
    report = json.loads(capsys.readouterr().out)

    assert code == 0
    assert report["status"] == "MATCH"
    assert report["manifest_integrity"]["valid"] is True


def test_cli_verify_missing_manifest_returns_one(tmp_path: Path, capsys) -> None:
    code = wom.main(["--verify", str(tmp_path / "absent.json")])
    assert code == 1
    assert "error" in capsys.readouterr().err


def test_cli_output_requires_generate(tmp_path: Path) -> None:
    with pytest.raises(SystemExit) as excinfo:
        wom.main(
            ["--verify", "x.json", "--output", str(tmp_path / "out.json")]
        )
    assert excinfo.value.code == 2


# ---------------------------------------------------------------------------
# Live smoke against the PolyARCH Wright OSS ecosystem
# ---------------------------------------------------------------------------


def test_live_generate_manifest_smoke() -> None:
    manifest = wom.build_manifest(timestamp=FIXED_TIME)

    assert len(manifest.artifacts) == len(wom.DEFAULT_ARTIFACTS)
    assert {entry.path for entry in manifest.artifacts} == {
        spec.path for spec in wom.DEFAULT_ARTIFACTS
    }
    assert {entry.component for entry in manifest.artifacts} == {
        "wright-sde",
        "wright-oss",
        "konektika-sei",
        "tensa-immune",
        "saas-dex",
    }
    assert manifest.present_count >= 1
    assert manifest.present_count + manifest.absent_count == len(manifest.artifacts)
    assert len(manifest.manifest_sha256) == 64
    int(manifest.manifest_sha256, 16)
    assert all(not entry.secret_denied for entry in manifest.artifacts)
    for entry in manifest.artifacts:
        if entry.exists and entry.entry_type == "file":
            assert entry.sha256 is not None
            assert entry.mode_octal is not None
