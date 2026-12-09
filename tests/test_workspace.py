from __future__ import annotations

import json
import os
import subprocess

import pytest

from tacmux import sitrep
from tacmux.config import Settings
from tacmux.errors import ConflictError, SafetyError, ValidationError
from tacmux.workspace import (
    CaptureRecord,
    TARGET_DIRECTORIES,
    Workspace,
    parse_nmap_os,
    parse_nmap_ports,
)


def test_create_engagement_and_target_tree(workspace, engagement):
    key_directory = engagement / "credentials/keys"
    assert key_directory.is_dir()
    assert key_directory.stat().st_mode & 0o777 == 0o700
    workspace.add_target(engagement, "WEB01", "192.0.2.10")
    target = engagement / "targets" / "WEB01"
    assert all((target / name).is_dir() for name in TARGET_DIRECTORIES)
    details = workspace.target_details(engagement, "WEB01")
    assert details["Endpoint"][0] == "192.0.2.10"
    assert details["Status"][0] == "new"
    assert details["Capture Route"][0] == "WEB01"
    assert (target.stat().st_mode & 0o777) == 0o700
    assert (engagement / "SITREP.md").stat().st_mode & 0o777 == 0o600


def test_target_list_is_endpoint_only_private_and_replaceable(workspace, engagement):
    workspace.add_target(engagement, "WEB01", "192.0.2.10")
    workspace.add_target(engagement, "DB01", "192.0.2.20")

    path, count = workspace.write_target_list(engagement, ["DB01", "WEB01", "DB01"])
    assert count == 2
    assert path == engagement / "targets.txt"
    assert path.read_text() == "192.0.2.20\n192.0.2.10\n"
    assert path.stat().st_mode & 0o777 == 0o600

    with pytest.raises(ValidationError, match="unknown target"):
        workspace.write_target_list(engagement, ["WEB01", "MISSING"])
    assert path.read_text() == "192.0.2.20\n192.0.2.10\n"

    _, count = workspace.write_target_list(engagement, [])
    assert count == 0
    assert path.read_text() == ""


def test_reads_do_not_repair_but_sync_repairs_key_directory(workspace, engagement):
    key_directory = engagement / "credentials/keys"
    key_directory.rmdir()

    workspace.require_engagement(engagement)
    workspace.read(engagement)
    assert not key_directory.exists()
    workspace.repair_scaffolding(engagement, {})
    assert key_directory.is_dir()
    assert key_directory.stat().st_mode & 0o777 == 0o700


@pytest.mark.parametrize("action", ["add", "rename", "delete", "event"])
def test_derivative_failure_keeps_committed_state(
    workspace, engagement, monkeypatch, capsys, tmp_path, action
):
    workspace.add_target(engagement, "WEB01", "192.0.2.10")
    image = tmp_path / "proof.png"
    image.write_bytes(b"\x89PNG\r\n\x1a\nsynthetic")

    def fail_sync(*args):
        raise OSError("synthetic derivative failure")

    monkeypatch.setattr(workspace, "_sync_credentials", fail_sync)
    if action == "add":
        workspace.add_target(engagement, "WEB02", "192.0.2.20")
    elif action == "rename":
        workspace.rename_target(engagement, "WEB01", "MAIL")
    elif action == "delete":
        workspace.delete_target(engagement, "WEB01")
    else:
        workspace.add_event(engagement, "WEB01", "success", "Proof", images=[image])
        assert (engagement / "images/proof.png").is_file()
        assert len(sitrep.read_events(workspace.read(engagement))) == 1
    assert not workspace.validate(engagement)
    assert "SITREP saved; credential files need repair" in capsys.readouterr().err


def test_directory_fsync_failure_keeps_saved_target(
    workspace, engagement, monkeypatch, capsys
):
    original = os.fsync

    def fail_directory(fd):
        import stat

        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError("synthetic directory fsync failure")
        original(fd)

    monkeypatch.setattr(os, "fsync", fail_directory)
    workspace.add_target(engagement, "WEB01", "192.0.2.10")
    assert not workspace.validate(engagement)
    assert "durability could not be confirmed" in capsys.readouterr().err


def test_failed_sitrep_replace_rolls_back_target(workspace, engagement, monkeypatch):
    before = workspace.read(engagement)

    def fail_replace(*args):
        raise OSError("synthetic replace failure")

    monkeypatch.setattr(os, "replace", fail_replace)
    with pytest.raises(OSError, match="replace failure"):
        workspace.add_target(engagement, "WEB01", "192.0.2.10")
    assert workspace.targets(engagement) == []
    assert workspace.read(engagement) == before


@pytest.mark.parametrize("action", ["add", "rename", "delete", "event"])
def test_failed_commit_preserves_undo_history(
    workspace, engagement, monkeypatch, action
):
    from tacmux import workspace as workspace_module

    workspace.add_target(engagement, "WEB01", "192.0.2.10")
    workspace.add_event(engagement, "ENGAGEMENT", "info", "Existing note")
    before = workspace.read(engagement)
    change = workspace.last_change(engagement)
    original = workspace_module._atomic_write

    def fail_sitrep(path, text):
        if path.name == "SITREP.md":
            raise OSError("synthetic SITREP failure")
        original(path, text)

    monkeypatch.setattr(workspace_module, "_atomic_write", fail_sitrep)
    with pytest.raises(OSError, match="synthetic SITREP failure"):
        if action == "add":
            workspace.add_target(engagement, "WEB02", "192.0.2.20")
        elif action == "rename":
            workspace.rename_target(engagement, "WEB01", "WEB02")
        elif action == "delete":
            workspace.delete_target(engagement, "WEB01")
        else:
            workspace.add_event(engagement, "ENGAGEMENT", "info", "Failed note")
    assert workspace.read(engagement) == before
    assert workspace.targets(engagement) == ["WEB01"]
    assert workspace.last_change(engagement) == change


def test_undo_accepts_only_the_previewed_journal_entry(workspace, engagement):
    workspace.add_event(engagement, "ENGAGEMENT", "info", "First note")
    first = workspace.last_change(engagement)
    workspace.add_event(engagement, "ENGAGEMENT", "info", "Second note")
    current = workspace.read(engagement)
    latest = workspace.last_change(engagement)
    with pytest.raises(ConflictError, match="undo history changed"):
        workspace.undo_last_change(engagement, expected=first)
    assert workspace.read(engagement) == current
    assert workspace.last_change(engagement) == latest
    workspace.undo_last_change(engagement, expected=latest)
    assert workspace.last_change(engagement) == first
    workspace.undo_last_change(engagement, expected=first)
    assert workspace.last_change(engagement) is None


def test_undo_refuses_when_the_previewed_entry_is_gone(workspace, engagement):
    workspace.add_event(engagement, "ENGAGEMENT", "info", "First note")
    change = workspace.last_change(engagement)
    workspace.undo_last_change(engagement, expected=change)
    before = workspace.read(engagement)
    with pytest.raises(ConflictError, match="undo history changed"):
        workspace.undo_last_change(engagement, expected=change)
    assert workspace.read(engagement) == before


def test_legacy_lifecycle_snapshot_is_an_undo_boundary(workspace, engagement):
    import hashlib

    before = workspace.read(engagement)
    workspace.add_target(engagement, "WEB01", "192.0.2.10")
    current = workspace.read(engagement)
    path, entry = workspace.last_change(engagement)
    # Journals written before explicit boundaries stored only SITREP snapshots.
    entry.pop("barrier", None)
    entry["before"] = before
    entry["after_sha256"] = hashlib.sha256(current.encode()).hexdigest()
    path.write_text(json.dumps(entry))
    with pytest.raises(
        ValidationError, match="undo history starts after target directory changes"
    ):
        workspace.undo_last_change(
            engagement, expected=workspace.last_change(engagement)
        )
    assert workspace.read(engagement) == current
    assert workspace.validate(engagement) == []


def test_directory_only_rename_still_starts_an_undo_history(workspace, engagement):
    workspace.add_target(engagement, "WEB01", "192.0.2.10")
    text = sitrep.rename_target(workspace.read(engagement), "WEB01", "WEB02")
    text = sitrep.set_detail(text, "WEB02", "Capture Route", "WEB02")
    (engagement / "SITREP.md").write_text(text)
    # The editor has already made every document change; rename only repairs
    # the directory. It must still retire snapshots from the old target tree.
    workspace.rename_target(engagement, "WEB01", "WEB02")
    assert workspace.read(engagement) == text
    assert workspace.targets(engagement) == ["WEB02"]
    _, entry = workspace.last_change(engagement)
    assert entry["barrier"] is True
    assert "before" not in entry
    assert len(list((engagement / ".tacmux/undo").glob("*.json"))) == 1
    assert workspace.validate(engagement) == []


def _status(workspace, engagement, target="WEB01"):
    return workspace.target_details(engagement, target)["Status"][0]


def test_transparent_change_folds_into_the_last_undo_step(workspace, engagement):
    workspace.add_target(engagement, "WEB01", "192.0.2.10")
    workspace.add_event(engagement, "WEB01", "info", "Operator note")
    change = workspace.last_change(engagement)
    workspace.set_target_detail(
        engagement, "WEB01", "Status", "active", transparent=True
    )
    journal = sorted((engagement / ".tacmux/undo").glob("*.json"))
    assert len(journal) == 2  # barrier from add + the note; no bookkeeping step
    assert workspace.last_change(engagement)[0] == change[0]
    workspace.undo_last_change(engagement, expected=workspace.last_change(engagement))
    assert sitrep.read_events(workspace.read(engagement)) == []
    assert _status(workspace, engagement) == "active"
    assert workspace.validate(engagement) == []


def test_transparent_change_after_target_add_keeps_the_barrier(workspace, engagement):
    workspace.add_target(engagement, "WEB01", "192.0.2.10")
    workspace.set_target_detail(
        engagement, "WEB01", "Status", "active", transparent=True
    )
    path, entry = workspace.last_change(engagement)
    assert entry["barrier"] is True
    assert len(list((engagement / ".tacmux/undo").glob("*.json"))) == 1
    with pytest.raises(ValidationError, match="undo history starts after"):
        workspace.undo_last_change(engagement, expected=(path, entry))
    assert _status(workspace, engagement) == "active"


def test_transparent_change_after_manual_edit_is_journaled(workspace, engagement):
    workspace.add_target(engagement, "WEB01", "192.0.2.10")
    workspace.add_event(engagement, "WEB01", "info", "Operator note")
    sitrep_path = workspace.sitrep_path(engagement)
    sitrep_path.write_text(sitrep_path.read_text() + "\nmanual prose\n")
    workspace.set_target_detail(
        engagement, "WEB01", "Status", "active", transparent=True
    )
    # The latest snapshot no longer matches, so the change is its own step.
    workspace.undo_last_change(engagement, expected=workspace.last_change(engagement))
    assert _status(workspace, engagement) == "new"
    assert "manual prose" in workspace.read(engagement)


def test_unrelated_mutation_keeps_credential_file_inodes(workspace, engagement):
    workspace.add_credential(engagement, "alice", "synthetic", "password")
    paths = list((engagement / "credentials").glob("*.txt"))
    before = {path: path.stat().st_ino for path in paths}
    workspace.add_task(engagement, "ENGAGEMENT", "Review evidence")
    assert before == {path: path.stat().st_ino for path in paths}


def test_manual_domain_and_password_backslashes_survive(workspace, engagement):
    workspace.add_credential(engagement, r"ACME\alice", r"p\word", "password")
    note = engagement / "SITREP.md"
    note.write_text(
        note.read_text()
        .replace(r"ACME\\alice", r"ACME\alice")
        .replace(r"p\\word", r"p\word")
    )
    workspace.add_task(engagement, "ENGAGEMENT", "Review evidence")
    row = sitrep.read_global(workspace.read(engagement), "CREDENTIALS")[0]
    assert row[1:4] == [r"ACME\alice", "password", r"p\word"]
    assert (engagement / "credentials/creds.txt").read_text() == "ACME\\alice:p\\word\n"


def test_operations_tasks_cleanup_and_credentials(workspace, engagement):
    workspace.add_target(engagement, "WEB01", "192.0.2.10")
    workspace.add_event(engagement, "WEB01", "success", "Obtained shell", "via web")
    task = workspace.add_task(engagement, "WEB01", "Enumerate SMB", "after pivot")
    workspace.complete_task(engagement, task)
    cleanup = workspace.add_cleanup(engagement, "WEB01", "Remove payload")
    workspace.complete_cleanup(engagement, cleanup)
    credential = workspace.add_credential(
        engagement, "ACME\\alice", "p:a|ss\\word", "password", "WEB01"
    )
    workspace.confirm_credential(
        engagement, credential, "WEB01", "user", "SMB", "validated"
    )

    text = workspace.read(engagement)
    assert sitrep.read_events(text)[0].summary == "Obtained shell"
    tasks = sitrep.read_tasks(text, "TODO")
    assert tasks[0].identifier == task
    assert tasks[0].complete
    assert sitrep.read_tasks(text, "CLEANUP")[0].complete
    credential_row = sitrep.read_global(text, "CREDENTIALS")[0]
    assert credential_row[5] == "WEB01 · SMB · user"
    assert credential_row[7]
    assert credential_row[8] == "[WEB01 / SMB] validated"
    details = workspace.target_details(engagement, "WEB01")
    assert details["Access"][0] == "user"
    assert details["Principal"][0] == "ACME\\alice"
    assert (
        engagement / "credentials/creds.txt"
    ).read_text() == "ACME\\alice:p:a|ss\\word\n"
    assert (engagement / "credentials/passwords.txt").read_text() == "p:a|ss\\word\n"


def test_completed_task_ids_are_not_reused(workspace, engagement):
    first = workspace.add_task(engagement, "ENGAGEMENT", "First task")
    workspace.complete_task(engagement, first)
    second = workspace.add_task(engagement, "ENGAGEMENT", "Second task")
    assert (first, second) == ("T001", "T002")


def test_tasks_can_be_completed_manually_and_reopened(workspace, engagement):
    identifier = workspace.add_task(engagement, "ENGAGEMENT", "Review evidence")
    path = engagement / "SITREP.md"
    path.write_text(
        path.read_text().replace(f"- [ ] {identifier}:", f"- [x] {identifier}:")
    )
    assert sitrep.read_tasks(workspace.read(engagement), "TODO")[0].complete
    workspace.reopen_task(engagement, identifier)
    task = sitrep.read_tasks(workspace.read(engagement), "TODO")[0]
    assert not task.complete
    assert task.completed_at == ""


def test_external_sitrep_is_canonical_and_workspace_link_is_strict(tmp_path):
    notes = tmp_path / "notes"
    notes.mkdir()
    settings = Settings(
        workspace=tmp_path / "workspace",
        config_file=tmp_path / "config.toml",
        sitrep_root=notes,
    )
    workspace = Workspace(settings)
    engagement = workspace.create_engagement("ACME")
    link = engagement / "SITREP.md"
    physical = notes / "ACME/SITREP.md"
    assert link.is_symlink()
    assert link.resolve() == physical
    workspace.add_event(engagement, "ENGAGEMENT", "info", "Started")
    assert sitrep.read_events(physical.read_text())[0].summary == "Started"
    assert physical.stat().st_mode & 0o777 == 0o600

    image = tmp_path / "CleanShot proof @2x.png"
    image.write_bytes(b"\x89PNG\r\n\x1a\nproof")
    workspace.add_event(
        engagement,
        "ENGAGEMENT",
        "success",
        "Captured proof",
        images=[image],
    )
    assert (notes / "ACME/images/CleanShot proof @2x.png").is_file()
    assert "(<images/CleanShot proof @2x.png>)" in physical.read_text()

    link.unlink()
    outside = tmp_path / "outside.md"
    outside.write_text(physical.read_text())
    os.symlink(outside, link)
    assert not workspace.is_engagement(engagement)


def test_external_sitrep_collision_preserves_existing_notes(tmp_path):
    notes = tmp_path / "notes"
    existing = notes / "ACME"
    existing.mkdir(parents=True)
    sentinel = existing / "keep.md"
    sentinel.write_text("operator notes\n")
    workspace = Workspace(
        Settings(
            workspace=tmp_path / "workspace",
            config_file=tmp_path / "config.toml",
            sitrep_root=notes,
        )
    )
    with pytest.raises(ConflictError, match="already exist"):
        workspace.create_engagement("ACME")
    assert sentinel.read_text() == "operator notes\n"
    assert not (tmp_path / "workspace/ACME").exists()


def test_external_sitrep_requires_a_real_configured_root(tmp_path):
    notes = tmp_path / "missing-notes"
    workspace = Workspace(
        Settings(
            workspace=tmp_path / "workspace",
            config_file=tmp_path / "config.toml",
            sitrep_root=notes,
        )
    )
    with pytest.raises(SafetyError, match="configured SITREP root"):
        workspace.create_engagement("ACME")
    assert not (tmp_path / "workspace/ACME").exists()


def test_mutation_refuses_intervening_editor_change(workspace, engagement, monkeypatch):
    original = sitrep.append_event

    def concurrent_edit(text, event):
        (engagement / "SITREP.md").write_text(text + "\nexternal edit\n")
        return original(text, event)

    monkeypatch.setattr(sitrep, "append_event", concurrent_edit)
    with pytest.raises(ConflictError, match="another editor"):
        workspace.add_event(engagement, "ENGAGEMENT", "info", "Started")
    assert workspace.read(engagement).endswith("external edit\n")


def test_image_copy_is_removed_when_event_commit_conflicts(
    workspace, engagement, tmp_path, monkeypatch
):
    image = tmp_path / "proof.png"
    image.write_bytes(b"\x89PNG\r\n\x1a\nproof")
    original = sitrep.append_event

    def concurrent_edit(text, event):
        (engagement / "SITREP.md").write_text(text + "\nexternal edit\n")
        return original(text, event)

    monkeypatch.setattr(sitrep, "append_event", concurrent_edit)
    with pytest.raises(ConflictError, match="another editor"):
        workspace.add_event(
            engagement,
            "ENGAGEMENT",
            "success",
            "Captured proof",
            images=[image],
        )
    assert not (engagement / "images/proof.png").exists()


def test_capture_inspection_and_image_attachment(
    workspace, engagement, tmp_path, monkeypatch
):
    workspace.add_target(engagement, "WEB01", "192.0.2.10")
    evidence = engagement / "captures/WEB01/recon"
    evidence.mkdir(parents=True)
    (evidence / "scan.txt").write_text("result\n")
    payload = {
        "schema_version": 1,
        "capture": {
            "id": "11111111-2222-3333-4444-555555555555",
            "status": "completed",
            "effective_tool": "nmap",
            "path": "WEB01/recon/scan.txt",
            "command": "nmap -sV 192.0.2.10",
        },
    }
    monkeypatch.setattr(
        "tacmux.workspace.shutil.which", lambda name: f"/usr/bin/{name}"
    )
    monkeypatch.setattr(
        "tacmux.workspace.subprocess.run",
        lambda *args, **kwargs: subprocess.CompletedProcess(
            args[0], 0, json.dumps(payload), ""
        ),
    )
    capture = workspace.inspect_capture(engagement, "WEB01")
    image = tmp_path / "proof.png"
    image.write_bytes(b"\x89PNG\r\n\x1a\nproof")
    identifier = workspace.add_event(
        engagement,
        "WEB01",
        "success",
        "Service identified",
        capture=capture,
        images=[image],
    )
    event = sitrep.read_events(workspace.read(engagement))[0]
    assert event.identifier == identifier
    assert event.capture_id == payload["capture"]["id"]
    assert "![Service identified](<images/proof.png>)" in event.body
    assert "nmap -sV 192.0.2.10" in event.body
    assert (engagement / "images/proof.png").read_bytes() == image.read_bytes()

    with pytest.raises(ConflictError, match="already attached"):
        workspace.add_event(
            engagement, "WEB01", "success", "Duplicate", capture=capture
        )


def test_image_links_use_literal_angle_bracket_paths_for_obsidian(
    workspace, engagement, tmp_path
):
    image = tmp_path / "CleanShot 2026-09-02 at 23.55.07@2x.png"
    image.write_bytes(b"\x89PNG\r\n\x1a\nproof")

    workspace.add_event(
        engagement,
        "ENGAGEMENT",
        "success",
        "Captured proof",
        images=[image],
    )

    event = sitrep.read_events(workspace.read(engagement))[0]
    assert "(<images/CleanShot 2026-09-02 at 23.55.07@2x.png>)" in event.body
    assert "%20" not in event.body
    assert "%40" not in event.body


def test_capture_inspection_rejects_another_route(workspace, engagement, monkeypatch):
    workspace.add_target(engagement, "WEB01", "192.0.2.10")
    evidence = engagement / "captures/OTHER/recon"
    evidence.mkdir(parents=True)
    (evidence / "scan.txt").write_text("result\n")
    payload = {
        "capture": {
            "id": "capture-1",
            "status": "completed",
            "effective_tool": "nmap",
            "path": "OTHER/recon/scan.txt",
            "command": "nmap -sV 192.0.2.20",
        }
    }
    monkeypatch.setattr("tacmux.workspace.shutil.which", lambda _name: "/usr/bin/cap")
    monkeypatch.setattr(
        "tacmux.workspace.subprocess.run",
        lambda *args, **kwargs: subprocess.CompletedProcess(
            args[0], 0, json.dumps(payload), ""
        ),
    )

    with pytest.raises(ValidationError, match="another route"):
        workspace.inspect_capture(engagement, "WEB01")


def test_capture_inside_nocap_metadata_names_the_workaround(
    workspace, engagement, monkeypatch
):
    workspace.add_target(engagement, "LEGACY", "192.0.2.10")
    evidence = engagement / "captures/.nocap/recon"
    evidence.mkdir(parents=True)
    (evidence / "scan.txt").write_text("result\n")
    payload = {
        "capture": {
            "id": "capture-7",
            "status": "completed",
            "effective_tool": "nmap",
            "path": ".nocap/recon/scan.txt",
            "command": "nmap -sV 192.0.2.10",
        }
    }
    monkeypatch.setattr("tacmux.workspace.shutil.which", lambda _name: "/usr/bin/cap")
    monkeypatch.setattr(
        "tacmux.workspace.subprocess.run",
        lambda *args, **kwargs: subprocess.CompletedProcess(
            args[0], 0, json.dumps(payload), ""
        ),
    )

    with pytest.raises(ValidationError, match="cap inspect capture-7"):
        workspace.inspect_capture(engagement, "LEGACY", "capture-7")


def test_image_attachment_rejects_links_and_bad_signatures(
    workspace, engagement, tmp_path
):
    image = tmp_path / "proof.png"
    image.write_text("not an image")
    with pytest.raises(ValidationError, match="does not match"):
        workspace.add_event(
            engagement, "ENGAGEMENT", "info", "Bad image", images=[image]
        )

    real = tmp_path / "real.png"
    real.write_bytes(b"\x89PNG\r\n\x1a\nproof")
    linked = tmp_path / "linked.png"
    os.symlink(real, linked)
    with pytest.raises(ValidationError, match="missing or unsafe"):
        workspace.add_event(
            engagement, "ENGAGEMENT", "info", "Linked image", images=[linked]
        )

    unsafe_name = tmp_path / "proof#fragment.png"
    unsafe_name.write_bytes(b"\x89PNG\r\n\x1a\nproof")
    with pytest.raises(ValidationError, match="image filename"):
        workspace.add_event(
            engagement, "ENGAGEMENT", "info", "Unsafe name", images=[unsafe_name]
        )


def test_capture_event_has_no_empty_placeholders(workspace, engagement):
    capture = CaptureRecord("capture-1", "completed", "nmap", "ops/scan.txt", "nmap")
    identifier = workspace.add_event(
        engagement, "ENGAGEMENT", "success", "Discovery complete", capture=capture
    )
    event = next(
        value
        for value in sitrep.read_events(workspace.read(engagement))
        if value.identifier == identifier
    )
    assert event.body.startswith("#### Evidence")
    assert "_Not attached._" not in event.body
    assert "Draft findings" not in event.body and "_Add supporting" not in event.body


def test_hash_uses_first_colon_and_generated_files(workspace, engagement):
    workspace.add_credential(engagement, "alice", "aad3b435:31d6cfe0", "hash")
    assert (engagement / "credentials/users.txt").read_text() == "alice\n"
    assert (engagement / "credentials/hashes.txt").read_text() == "aad3b435:31d6cfe0\n"
    assert (engagement / "credentials/passwords.txt").read_text() == ""


def test_identity_mutation_validates_manual_edits_and_syncs_credentials(
    workspace, engagement
):
    text = workspace.read(engagement)
    rows = sitrep.read_global(text, "CREDENTIALS")
    rows.append(["C001", "alice", "password", "secret", "manual", "", "now", "", ""])
    (engagement / "SITREP.md").write_text(
        sitrep.write_global(text, "CREDENTIALS", rows)
    )
    os.chmod(engagement / "SITREP.md", 0o644)

    workspace.mutate(engagement, lambda value: value)

    assert (engagement / "credentials/creds.txt").read_text() == "alice:secret\n"
    assert (engagement / "SITREP.md").stat().st_mode & 0o777 == 0o600


def test_credential_confirmations_upsert_and_never_lower_target_access(
    workspace, engagement
):
    workspace.add_target(engagement, "WEB01", "192.0.2.10")
    workspace.add_target(engagement, "DB01", "192.0.2.20")
    credential = workspace.add_credential(
        engagement, "ACME\\alice", "secret", "password"
    )

    workspace.confirm_credential(
        engagement, credential, "WEB01", "user", "SMB", "first"
    )
    workspace.confirm_credential(
        engagement, credential, "WEB01", "admin", "SMB", "elevated"
    )
    workspace.confirm_credential(
        engagement, credential, "DB01", "authenticated", "MSSQL"
    )

    row = sitrep.read_global(workspace.read(engagement), "CREDENTIALS")[0]
    assert sitrep.parse_confirmed_access(row[5]) == [
        ("WEB01", "SMB", "admin"),
        ("DB01", "MSSQL", "authenticated"),
    ]
    assert row[8] == "[WEB01 / SMB] first; [WEB01 / SMB] elevated"
    assert workspace.target_details(engagement, "WEB01")["Access"][0] == "admin"
    assert (
        workspace.target_details(engagement, "WEB01")["Method/Path"][0]
        == f"Credential {credential} via SMB"
    )

    workspace.confirm_credential(
        engagement, credential, "WEB01", "user", "SSH", "also valid"
    )
    details = workspace.target_details(engagement, "WEB01")
    assert details["Access"][0] == "admin"
    assert details["Method/Path"][0] == f"Credential {credential} via SMB"


def test_confirmed_credentials_follow_rename_and_block_delete(workspace, engagement):
    workspace.add_target(engagement, "WEB01", "192.0.2.10")
    credential = workspace.add_credential(engagement, "alice", "secret", "password")
    workspace.confirm_credential(
        engagement, credential, "WEB01", "authenticated", "HTTPS", "validated"
    )

    workspace.rename_target(engagement, "WEB01", "APP01")
    row = sitrep.read_global(workspace.read(engagement), "CREDENTIALS")[0]
    assert row[5] == "APP01 · HTTPS · authenticated"
    assert row[8] == "[APP01 / HTTPS] validated"
    with pytest.raises(ConflictError, match="confirmed credentials"):
        workspace.delete_target(engagement, "APP01")


def test_manual_heading_rename_can_be_completed_safely(workspace, engagement):
    workspace.add_target(engagement, "WEB01", "192.0.2.10")
    credential = workspace.add_credential(engagement, "alice", "secret", "password")
    workspace.confirm_credential(
        engagement, credential, "WEB01", "user", "HTTPS", "validated"
    )
    workspace.add_event(
        engagement, "WEB01", "success", "WEB01 appears in historical prose"
    )
    workspace.add_task(engagement, "WEB01", "Review service")
    workspace.add_cleanup(engagement, "WEB01", "Remove test file")
    capture = engagement / "captures/WEB01/recon/evidence.txt"
    capture.parent.mkdir(parents=True)
    capture.write_text("evidence\n")

    path = engagement / "SITREP.md"
    path.write_text(path.read_text().replace("### WEB01\n", "### MAIL\n", 1))
    manually_renamed = workspace.read(engagement)
    problem = (
        "target identity mismatch: directory WEB01 has SITREP heading MAIL; "
        "restore the heading or run: tm target rename WEB01 MAIL"
    )
    assert workspace.validate(engagement) == [problem]
    with pytest.raises(ValidationError, match="tm target rename WEB01 MAIL"):
        workspace.target_details(engagement, "WEB01")

    with pytest.raises(ValidationError, match="tm target rename WEB01 MAIL"):
        workspace.repair_scaffolding(engagement, {"WEB01": "192.0.2.10"})
    assert workspace.read(engagement) == manually_renamed

    workspace.rename_target(engagement, "WEB01", "MAIL")
    updated = workspace.read(engagement)
    assert workspace.targets(engagement) == ["MAIL"]
    assert workspace.target_details(engagement, "MAIL")["Endpoint"][0] == "192.0.2.10"
    assert workspace.target_details(engagement, "MAIL")["Capture Route"][0] == "WEB01"
    assert capture.read_text() == "evidence\n"
    assert sitrep.read_events(updated)[0].target == "MAIL"
    assert sitrep.read_events(updated)[0].summary == "WEB01 appears in historical prose"
    assert sitrep.read_tasks(updated, "TODO")[0].target == "MAIL"
    assert sitrep.read_tasks(updated, "CLEANUP")[0].target == "MAIL"
    credential_row = sitrep.read_global(updated, "CREDENTIALS")[0]
    assert credential_row[5] == "MAIL · HTTPS · user"
    assert credential_row[8] == "[MAIL / HTTPS] validated"


def test_ambiguous_heading_drift_blocks_sync_and_rename(workspace, engagement):
    workspace.add_target(engagement, "OLD1", "192.0.2.10")
    workspace.add_target(engagement, "OLD2", "192.0.2.20")
    path = engagement / "SITREP.md"
    changed = path.read_text().replace("### OLD1\n", "### NEW1\n", 1)
    changed = changed.replace("### OLD2\n", "### NEW2\n", 1)
    path.write_text(changed)

    with pytest.raises(ValidationError, match="directories missing SITREP headings"):
        workspace.repair_scaffolding(engagement, {})
    with pytest.raises(ValidationError, match="target identity mismatch"):
        workspace.rename_target(engagement, "OLD1", "NEW1")
    assert workspace.read(engagement) == changed
    assert workspace.targets(engagement) == ["OLD1", "OLD2"]


def test_confirmation_delimiters_are_reserved(workspace, engagement):
    with pytest.raises(ValidationError, match="cannot contain"):
        workspace.add_target(engagement, "WEB;01", "192.0.2.10")
    workspace.add_target(engagement, "WEB01", "192.0.2.10")
    credential = workspace.add_credential(engagement, "alice", "secret", "password")
    with pytest.raises(ValidationError, match="service cannot contain"):
        workspace.confirm_credential(
            engagement, credential, "WEB01", "user", "SMB·ADMIN"
        )


@pytest.mark.parametrize("name", ["ops", "Engagement", ".nocap", ".NoCap"])
def test_reserved_target_names_are_refused(workspace, engagement, name):
    with pytest.raises(ValidationError, match="reserved target name"):
        workspace.add_target(engagement, name, "192.0.2.10")
    workspace.add_target(engagement, "WEB01", "192.0.2.10")
    with pytest.raises(ValidationError, match="reserved target name"):
        workspace.rename_target(engagement, "WEB01", name)
    assert workspace.targets(engagement) == ["WEB01"]


@pytest.mark.parametrize("route", [".nocap", ".NOCAP", "ops"])
def test_capture_route_cannot_name_reserved_directory(workspace, engagement, route):
    workspace.add_target(engagement, "WEB01", "192.0.2.10")
    with pytest.raises(ValidationError, match="reserved capture route"):
        workspace.set_target_detail(engagement, "WEB01", "Capture Route", route)
    assert workspace.target_details(engagement, "WEB01")["Capture Route"][0] == "WEB01"


def test_obstructed_capture_route_is_reported_without_freezing_writes(
    workspace, engagement
):
    workspace.add_target(engagement, "WEB01", "192.0.2.10")
    workspace.add_target(engagement, "WEB02", "192.0.2.11")
    (engagement / "captures/WEB01").write_text("stray\n")
    (engagement / "captures/blocked").write_text("stray\n")

    assert workspace.capture_route_problems(engagement) == [
        "WEB01 capture route is not a directory: captures/WEB01; "
        "move the file aside or run tm target update WEB01 route NEW"
    ]
    assert workspace.validate(engagement) == []
    workspace.add_event(engagement, "WEB02", "info", "Unrelated entry saves")
    workspace.add_event(engagement, "WEB01", "info", "Its own entry saves too")
    with pytest.raises(ValidationError, match="not a directory: captures/blocked"):
        workspace.set_target_detail(engagement, "WEB02", "Capture Route", "blocked")
    with pytest.raises(ValidationError, match="not a directory: captures/blocked"):
        workspace.add_target(engagement, "blocked", "192.0.2.12")
    assert workspace.targets(engagement) == ["WEB01", "WEB02"]
    (engagement / "captures/blocked").unlink()
    workspace.set_target_detail(engagement, "WEB01", "Capture Route", "WEB01-alt")
    assert workspace.capture_route_problems(engagement) == []


def test_blocked_nocap_metadata_directory_is_reported_only(workspace, engagement):
    workspace.add_target(engagement, "WEB01", "192.0.2.10")
    metadata = engagement / "captures/.nocap"
    if metadata.is_dir():
        metadata.rmdir()
    metadata.write_text("not a directory\n")

    assert workspace.capture_route_problems(engagement) == [
        "captures/.nocap is not a directory; NOCAP cannot record any capture "
        "in this engagement"
    ]
    workspace.add_event(engagement, "WEB01", "info", "Writes still save")


def test_obstructed_route_hint_quotes_the_target(workspace, engagement):
    workspace.add_target(engagement, "WEB EAST", "192.0.2.10")
    (engagement / "captures/WEB EAST").write_text("stray\n")
    assert workspace.capture_route_problems(engagement) == [
        "WEB EAST capture route is not a directory: captures/WEB EAST; "
        "move the file aside or run tm target update 'WEB EAST' route NEW"
    ]


def test_rename_leaves_a_file_blocked_route_behind(workspace, engagement):
    workspace.add_target(engagement, "OLD", "192.0.2.10")
    (engagement / "captures/OLD").write_text("stray\n")

    workspace.rename_target(engagement, "OLD", "NEW")
    assert workspace.target_details(engagement, "NEW")["Capture Route"][0] == "NEW"
    assert (engagement / "captures/OLD").read_text() == "stray\n"
    assert not (engagement / "captures/NEW").exists()
    assert workspace.capture_route_problems(engagement) == []


def _legacy_nocap_target(workspace, engagement):
    """A target named .nocap, as TACMUX accepted before the name was reserved."""
    workspace.add_target(engagement, "LEGACY", "192.0.2.10")
    workspace.add_target(engagement, "WEB02", "192.0.2.11")
    (engagement / "targets/LEGACY").rename(engagement / "targets/.nocap")
    path = workspace.sitrep_path(engagement)
    text = sitrep.rename_target(path.read_text(), "LEGACY", ".nocap")
    path.write_text(sitrep.set_detail(text, ".nocap", "Capture Route", ".nocap"))


@pytest.mark.parametrize("metadata", [["lock"], []])
def test_legacy_nocap_target_keeps_shared_metadata_through_rename(
    workspace, engagement, metadata
):
    _legacy_nocap_target(workspace, engagement)
    nocap = engagement / "captures/.nocap"
    nocap.mkdir(exist_ok=True)
    for name in metadata:
        (nocap / name).write_text("held\n")

    assert workspace.validate(engagement) == []
    assert (
        "reserved capture route .nocap"
        in workspace.capture_route_problems(engagement)[0]
    )
    workspace.add_event(engagement, "WEB02", "info", "Unrelated entry saves")

    workspace.rename_target(engagement, ".nocap", "LEGACY")
    assert workspace.target_details(engagement, "LEGACY")["Capture Route"][0] == (
        "LEGACY"
    )
    assert workspace.capture_route_problems(engagement) == []
    assert nocap.is_dir()
    for name in metadata:
        assert (nocap / name).read_text() == "held\n"
    assert not (engagement / "captures/LEGACY").exists()


def test_target_delete_refuses_history_then_removes_mistake(workspace, engagement):
    workspace.add_target(engagement, "KEEP", "192.0.2.10")
    workspace.add_event(engagement, "KEEP", "info", "Observed service")
    with pytest.raises(ConflictError, match="operations log"):
        workspace.delete_target(engagement, "KEEP")

    workspace.add_target(engagement, "MISTAKE", "192.0.2.11")
    workspace.delete_target(engagement, "MISTAKE")
    assert not (engagement / "targets/MISTAKE").exists()
    assert "MISTAKE" not in {
        section.name for section in sitrep.target_sections(workspace.read(engagement))
    }


def test_target_rename_keeps_route_after_capture(workspace, engagement):
    workspace.add_target(engagement, "OLD", "192.0.2.20")
    capture = engagement / "captures/OLD/recon"
    capture.mkdir(parents=True)
    (capture / "evidence.txt").write_text("evidence")
    workspace.rename_target(engagement, "OLD", "NEW")
    assert workspace.target_details(engagement, "NEW")["Capture Route"][0] == "OLD"
    assert capture.is_dir()


def test_capture_route_cannot_silently_orphan_existing_files(workspace, engagement):
    workspace.add_target(engagement, "WEB01", "192.0.2.20")
    capture = engagement / "captures/WEB01/recon"
    capture.mkdir(parents=True)
    (capture / "evidence.txt").write_text("evidence")
    with pytest.raises(ValidationError, match="unassigned capture route"):
        workspace.set_target_detail(engagement, "WEB01", "Capture Route", "DIFFERENT")


@pytest.mark.parametrize(
    ("reported", "expected"),
    [
        ("web.example.test (192.0.2.10)", "192.0.2.10"),
        ("WEB.EXAMPLE.TEST (192.0.2.10)", "web.example.test."),
        ("2001:db8::10", "2001:db8:0:0::10"),
    ],
)
def test_nmap_report_matches_hostnames_and_normalized_ips(reported, expected):
    rows = parse_nmap_ports(
        f"Nmap scan report for {reported}\n22/tcp open ssh OpenSSH\n",
        expected_endpoints=[expected],
    )
    assert rows == [["22", "tcp", "open", "ssh", "OpenSSH"]]


SMB_WINDOWS = """Host script results:
| smb-security-mode:
|   account_used: guest
|_  message_signing: disabled (dangerous, but default)
| smb-os-discovery: 
|   OS: Windows Server 2016 Standard 14393 (Windows Server 2016 Standard 6.3)
|   Computer name: DC01
|_  System time: 2026-11-04T12:00:00-08:00
"""
SMB_SAMBA = """Host script results:
| smb-os-discovery: 
|   OS: Windows 6.1 (Samba 4.7.6-Ubuntu)
|_  Computer name: files
"""


@pytest.mark.parametrize(
    ("report", "expected"),
    [
        (
            "22/tcp open ssh\nService Info: OS: Linux; CPE: cpe:/o:linux:linux_kernel\n",
            "Linux",
        ),
        (
            "Service Info: Host: DC01; OS: Windows; CPE: cpe:/o:microsoft:windows\n",
            "Windows",
        ),
        (
            "Service Info: OS: Windows\n" + SMB_WINDOWS,
            "Windows Server 2016 Standard 14393",
        ),
        (SMB_WINDOWS, "Windows Server 2016 Standard 14393"),
        (
            "Service Info: OS: Linux; CPE: cpe:/o:linux:linux_kernel\n" + SMB_SAMBA,
            "Linux",
        ),
        (SMB_SAMBA, ""),
        ("Service Info: OS: Linux\nService Info: OS: Windows\n", ""),
        ("Service Info: OSs: Unix, Linux; CPE: cpe:/o:linux:linux_kernel\n", ""),
        ("22/tcp open ssh OpenSSH\n", ""),
    ],
)
def test_parse_nmap_os(report, expected):
    assert parse_nmap_os(report) == expected


def test_merge_ports_fills_only_an_empty_os(workspace, engagement):
    workspace.add_target(engagement, "WEB01", "192.0.2.10")
    rows = [["22", "tcp", "open", "ssh", "OpenSSH"]]
    workspace.merge_ports(engagement, "WEB01", rows, "Linux")
    assert workspace.target_details(engagement, "WEB01")["OS"][0] == "Linux"
    workspace.merge_ports(engagement, "WEB01", rows, "Windows")
    assert workspace.target_details(engagement, "WEB01")["OS"][0] == "Linux"


def test_parse_and_merge_nmap_ports_preserves_notes(workspace, engagement):
    workspace.add_target(engagement, "WEB01", "192.0.2.10")
    rows = parse_nmap_ports(
        "22/tcp open ssh OpenSSH 9.2\n53/udp open domain dnsmasq\nnot-a-port\n"
    )
    assert rows == [
        ["22", "tcp", "open", "ssh", "OpenSSH 9.2"],
        ["53", "udp", "open", "domain", "dnsmasq"],
    ]
    workspace.merge_ports(engagement, "WEB01", rows)
    text = workspace.read(engagement)
    current = sitrep.read_target(text, "WEB01", "PORTS")
    current[0][6] = "banner checked"
    workspace.mutate(
        engagement, lambda value: sitrep.write_target(value, "WEB01", "PORTS", current)
    )
    workspace.merge_ports(
        engagement, "WEB01", [["22", "tcp", "open", "ssh", "OpenSSH 9.3"]]
    )
    updated = sitrep.read_target(workspace.read(engagement), "WEB01", "PORTS")
    assert updated[0][4] == "OpenSSH 9.3"
    assert updated[0][6] == "banner checked"


def test_linked_target_is_not_inventory(workspace, engagement, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    os.symlink(outside, engagement / "targets/LINK")
    assert workspace.targets(engagement) == []


def test_invalid_status_is_rejected(workspace, engagement):
    workspace.add_target(engagement, "WEB01", "192.0.2.10")
    with pytest.raises(ValidationError, match="status"):
        workspace.set_target_detail(engagement, "WEB01", "Status", "maybe")


def test_sync_restores_absent_empty_global_and_port_tables(workspace, engagement):
    workspace.add_target(engagement, "WEB01", "192.0.2.10")
    text = workspace.read(engagement)
    todo_start = text.index("<!-- TACMUX:TODO:START -->")
    todo_end = text.index("<!-- TACMUX:TODO:END -->") + len("<!-- TACMUX:TODO:END -->")
    text = text[:todo_start] + text[todo_end:]
    port_start = text.index("<!-- TACMUX:PORTS:START -->")
    port_end = text.index("<!-- TACMUX:PORTS:END -->") + len(
        "<!-- TACMUX:PORTS:END -->"
    )
    (engagement / "SITREP.md").write_text(text[:port_start] + text[port_end:])

    assert workspace.repair_scaffolding(engagement, {}) == []
    repaired = workspace.read(engagement)
    assert sitrep.read_tasks(repaired, "TODO") == []
    assert sitrep.read_target(repaired, "WEB01", "PORTS") == []


def test_sync_repairs_scaffolding_and_reports_reference_problems(workspace, engagement):
    text = workspace.read(engagement)
    text = sitrep.write_tasks(
        text,
        "TODO",
        [sitrep.Task("T001", "MISSING", "Review missing host")],
    )
    (engagement / "SITREP.md").write_text(text)

    assert workspace.repair_scaffolding(engagement, {}) == [
        "todo references missing target: MISSING"
    ]


def test_smb_os_match_stays_inside_its_own_script_block():
    report = (
        "| smb-os-discovery: \n"
        "|   Computer name: FILES\n"
        "| other-script: \n"
        "|   OS: Linux 5.x\n"
        "Service Info: OS: Windows\n"
    )
    assert parse_nmap_os(report) == "Windows"
