from __future__ import annotations

import os

import pytest

from tacmux import __version__, sitrep
from tacmux.cli import main
from tacmux.workspace import CaptureRecord


def _configure(monkeypatch, settings):
    monkeypatch.setenv("TACMUX_WORKSPACE", str(settings.workspace))
    monkeypatch.setenv("TACMUX_CONFIG", str(settings.config_file))


def test_version_help_and_unknown(monkeypatch, settings, capsys):
    _configure(monkeypatch, settings)
    assert main(["version"]) == 0
    assert __version__ in capsys.readouterr().out
    assert main(["help"]) == 0
    assert "tm log" in capsys.readouterr().out
    assert main(["unknown"]) == 1
    assert "unknown command" in capsys.readouterr().err


def test_prompt_eof_is_a_clean_cancel(monkeypatch, settings, capsys):
    _configure(monkeypatch, settings)
    monkeypatch.setattr(
        "builtins.input", lambda _prompt: (_ for _ in ()).throw(EOFError)
    )
    assert main(["init"]) == 130
    assert "cancelled" in capsys.readouterr().err


def test_cli_operational_flow(monkeypatch, settings, workspace, engagement, capsys):
    _configure(monkeypatch, settings)
    monkeypatch.chdir(engagement)
    monkeypatch.setattr("builtins.input", lambda _prompt="": "n")  # open session? no
    assert main(["target", "add", "WEB01", "192.0.2.10"]) == 0
    assert "Open it with: tm switch (WEB01)" in capsys.readouterr().out
    monkeypatch.chdir(engagement / "targets/WEB01")
    assert main(["log", "partial", "Shell", "drops"]) == 0
    assert main(["done", "Obtained", "shell"]) == 0
    assert main(["todo", "add", "Enumerate", "SMB"]) == 0
    assert main(["cleanup", "add", "Remove", "payload"]) == 0
    assert main(["history", "WEB01"]) == 0
    output = capsys.readouterr().out
    assert "Shell drops" in output
    assert "Obtained shell" in output
    text = workspace.read(engagement)
    assert len(sitrep.read_events(text)) == 2
    assert sitrep.read_tasks(text, "TODO")[0].target == "WEB01"


def test_cli_capture_image_and_reopen_workflow(
    monkeypatch, settings, workspace, engagement, tmp_path, capsys
):
    _configure(monkeypatch, settings)
    monkeypatch.chdir(engagement)
    capture = CaptureRecord(
        "capture-1", "completed", "nmap", "ops/recon/scan.txt", "nmap -sV"
    )
    monkeypatch.setattr(
        "tacmux.workspace.Workspace.inspect_capture", lambda *_args: capture
    )
    image = tmp_path / "proof.png"
    image.write_bytes(b"\x89PNG\r\n\x1a\nproof")
    assert main(["done", "-c", "-i", str(image), "Service", "validated"]) == 0
    event = sitrep.read_events(workspace.read(engagement))[0]
    assert event.capture_id == "capture-1"
    assert "images/proof.png" in event.body

    assert main(["todo", "add", "Draft", "finding"]) == 0
    identifier = sitrep.read_tasks(workspace.read(engagement), "TODO")[0].identifier
    assert main(["todo", "done", identifier]) == 0
    assert main(["todo", "reopen", identifier]) == 0
    assert not sitrep.read_tasks(workspace.read(engagement), "TODO")[0].complete
    assert "Logged E001" in capsys.readouterr().out


def test_cli_target_export_all_multi_select_and_none(
    monkeypatch, settings, workspace, engagement, capsys
):
    _configure(monkeypatch, settings)
    workspace.add_target(engagement, "WEB01", "192.0.2.10")
    workspace.add_target(engagement, "DB01", "192.0.2.20")
    monkeypatch.chdir(engagement)

    assert main(["target", "export", "--all"]) == 0
    assert (engagement / "targets.txt").read_text().splitlines() == [
        "192.0.2.20",
        "192.0.2.10",
    ]

    monkeypatch.setattr("tacmux.cli.choose", lambda *_args, **_kwargs: "select")
    monkeypatch.setattr("tacmux.cli.choose_many", lambda *_args, **_kwargs: ["WEB01"])
    assert main(["target", "export"]) == 0
    assert (engagement / "targets.txt").read_text() == "192.0.2.10\n"

    assert main(["target", "export", "--none"]) == 0
    assert (engagement / "targets.txt").read_text() == ""
    assert "Wrote 0 target(s)" in capsys.readouterr().out


def test_cli_ports_pipe(monkeypatch, settings, workspace, engagement, capsys):
    _configure(monkeypatch, settings)
    workspace.add_target(engagement, "WEB01", "192.0.2.10")
    monkeypatch.chdir(engagement)

    class Input:
        def isatty(self):
            return False

        def read(self):
            return "445/tcp open microsoft-ds Windows Server\n"

    monkeypatch.setattr("sys.stdin", Input())
    assert main(["ports", "add", "WEB01"]) == 0
    assert "Imported 1 port" in capsys.readouterr().out
    assert (
        sitrep.read_target(workspace.read(engagement), "WEB01", "PORTS")[0][0] == "445"
    )


def test_port_import_fills_empty_os_in_the_same_change(
    monkeypatch, settings, workspace, engagement, tmp_path, capsys
):
    _configure(monkeypatch, settings)
    workspace.add_target(engagement, "DC01", "192.0.2.10")
    workspace.add_target(engagement, "WEB01", "192.0.2.11")
    workspace.set_target_detail(engagement, "WEB01", "OS", "Linux")
    monkeypatch.chdir(engagement)
    source = tmp_path / "dc01.nmap"
    source.write_text(
        "Nmap scan report for 192.0.2.10\n"
        "445/tcp open microsoft-ds?\n"
        "Service Info: Host: DC01; OS: Windows; CPE: cpe:/o:microsoft:windows\n"
    )
    before = workspace.read(engagement)
    assert main(["ports", "add", "DC01", str(source)]) == 0
    assert "Updated DC01 OS: Windows (from Nmap)" in capsys.readouterr().out
    text = workspace.read(engagement)
    assert sitrep.details_map(text, "DC01")["OS"][0] == "Windows"
    assert sitrep.read_target(text, "DC01", "PORTS")[0][0] == "445"
    # Ports and OS are one SITREP change: one undo step restores both.
    assert workspace.last_change(engagement)[1]["before"] == before

    # A recorded OS is the operator's: Nmap never overwrites it.
    source.write_text(source.read_text().replace("192.0.2.10", "192.0.2.11"))
    assert main(["ports", "add", "WEB01", str(source)]) == 0
    assert "OS" not in capsys.readouterr().out
    assert workspace.target_details(engagement, "WEB01")["OS"][0] == "Linux"


@pytest.mark.parametrize(
    "reports",
    [
        "Nmap scan report for 192.0.2.20\n445/tcp open microsoft-ds\n",
        "Nmap scan report for 192.0.2.10\n22/tcp open ssh\nNmap scan report for 192.0.2.20\n445/tcp open microsoft-ds\n",
    ],
)
def test_port_import_rejects_wrong_or_multiple_hosts(
    monkeypatch, settings, workspace, engagement, tmp_path, reports
):
    _configure(monkeypatch, settings)
    workspace.add_target(engagement, "WEB01", "192.0.2.10")
    source = tmp_path / "scan.txt"
    source.write_text(reports)
    monkeypatch.chdir(engagement)
    before = workspace.read(engagement)
    assert main(["ports", "add", "WEB01", str(source)]) == 1
    assert workspace.read(engagement) == before
    assert not list((engagement / "targets/WEB01/scans").iterdir())


def test_full_credential_and_event_editor(
    monkeypatch, settings, workspace, engagement, capsys
):
    _configure(monkeypatch, settings)
    monkeypatch.chdir(engagement)
    secret = "a" * 32 + ":" + "b" * 32
    credential = workspace.add_credential(engagement, r"ACME\alice", secret, "hash")
    assert main(["creds", "view", credential]) == 0
    assert secret in capsys.readouterr().out
    event = workspace.add_event(engagement, "ENGAGEMENT", "info", "Evidence review")
    opened = []
    monkeypatch.setattr(
        "tacmux.cli.open_editor",
        lambda _settings, path, line: opened.append((path, line)),
    )
    assert main(["log", "edit", event]) == 0
    path, line = opened[0]
    assert "Evidence review" in path.read_text().splitlines()[line - 1]
    assert main(["log", "edit", "E999"]) == 1
    assert len(opened) == 1


def test_explicit_capture_id_passed_to_inspector(
    monkeypatch, settings, workspace, engagement
):
    _configure(monkeypatch, settings)
    monkeypatch.chdir(engagement)
    seen = []

    def inspect(root, target, selector):
        seen.append((root, target, selector))
        return CaptureRecord(
            selector, "completed", "printf", "ops/proof.txt", "printf proof"
        )

    monkeypatch.setattr(
        workspace.__class__, "inspect_capture", lambda self, *args: inspect(*args)
    )
    assert main(["done", "--capture-id", "capture-older", "Recorded proof"]) == 0
    assert seen == [(engagement, "ENGAGEMENT", "capture-older")]


def test_switcher_keeps_healthy_engagement_accessible(
    monkeypatch, settings, workspace, engagement, capsys
):
    from tacmux.cli import _switch
    from tacmux.tmux import Session, TmuxService

    workspace.add_target(engagement, "WEB01", "192.0.2.10")
    note = engagement / "SITREP.md"
    note.write_text(note.read_text().replace("### WEB01\n", "### MAIL\n"))
    healthy = workspace.create_engagement("HEALTHY")
    workspace.add_target(healthy, "GOOD", "192.0.2.20")
    missing = workspace.create_engagement("MISSING")
    (missing / "SITREP.md").unlink()
    tmux = TmuxService(settings)
    monkeypatch.setattr(tmux, "sessions", lambda: [])

    def choose(choices, _prompt, *, fill=False):
        assert fill  # the switcher fills its Prefix+E popup
        assert any("HEALTHY / GOOD" in display for display, _ in choices)
        return next(value for display, value in choices if "HEALTHY / GOOD" in display)

    monkeypatch.setattr("tacmux.cli.choose", choose)
    monkeypatch.setattr(
        tmux, "start", lambda root, target: Session("test", root, target)
    )
    monkeypatch.setattr(tmux, "attach", lambda session: 0)
    assert _switch(settings, workspace, tmux) == 0
    assert "MISSING unavailable" in capsys.readouterr().err
    assert missing in workspace.engagement_candidates()


def test_health_reports_marked_workspace_with_missing_note(
    monkeypatch, settings, workspace, engagement, capsys
):
    _configure(monkeypatch, settings)
    (engagement / "SITREP.md").unlink()
    assert main(["health"]) == 1
    assert "not a TACMUX v3 engagement" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("version", "accepted"), [("2.3.2", False), ("2.3.3", True), ("2.10.0", True)]
)
def test_health_requires_route_safe_nocap(
    monkeypatch, settings, workspace, tmp_path, capsys, version, accepted
):
    _configure(monkeypatch, settings)
    bin_dir = tmp_path / "fake-bin"
    bin_dir.mkdir()
    cap = bin_dir / "cap"
    cap.write_text(f"#!/bin/sh\necho 'nocap {version}'\n")
    cap.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}:{os.environ['PATH']}")
    main(["health"])
    out = capsys.readouterr().out
    assert f"nocap {version}" in out
    assert ("needs NOCAP 2.3.3 or newer" in out) is not accepted


def test_cli_credential_first_colon(monkeypatch, settings, workspace, engagement):
    _configure(monkeypatch, settings)
    monkeypatch.chdir(engagement)
    assert main(["creds", "add", "hash", "alice:aad3:31d6"]) == 0
    assert (engagement / "credentials/hashes.txt").read_text() == "aad3:31d6\n"


def test_cli_credential_view_alias(
    monkeypatch, settings, workspace, engagement, capsys
):
    _configure(monkeypatch, settings)
    workspace.add_credential(engagement, "alice", "secret", "password")
    monkeypatch.chdir(engagement)
    assert main(["creds", "view"]) == 0
    assert "alice" in capsys.readouterr().out


def test_cli_confirms_credential_without_exposing_secret_in_target_status(
    monkeypatch, settings, workspace, engagement, capsys
):
    _configure(monkeypatch, settings)
    workspace.add_target(engagement, "WEB01", "192.0.2.10")
    credential = workspace.add_credential(
        engagement, "alice", "do-not-print", "password"
    )
    monkeypatch.chdir(engagement)

    assert (
        main(
            [
                "creds",
                "confirm",
                credential,
                "WEB01",
                "user",
                "SSH",
                "shell access",
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert main(["status", "WEB01"]) == 0
    output = capsys.readouterr().out
    assert "Confirmed Credentials" in output
    assert "alice" in output
    assert "do-not-print" not in output


def test_cli_updates_target_details_and_guards_live_identity_fields(
    monkeypatch, settings, workspace, engagement, capsys
):
    _configure(monkeypatch, settings)
    workspace.add_target(engagement, "WEB01", "192.0.2.10")
    monkeypatch.chdir(engagement)

    assert main(["target", "update", "WEB01", "os", "Linux"]) == 0
    assert main(["target", "update", "WEB01", "role", "mail server"]) == 0
    assert main(["target", "update", "WEB01", "role", "--clear"]) == 0
    details = workspace.target_details(engagement, "WEB01")
    assert details["OS"][0] == "Linux"
    assert details["Role"][0] == ""

    monkeypatch.setattr("tacmux.tmux.TmuxService.target_running", lambda *_: True)
    monkeypatch.setattr(
        "tacmux.cli.confirm", lambda *_a, **_k: False
    )  # decline restart
    assert main(["target", "update", "WEB01", "endpoint", "192.0.2.11"]) == 1
    assert "stop WEB01 first" in capsys.readouterr().err


def test_sync_prompts_for_missing_target_section(
    monkeypatch, settings, workspace, engagement
):
    _configure(monkeypatch, settings)
    (engagement / "targets/MANUAL").mkdir()
    monkeypatch.chdir(engagement)
    monkeypatch.setattr("tacmux.cli.ask", lambda _label: "192.0.2.30")
    assert main(["sitrep", "sync"]) == 0
    assert workspace.target_details(engagement, "MANUAL")["Endpoint"][0] == "192.0.2.30"


def test_sync_refuses_manual_heading_rename_before_prompting(
    monkeypatch, settings, workspace, engagement, capsys
):
    _configure(monkeypatch, settings)
    workspace.add_target(engagement, "WEB01", "192.0.2.10")
    path = engagement / "SITREP.md"
    changed = path.read_text().replace("### WEB01\n", "### MAIL\n", 1)
    path.write_text(changed)
    monkeypatch.chdir(engagement)

    def unexpected_prompt(_label):
        raise AssertionError("sync prompted before checking target identity")

    monkeypatch.setattr("tacmux.cli.ask", unexpected_prompt)
    assert main(["sitrep", "sync"]) == 1
    assert "tm target rename WEB01 MAIL" in capsys.readouterr().err
    assert workspace.read(engagement) == changed


def test_completion_values_are_contextual_and_never_print_secrets(
    monkeypatch, settings, workspace, engagement, capsys
):
    _configure(monkeypatch, settings)
    workspace.add_target(engagement, "WEB01", "192.0.2.10")
    credential = workspace.add_credential(
        engagement, "alice", "do-not-complete-this", "password"
    )
    task = workspace.add_task(engagement, "WEB01", "Enumerate SMB")
    cleanup = workspace.add_cleanup(engagement, "WEB01", "Remove payload")
    monkeypatch.chdir(engagement)

    assert main(["_complete", "engagement"]) == 0
    assert capsys.readouterr().out.splitlines() == ["ACME"]
    assert main(["_complete", "target"]) == 0
    assert capsys.readouterr().out.splitlines() == ["WEB01"]
    assert main(["_complete", "credential"]) == 0
    credential_output = capsys.readouterr().out
    assert credential_output.splitlines() == [credential]
    assert "do-not-complete-this" not in credential_output
    assert main(["_complete", "todo"]) == 0
    assert capsys.readouterr().out.splitlines() == [task]
    assert main(["_complete", "cleanup"]) == 0
    assert capsys.readouterr().out.splitlines() == [cleanup]
    assert main(["_complete", "sitrep"]) == 0
    assert {"log", "cleanup", "WEB01"} <= set(capsys.readouterr().out.splitlines())
