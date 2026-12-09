"""Lean operator CLI and private tmux hook entrypoints."""

from __future__ import annotations

import getpass
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
from typing import Mapping, Sequence

from . import __version__, sitrep
from .config import Settings, load_settings
from .context import Context, resolve
from .discovery import create_reviewed_targets, review_candidates, run_host_discovery
from .errors import Cancelled, NonInteractiveError, TacmuxError, ValidationError
from .help import USAGE, command_help, known_help_topics, wants_help
from .hooks import LogController, clipboard_copy, status_segment
from .interaction import (
    can_prompt,
    forced_noninteractive,
    require_terminal,
    ask,
    choose,
    choose_many,
    confirm,
    edit_text,
    format_table,
    open_editor,
)
from .tmux import TmuxService
from .vocab import (
    ACCESS_ALIASES,
    FIELD_ALIASES,
    LOG_OUTCOME_SHORTCUTS,
    OUTCOME_ALIASES,
    STATUS_ALIASES,
    AmbiguousWordError,
    is_word,
    match_word,
)
from .workspace import (
    ACCESS_LEVELS,
    OUTCOMES,
    TARGET_STATUSES,
    Workspace,
    parse_host_candidates,
    parse_nmap_os,
    parse_nmap_ports,
    raise_access,
)


def _settings_services() -> tuple[Settings, Workspace, TmuxService]:
    settings = load_settings()
    return settings, Workspace(settings), TmuxService(settings)


def _completion_values(arguments: Sequence[str]) -> int:
    """Print newline-delimited, non-secret values for shell completion."""
    if len(arguments) != 1:
        return 0
    kind = arguments[0]
    settings, workspace, tmux = _settings_services()
    try:
        if kind == "engagement":
            values = [root.name for root in workspace.engagements()]
        else:
            context = resolve(settings, tmux, allow_picker=False)
            targets = workspace.targets(context.root)
            if kind == "target":
                values = targets
            elif kind == "sitrep":
                values = [
                    "context",
                    "targets",
                    "credentials",
                    "todo",
                    "cleanup",
                    "log",
                    "notes",
                    *targets,
                ]
            elif kind == "credential":
                values = [
                    row[0]
                    for row in sitrep.read_global(
                        workspace.read(context.root), "CREDENTIALS"
                    )
                ]
            elif kind == "event":
                values = [
                    event.identifier
                    for event in sitrep.read_events(workspace.read(context.root))
                ]
            elif kind in {"todo", "cleanup"}:
                tasks = sitrep.read_tasks(workspace.read(context.root), kind.upper())
                values = [task.identifier for task in tasks if not task.complete]
            elif kind == "port":
                text = workspace.read(context.root)
                values = [
                    row[0]
                    for target in ([context.target] if context.target else targets)
                    for row in sitrep.read_target(text, target, "PORTS")
                ]
            elif kind in {"todo_done", "cleanup_done"}:
                name = kind.removesuffix("_done").upper()
                tasks = sitrep.read_tasks(workspace.read(context.root), name)
                values = [task.identifier for task in tasks if task.complete]
            else:
                values = []
    except (TacmuxError, OSError, ValueError):
        values = []
    for value in values:
        print(value)
    return 0


def _target_choice(workspace: Workspace, root: Path, default: str = "") -> str:
    targets = workspace.targets(root)
    return choose([(name, name) for name in targets], "Target> ", default=default)


def _recent_target(workspace: Workspace, root: Path) -> str:
    targets = set(workspace.targets(root))
    for event in reversed(sitrep.read_events(workspace.read(root))):
        if event.target in targets:
            return event.target
    return ""


def _record_target(workspace: Workspace, context: Context, *, interactive: bool) -> str:
    # Inside a target session the entry belongs to that target; only the
    # operations session needs to ask which target (or ENGAGEMENT) it is for.
    if context.target or not interactive:
        return context.target or "ENGAGEMENT"
    default = context.target or _recent_target(workspace, context.root) or "ENGAGEMENT"
    choices = [("ENGAGEMENT", "ENGAGEMENT")]
    choices.extend((name, name) for name in workspace.targets(context.root))
    return choose(choices, "Record for> ", default=default)


def resolve_word(
    word: str,
    choices: Sequence[str],
    aliases: Mapping[str, str] | None,
    label: str,
) -> str:
    """Match a vocabulary word; on ambiguity open a picker pre-filtered with it."""
    try:
        return match_word(word, choices, aliases, label)
    except AmbiguousWordError as exc:
        options = exc.candidates or tuple(choices)
        return choose(
            [(value, value) for value in options],
            f"{label.capitalize()}> ",
            query=word if exc.candidates else "",
        )


SESSION_SEPARATOR = "\x1f"


def _session_choices(workspace: Workspace, tmux: TmuxService) -> list[tuple[str, str]]:
    live = {
        (str(session.root.resolve()), session.target): session
        for session in tmux.sessions()
    }
    from .notes import folder_label

    groups: list[tuple[tuple[int, str], list[tuple[str, str]]]] = []
    separator = SESSION_SEPARATOR
    for root in workspace.engagement_candidates():
        if not workspace.is_engagement(root):
            print(
                f"tacmux: {root.name} unavailable; check its SITREP location "
                "(tm health)",
                file=sys.stderr,
            )
            continue
        choices: list[tuple[str, str]] = []
        tag = f"[{folder_label(workspace, root)}]"
        ops_key = (str(root.resolve()), "")
        state = "LIVE" if ops_key in live else "STOP"
        any_live = state == "LIVE"
        open_targets = False
        choices.append((f"{state:4}  {root.name} / OPS  {tag}", f"{root}{separator}"))
        for target in workspace.targets(root):
            try:
                details = workspace.target_details(root, target)
            except (TacmuxError, OSError, ValueError) as exc:
                print(
                    f"tacmux: {root.name} / {target} unavailable: {exc}",
                    file=sys.stderr,
                )
                continue
            key = (str(root.resolve()), target)
            state = "LIVE" if key in live else "STOP"
            any_live = any_live or state == "LIVE"
            open_targets = open_targets or details["Status"][0] != "complete"
            endpoint = details["Endpoint"][0]
            choices.append(
                (
                    f"{state:4}  {root.name} / {target}  {endpoint}  {tag}",
                    f"{root}{separator}{target}",
                )
            )
        rank = 0 if any_live else 1 if open_targets or len(choices) == 1 else 2
        groups.append(((rank, root.name.casefold()), choices))
    groups.sort(key=lambda group: group[0])
    return [choice for _, choices in groups for choice in choices]


def _attach_selection(tmux: TmuxService, selected: str) -> int:
    root_value, _, target = selected.partition(SESSION_SEPARATOR)
    session = tmux.start(Path(root_value), target)
    return tmux.attach(session)


def _switch(settings: Settings, workspace: Workspace, tmux: TmuxService) -> int:
    selected = choose(_session_choices(workspace, tmux), "Session> ", fill=True)
    return _attach_selection(tmux, selected)


VERB_FIRST = {
    "add": frozenset({"ports", "target", "creds", "todo", "cleanup"}),
    "update": frozenset({"target"}),
}

SHELL_COMMANDS = frozenset(
    {"zsh", "bash", "sh", "dash", "fish", "tmux", "-zsh", "-bash"}
)


def _snapshot(
    settings: Settings,
    workspace: Workspace,
    tmux: TmuxService,
    root: Path,
    target: str,
    *,
    shells: bool = True,
) -> tuple[list[Path], list[Path]]:
    """Write readable copies of the target's pane logs, then copy shell logs.

    Readable copies are rendered from the raw pane logs only, so output from a
    period when logging was off (prefix+T) never reaches disk. prefix+S still
    saves an exact capture of one pane on request.
    """
    from .render import refresh_readable

    saved: list[Path] = []
    try:
        saved = refresh_readable(root, target)
    except OSError as exc:
        print(f"tacmux: readable logs failed: {exc}", file=sys.stderr)
    copied = _collect_shells(settings, workspace, root, target) if shells else []
    return saved, copied


def _collect_shells(
    settings: Settings, workspace: Workspace, root: Path, target: str
) -> list[Path]:
    """Copy shell-handler (penelope) session logs for the target's endpoint."""
    if not target or not settings.shell_log_dirs:
        return []
    from .integrations import collect_shell_logs

    try:
        details = workspace.target_details(root, target)
        return collect_shell_logs(
            root,
            details["Capture Route"][0] or target,
            details["Endpoint"][0],
            settings.shell_log_dirs,
        )
    except (OSError, TacmuxError) as exc:
        print(f"tacmux: shell-log copy failed: {exc}", file=sys.stderr)
        return []


def _route(workspace: Workspace, root: Path, target: str) -> str:
    if not target:
        return "ops"
    return workspace.target_details(root, target)["Capture Route"][0] or target


def _journal_rows(root: Path, target: str) -> list[dict[str, str]]:
    from .journal import read_rows

    rows = read_rows(root / "logs" / "commands.tsv")
    if not target:
        return rows
    folder = str(root / "targets" / target)
    return [
        row
        for row in rows
        if row["target"] == target
        or (not row["target"] and (row["cwd"] + "/").startswith(folder + "/"))
    ]


def _journal_text(rows: Sequence[Mapping[str, str]]) -> str:
    from datetime import datetime, timezone

    lines = []
    for row in rows:
        try:
            moment = datetime.fromtimestamp(int(row["epoch"]), timezone.utc)
            stamp = moment.strftime("%m-%d %H:%M:%S")
        except ValueError:
            stamp = row["epoch"]
        mark = "  " if row["exit"] == "0" else f"✗{row['exit']}"
        lines.append(f"{stamp}Z {row['seconds']:>7}s {mark:4} {row['command']}")
    return "\n".join(lines) + "\n"


def _events_text(events: Sequence[sitrep.Event]) -> str:
    blocks = []
    for event in events:
        header = (
            f"{event.identifier}  {event.timestamp}  {event.target}  "
            f"{event.outcome}  {event.summary}"
        )
        body = event.body.strip()
        blocks.append(
            header
            + (
                "\n" + "\n".join(f"    {line}" for line in body.splitlines())
                if body
                else ""
            )
        )
    return "\n\n".join(blocks) + "\n"


def _open_image(path: Path) -> None:
    opener = shutil.which("xdg-open")
    if opener and (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        subprocess.Popen(
            [opener, str(path)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        return
    print(f"Screenshot: {path}")


def _page(path: Path | None = None, text: str = "") -> None:
    argv = shlex.split(os.environ.get("PAGER") or "less -R") or ["less", "-R"]
    if path is not None:
        subprocess.run([*argv, str(path)], check=False)
    else:
        subprocess.run(argv, input=text, text=True, check=False)


def _tail(path: Path, count: int = 15) -> str:
    try:
        with path.open("rb") as stream:
            stream.seek(0, os.SEEK_END)
            stream.seek(max(0, stream.tell() - 4096))
            text = stream.read().decode("utf-8", errors="replace")
    except OSError:
        return ""
    lines = [
        "".join(character if character.isprintable() else " " for character in line)
        for line in text.splitlines()[-count:]
    ]
    return "\\n".join(line.replace("\\", "\\\\") for line in lines)


def _evidence_command(
    settings: Settings,
    workspace: Workspace,
    tmux: TmuxService,
    arguments: Sequence[str],
) -> int:
    """One view of everything recorded for a target (or the engagement)."""
    from datetime import datetime, timezone

    from .render import (
        exact_captures,
        log_target,
        raw_logs,
        readable_path,
        refresh_readable,
    )

    context = resolve(settings, tmux)
    root = context.root
    target = arguments[0] if arguments else context.target
    target = workspace.canonical_target(root, target) if target else ""
    scope = target or None
    targets = [target] if target else workspace.targets(root)
    refreshed = refresh_readable(root, scope)
    copied = [
        path
        for name in targets
        for path in _collect_shells(settings, workspace, root, name)
    ]
    readable = [
        readable_path(raw)
        for raw in raw_logs(root)
        if (scope is None or log_target(raw) == target) and readable_path(raw).is_file()
    ]
    readable.sort(key=lambda path: path.stat().st_mtime, reverse=True)
    exact = [
        path
        for path in exact_captures(root)
        if scope is None or log_target(path) == target
    ]
    exact.sort(key=lambda path: path.stat().st_mtime, reverse=True)
    journal = _journal_rows(root, target)
    routes = [_route(workspace, root, name) for name in targets]
    if not target:
        routes.append("ops")
    shells = sorted(
        path
        for route in routes
        for path in (root / "captures" / route / "shells").rglob("*.log")
        if path.is_file() and not path.is_symlink()
    )
    captures = sorted(
        path
        for route in routes
        for path in (root / "captures" / route).rglob("*")
        if path.is_file()
        and not path.is_symlink()
        and "shells" not in path.relative_to(root / "captures" / route).parts
    )
    shots = sorted(
        path
        for name in targets
        for path in (root / "targets" / name / "screenshots").glob("*.png")
    )
    events = [
        event
        for event in sitrep.read_events(workspace.read(root))
        if not target or event.target == target
    ]
    failed_events = sum(event.outcome == "failed" for event in events)
    failed_commands = sum(row["exit"] not in {"0", ""} for row in journal)

    def when(path: Path) -> str:
        moment = datetime.fromtimestamp(path.stat().st_mtime, timezone.utc)
        return moment.strftime("%m-%d %H:%MZ")

    print(f"{root.name} / {target or 'all targets'} evidence")
    print(f"  SITREP events   {len(events)} ({failed_events} failed)")
    print(
        f"  Commands        {len(journal)} in logs/commands.tsv ({failed_commands} non-zero)"
    )
    print(
        f"  Pane logs       {len(readable)} readable .txt under logs/"
        + (f" ({len(refreshed)} refreshed)" if refreshed else "")
    )
    print(f"  Exact captures  {len(exact)} scrollback_*.log (Prefix+S)")
    print(
        f"  Shell logs      {len(shells)} under captures/*/shells/"
        + (f" ({len(copied)} new)" if copied else "")
    )
    print(f"  Captures        {len(captures)} under captures/ (cap timeline)")
    print(f"  Screenshots     {len(shots)} under targets/*/screenshots/")
    if not can_prompt():
        return 0
    choices: list[tuple[str, str, str]] = []
    if events:
        choices.append(
            (
                f"📋 SITREP entries ({len(events)})",
                "\x1fevents",
                "Operations Log entries for this scope, oldest first",
            )
        )
    if journal:
        choices.append(
            (f"⌨  Commands ({len(journal)})", "\x1fjournal", "Command journal")
        )
    for path in readable:
        choices.append((f"▤  {when(path)}  {path.name}", str(path), _tail(path)))
    for path in exact:
        choices.append((f"📌 {when(path)}  {path.name}", str(path), _tail(path)))
    for path in reversed(shells):
        label = f"{path.parent.name}/{path.name}"
        choices.append((f"⌁  {when(path)}  {label}", str(path), _tail(path)))
    for path in reversed(captures):
        label = str(path.relative_to(root / "captures"))
        choices.append((f"⇣  {when(path)}  {label}", str(path), _tail(path)))
    for path in reversed(shots):
        label = str(path.relative_to(root / "targets"))
        choices.append(
            (f"🖼  {when(path)}  {label}", str(path), "Opens in your image viewer")
        )
    if not choices:
        return 0
    while True:
        try:
            selected = choose(choices, "Evidence> ", preview_window="down,45%,wrap")
        except ValidationError:
            return 0
        if selected == "\x1fjournal":
            _page(text=_journal_text(journal))
        elif selected == "\x1fevents":
            _page(text=_events_text(events))
        elif selected.endswith(".png"):
            _open_image(Path(selected))
        else:
            _page(Path(selected))


def _report_snapshot(root: Path, saved: Sequence[Path], copied: Sequence[Path]) -> None:
    if saved:
        print(f"Readable logs  {len(saved)} → logs/…/*.txt")
    if copied:
        print(f"Shell logs  {len(copied)} new file(s) → captures/…/shells/")


OPS_WORDS = frozenset({"ops", "engagement"})


def _session_target(workspace: Workspace, root: Path, word: str) -> str:
    """A target name, or "" for the operations session (OPS / ENGAGEMENT)."""
    if word.casefold() in OPS_WORDS:
        return ""
    return workspace.canonical_target(root, word)


def _snap_command(
    settings: Settings,
    workspace: Workspace,
    tmux: TmuxService,
    arguments: Sequence[str],
) -> int:
    context = resolve(settings, tmux)
    if arguments:
        target = _session_target(workspace, context.root, arguments[0])
    else:
        target = context.target
    saved, copied = _snapshot(settings, workspace, tmux, context.root, target)
    if not saved and not copied:
        print("Readable logs and shell logs are up to date.")
    _report_snapshot(context.root, saved, copied)
    return 0


def _stop(workspace: Workspace, tmux: TmuxService, arguments: Sequence[str]) -> int:
    context = resolve(tmux.settings, tmux)
    if arguments:
        target = _session_target(workspace, context.root, arguments[0])
    else:
        target = context.target
    if not target and not arguments and tmux.current_context()[0] is None:
        live = [
            session
            for session in tmux.sessions()
            if session.root.resolve() == context.root.resolve()
        ]
        if len(live) == 1:
            target = live[0].target
        elif len(live) > 1:
            selected = choose(
                [
                    (
                        session.target or "OPS",
                        session.target,
                    )
                    for session in live
                ],
                "Stop> ",
            )
            target = selected
    if tmux.settings.snapshot_on_stop and tmux.has_session(
        tmux.session_name(context.root, target)
    ):
        saved, copied = _snapshot(tmux.settings, workspace, tmux, context.root, target)
        _report_snapshot(context.root, saved, copied)
    tmux.stop(context.root, target)
    print(f"Stopped {target or 'OPS'}")
    return 0


def _offer_session(tmux: TmuxService, root: Path, target: str) -> int:
    """Offer to open a new target's session now (switch inside tmux, attach outside)."""
    canonical = Workspace(tmux.settings).canonical_target(root, target)
    if can_prompt() and confirm(f"Open {canonical}'s session now?", default=True):
        return tmux.attach(tmux.start(root, canonical))
    print(f"Open it with: tm switch ({canonical})")
    return 0


TARGET_ACTIONS = ("add", "update", "export", "rename", "delete", "list")
TARGET_ACTION_ALIASES = {"status": "list", "ls": "list", "show": "list"}


def _target_command(
    settings: Settings,
    workspace: Workspace,
    tmux: TmuxService,
    arguments: Sequence[str],
) -> int:
    context = resolve(settings, tmux)
    if arguments:
        if not is_word(arguments[0], TARGET_ACTIONS, TARGET_ACTION_ALIASES):
            raise ValidationError(
                "target requires add, update, export, rename, delete, or list"
            )
        action = match_word(
            arguments[0], TARGET_ACTIONS, TARGET_ACTION_ALIASES, "target action"
        )
        rest = list(arguments[1:])
    else:
        # Bare `tm target`: show the targets, then offer the actions.
        _print_status(workspace, tmux, Context(context.root, ""))
        if not can_prompt():
            return 0
        print()
        action = choose(
            [
                ("➕ Add a target", "add"),
                ("✎  Update a field", "update"),
                ("✏  Rename (stopped targets)", "rename"),
                ("🗑  Delete (stopped targets)", "delete"),
                ("⇪  Export (scope file / hosts lines)", "export"),
            ],
            "Target> ",
        )
        rest = []
    if action == "list":
        _print_status(workspace, tmux, Context(context.root, ""))
        return 0
    if action == "add":
        name = rest[0] if rest else ask("Target name")
        endpoint = rest[1] if len(rest) > 1 else ask("Endpoint")
        workspace.add_target(context.root, name, endpoint)
        print(f"Created {name}: {context.root / 'targets' / name}")
        return _offer_session(tmux, context.root, name)
    if action == "export":
        return _export_targets(workspace, context, rest)
    if (
        action == "update"
        and rest
        and not workspace.target_exists(context.root, rest[0])
        and is_word(rest[0], tuple(TARGET_DETAIL_FIELDS), FIELD_ALIASES)
    ):
        # "tm target update access admin" inside a target session.
        rest = [context.target or _target_choice(workspace, context.root), *rest]
    old = rest[0] if rest else context.target
    if not old:
        old = _target_choice(workspace, context.root)
    old = workspace.canonical_target(context.root, old)
    if action == "update":
        return _update_target(workspace, tmux, context, old, rest[1:])
    tmux.require_stopped(context.root, old)
    if action == "rename":
        new = rest[1] if len(rest) > 1 else ask("New target name")
        workspace.rename_target(context.root, old, new)
        print(f"Renamed {old} to {new}")
        return 0
    confirmation = ask(
        f"Type {old} to permanently delete its directory", required=False
    )
    if confirmation != old:
        raise ValidationError("target deletion cancelled")
    workspace.delete_target(context.root, old)
    print(f"Deleted {old}")
    return 0


def _export_targets(
    workspace: Workspace, context: Context, arguments: Sequence[str]
) -> int:
    available = workspace.targets(context.root)
    if arguments:
        if arguments == ["--all"]:
            selected = available
        elif arguments in (["--none"], ["--clear"]):
            selected = []
        elif any(value.startswith("--") for value in arguments):
            raise ValidationError(
                "target export supports --all, --none, or target names"
            )
        else:
            selected = list(arguments)
    else:
        mode = choose(
            [
                (f"All targets ({len(available)})", "all"),
                ("Select targets", "select"),
                ("None (write an empty targets.txt)", "none"),
            ],
            "Target list> ",
            default="all",
        )
        if mode == "all":
            selected = available
        elif mode == "none":
            selected = []
        else:
            choices = []
            for target in available:
                endpoint = workspace.target_details(context.root, target)["Endpoint"][0]
                choices.append((f"{target:24} {endpoint}", target))
            selected = choose_many(choices, "Targets> ")
    path, count = workspace.write_target_list(context.root, selected)
    print(f"Wrote {count} target(s): {path}")
    return 0


TARGET_DETAIL_FIELDS = {
    "endpoint": "Endpoint",
    "network": "Network",
    "status": "Status",
    "hostnames": "Hostnames",
    "role": "Role",
    "os": "OS",
    "access": "Access",
    "principal": "Principal",
    "method": "Method/Path",
    "route": "Capture Route",
}
REQUIRED_TARGET_FIELDS = {"Endpoint", "Status", "Capture Route"}
STOPPED_ONLY_TARGET_FIELDS = {"Endpoint", "Capture Route"}


PRIMARY_TARGET_FIELDS = ("status", "access", "principal", "method", "os", "hostnames")


def _interactive_target_value(field: str, current: str) -> str:
    if field == "Status":
        return choose(
            [(value, value) for value in TARGET_STATUSES],
            "Status> ",
            default=current,
        )
    if field == "Access":
        return choose(
            [(value, value) for value in ACCESS_LEVELS],
            "Access> ",
            default=current,
        )
    if field == "OS":
        selected = choose(
            [
                ("Linux", "Linux"),
                ("Windows", "Windows"),
                ("macOS", "macOS"),
                ("Other", "other"),
                ("Clear", ""),
            ],
            "OS> ",
            default=current,
        )
        return ask("OS") if selected == "other" else selected
    if current and field not in REQUIRED_TARGET_FIELDS:
        mode = choose(
            [("Set or update value", "set"), ("Clear current value", "clear")],
            f"{field}> ",
            default="set",
        )
        if mode == "clear":
            return ""
    return ask(
        field,
        default=current,
        required=field in REQUIRED_TARGET_FIELDS,
        prefill=True,
    )


def _choose_target_field(details: Mapping[str, tuple[str, str]]) -> str:
    def row(key: str) -> tuple[str, str]:
        label = TARGET_DETAIL_FIELDS[key]
        return (f"{label:14} {details[label][0] or '-'}", key)

    selected = choose(
        [*(row(key) for key in PRIMARY_TARGET_FIELDS), ("More…", "")],
        "Target field> ",
    )
    if selected:
        return selected
    return choose(
        [row(key) for key in TARGET_DETAIL_FIELDS if key not in PRIMARY_TARGET_FIELDS],
        "Target field> ",
    )


def _typed_target_value(field: str, value: str) -> str:
    if field == "Status":
        return resolve_word(value, TARGET_STATUSES, STATUS_ALIASES, "status")
    if field == "Access":
        return resolve_word(value, ACCESS_LEVELS, ACCESS_ALIASES, "access")
    return value


def _update_target(
    workspace: Workspace,
    tmux: TmuxService,
    context: Context,
    target: str,
    arguments: Sequence[str],
) -> int:
    details = workspace.target_details(context.root, target)
    if arguments:
        field_key, *value_parts = arguments
        key = resolve_word(
            field_key, tuple(TARGET_DETAIL_FIELDS), FIELD_ALIASES, "target field"
        )
        field = TARGET_DETAIL_FIELDS[key]
        if not value_parts:
            value = _interactive_target_value(field, details[field][0])
        elif value_parts == ["--clear"]:
            if field in REQUIRED_TARGET_FIELDS:
                raise ValidationError(f"{field} cannot be cleared")
            value = ""
        else:
            value = _typed_target_value(field, " ".join(value_parts))
    else:
        field = TARGET_DETAIL_FIELDS[_choose_target_field(details)]
        value = _interactive_target_value(field, details[field][0])
    restart = False
    if field in STOPPED_ONLY_TARGET_FIELDS and tmux.target_running(
        context.root, target
    ):
        current_root, current_target = tmux.current_context()
        inside = (
            current_root is not None
            and current_root.resolve() == context.root.resolve()
            and current_target == target
        )
        if field == "Endpoint" and not inside and can_prompt():
            restart = confirm(
                f"{target}'s session is running. Save its logs and restart it with "
                f"{value}? (its shells and tunnels end)",
                default=True,
            )
        if not restart:
            tmux.require_stopped(context.root, target)
    if restart:
        saved, copied = _snapshot(tmux.settings, workspace, tmux, context.root, target)
        _report_snapshot(context.root, saved, copied)
        tmux.stop(context.root, target)
    old = details[field][0]
    workspace.set_target_detail(context.root, target, field, value)
    print(f"Updated {target} {field}: {value or '-'}")
    if restart:
        tmux.start(context.root, target)
        print(f"Restarted {target} with TARGET={value}; open it with tm switch.")
    if field == "Endpoint" and old != value and details["Hostnames"][0].strip():
        _copy_hosts_line(tmux, value, details["Hostnames"][0].split())
    return 0


HOSTS_NAME = re.compile(r"^[A-Za-z0-9._-]+$")

# Keep the existing inode/permissions and change only the requested aliases.
# Matching shell tokens with sed would also match comments or drop other aliases.
HOSTS_UPDATE = """import sys
path, endpoint, *names = sys.argv[1:]
wanted = {name.lower() for name in names}
with open(path, "r+", newline="") as hosts:
    lines = []
    for line in hosts.read().splitlines(keepends=True):
        body, marker, comment = line.partition("#")
        fields = body.split()
        aliases = [name for name in fields[1:] if name.lower() not in wanted]
        if len(aliases) == len(fields[1:]):
            lines.append(line)
        elif aliases:
            suffix = " #" + comment.rstrip("\\r\\n") if marker else ""
            lines.append(fields[0] + "\\t" + " ".join(aliases) + suffix + "\\n")
        elif marker:
            lines.append("#" + comment.rstrip("\\r\\n") + "\\n")
    text = "".join(lines)
    if text and not text.endswith("\\n"):
        text += "\\n"
    if endpoint:  # an empty endpoint only removes the names
        text += " ".join([endpoint, *names]) + "\\n"
    hosts.seek(0)
    hosts.write(text)
    hosts.truncate()
"""


def _hosts_command(endpoint: str, names: Sequence[str]) -> str:
    """One paste: replace these names, preserving other aliases and comments."""
    add = f"echo {shlex.quote(' '.join([endpoint, *names]))} | sudo tee -a /etc/hosts"
    if not names or not all(HOSTS_NAME.match(name) for name in names):
        return add
    return shlex.join(
        ["sudo", "python3", "-c", HOSTS_UPDATE, "/etc/hosts", endpoint, *names]
    )


def _copy_command(tmux: TmuxService | None, command: str, summary: str) -> None:
    """Copy a long command; show its effect, or the command if copying failed."""
    try:
        # clipboard_copy raises only when no clipboard exists; a failing copy
        # tool returns nonzero instead.
        copied = clipboard_copy(tmux, command.encode()) == 0
    except TacmuxError:
        copied = False
    if copied:
        print(f"Copied: {summary} (paste to run)")
    else:
        print(f"{summary}: {command}")


def _copy_hosts_line(tmux: TmuxService, endpoint: str, names: Sequence[str]) -> None:
    line = " ".join([endpoint, *names])
    _copy_command(
        tmux,
        _hosts_command(endpoint, names),
        f"/etc/hosts → {line}; preserves other aliases and comments",
    )


def _copy_hosts_removal(tmux: TmuxService, names: Sequence[str]) -> None:
    if not all(HOSTS_NAME.match(name) for name in names):
        print(f"Remove {' '.join(names)} from /etc/hosts by hand.")
        return
    command = shlex.join(
        ["sudo", "python3", "-c", HOSTS_UPDATE, "/etc/hosts", "", *names]
    )
    _copy_command(
        tmux,
        command,
        f"remove {' '.join(names)} from /etc/hosts; keeps other aliases and comments",
    )


def _print_status(
    workspace: Workspace, tmux: TmuxService, context: Context, target: str = ""
) -> None:
    text = workspace.read(context.root)
    target = target or context.target
    if not target:
        rows = []
        for name in workspace.targets(context.root):
            details = workspace.target_details(context.root, name)
            rows.append(
                [
                    name,
                    details["Endpoint"][0],
                    details["Status"][0],
                    details["OS"][0] or "-",
                    details["Access"][0],
                    "LIVE" if tmux.target_running(context.root, name) else "-",
                ]
            )
        print(f"{context.root.name}\n")
        print(
            format_table(
                ("Target", "Endpoint", "Status", "OS", "Access", "Session"), rows
            )
        )
        return
    target = workspace.canonical_target(context.root, target)
    details = sitrep.read_target(text, target, "DETAILS")
    print(f"{context.root.name} / {target}")
    print(f"Session: {'LIVE' if tmux.target_running(context.root, target) else '-'}\n")
    print(format_table(sitrep.DETAILS, details))
    sections: list[tuple[str, tuple[str, ...], list[list[str]]]] = [
        ("Ports", sitrep.PORTS, sitrep.read_target(text, target, "PORTS")),
    ]
    confirmed_credentials: list[list[str]] = []
    for row in sitrep.read_global(text, "CREDENTIALS"):
        for confirmed_target, service, access in sitrep.parse_confirmed_access(row[5]):
            if confirmed_target == target:
                confirmed_credentials.append(
                    [row[0], row[1], row[2], service, access, row[7], row[8]]
                )
    sections.append(
        (
            "Confirmed Credentials",
            (
                "ID",
                "Principal",
                "Type",
                "Service",
                "Access",
                "Last Confirmed (UTC)",
                "Notes",
            ),
            confirmed_credentials,
        )
    )
    for name, label in (("TODO", "TODO"), ("CLEANUP", "Cleanup")):
        sections.append(
            (
                label,
                sitrep.TASKS,
                [
                    task.row()
                    for task in sitrep.read_tasks(text, name)
                    if task.target == target
                ],
            )
        )
    events = [
        event.row() for event in sitrep.read_events(text) if event.target == target
    ][-10:]
    sections.append(("Recent Operations", sitrep.NARRATIVE, events))
    for label, headers, rows in sections:
        print(f"\n{label}")
        print(format_table(headers, rows) if rows else "-")


def _sitrep_command(
    settings: Settings,
    workspace: Workspace,
    tmux: TmuxService,
    arguments: Sequence[str],
) -> int:
    context = resolve(settings, tmux)
    if arguments == ["sync"]:
        text = workspace.read(context.root)
        missing = workspace.syncable_missing_targets(context.root, text)
        if sitrep.uses_legacy_format(text):
            if not confirm(
                "Convert Narrative and task tables to the Operations Log/checklists?"
            ):
                raise ValidationError("SITREP upgrade cancelled")
            backup = workspace.upgrade_sitrep(context.root)
            if backup:
                print(f"Upgraded SITREP; backup: {backup}")
            text = workspace.read(context.root)
            missing = workspace.syncable_missing_targets(context.root, text)
        endpoints = {name: ask(f"Endpoint for {name}") for name in missing}
        problems = workspace.repair_scaffolding(context.root, endpoints)
        if problems:
            print("SITREP requires review:")
            for problem in problems:
                print(f"- {problem}")
            return 1
        print("SITREP is consistent")
        return 0
    section = arguments[0] if arguments else ""
    text = workspace.read(context.root)
    line = sitrep.heading_line(text, section) if section else None
    open_editor(settings, workspace.sitrep_path(context.root), line)
    workspace.mutate(context.root, lambda value: value)
    return 0


def _last_command(root: Path) -> str:
    """This pane's latest journaled command, skipping TACMUX's own."""
    from .journal import read_rows

    pane = os.environ.get("TMUX_PANE", "")
    for row in reversed(read_rows(root / "logs" / "commands.tsv")):
        command = row["command"].strip()
        if pane and row["pane"] and row["pane"] != pane:
            continue
        words = [word for word in command.split() if "=" not in word.split("/")[0]]
        if not words or words[0] in {"tm", "tacmux"} or words[:2] == ["cap", "grab"]:
            continue
        return command
    return ""


def _log_command(
    settings: Settings,
    workspace: Workspace,
    tmux: TmuxService,
    arguments: Sequence[str],
    *,
    forced_outcome: str = "",
) -> int:
    context = resolve(settings, tmux)
    if arguments and arguments[0] == "edit" and not forced_outcome:
        if len(arguments) > 2 or (
            len(arguments) == 2 and not re.fullmatch(r"E\d{3,}", arguments[1])
        ):
            raise ValidationError("log edit accepts an optional event ID such as E001")
        return _sitrep_command(
            settings, workspace, tmux, [arguments[1] if len(arguments) == 2 else "log"]
        )
    words = list(arguments)
    capture_requested = False
    screenshot = False
    capture_selector = ""
    use_last = False
    images: list[Path] = []
    position = 0
    while position < len(words):
        value = words[position]
        if value == "--":
            del words[position]
            break
        if value == "--capture-id":
            if position + 1 >= len(words) or not words[position + 1].strip():
                raise ValidationError("--capture-id requires a NOCAP capture ID")
            capture_requested = True
            capture_selector = words[position + 1]
            del words[position : position + 2]
            continue
        if value in {"-c", "--capture"}:
            capture_requested = True
            words.pop(position)
            continue
        if value in {"-s", "--screenshot"}:
            screenshot = True
            words.pop(position)
            continue
        if value in {"-l", "--last"}:
            use_last = True
            words.pop(position)
            continue
        if value in {"-i", "--image"}:
            if position + 1 >= len(words):
                raise ValidationError(f"{value} requires an image path")
            images.append(Path(words[position + 1]))
            del words[position : position + 2]
            continue
        position += 1
    interactive = not words
    target = _record_target(workspace, context, interactive=interactive)
    code = ""
    notes = ""
    if forced_outcome:
        outcome = forced_outcome
    elif interactive:
        outcome = choose(
            [(value, value) for value in OUTCOMES], "Outcome> ", default="info"
        )
    else:
        first = words[0]
        explicit = first if first in OUTCOMES else LOG_OUTCOME_SHORTCUTS.get(first, "")
        outcome = explicit or "info"
        if explicit:
            words = words[1:]
            interactive = not words
    last = _last_command(context.root) if (interactive or use_last) else ""
    if interactive:
        summary = ask("Title")
        code = (
            ask("Command", last, required=False, prefill=True)
            if last
            else ask("Command", required=False)
        )
        notes = ask("Details", required=False)
    else:
        summary, code, notes = sitrep.compose(" ".join(words))
        if use_last:
            if not last:
                raise ValidationError("no earlier command in the journal for -l")
            code = "\n".join(part for part in (code, last) if part)
    if not summary:
        raise ValidationError("title cannot be empty")
    capture = (
        workspace.inspect_capture(context.root, target, capture_selector)
        if capture_requested
        else None
    )
    if interactive and target != "ENGAGEMENT" and outcome == "success":
        from .evidence import offer_capture

        if capture is None:
            capture = offer_capture(workspace, context.root, target)
        if not screenshot and not images:
            screenshot = confirm("Take a screenshot for this entry?", default=False)
    identifier = workspace.add_event(
        context.root,
        target,
        outcome,
        summary,
        notes,
        capture=capture,
        images=images,
        code=code,
    )
    extras = []
    if capture:
        extras.append(f"capture {capture.identifier}")
    if images:
        extras.append(f"{len(images)} image(s)")
    suffix = f" ({', '.join(extras)})" if extras else ""
    print(f"Logged {identifier} {outcome}: {target} — {summary}{suffix}")
    if screenshot:
        if target == "ENGAGEMENT":
            raise ValidationError("screenshots attach to target entries only")
        from .evidence import schedule_screenshot

        schedule_screenshot(workspace, context.root, target, identifier)
    return 0


def _target_events(workspace: Workspace, context: Context) -> list:
    """Operations Log entries; inside a target session, that target's only."""
    events = sitrep.read_events(workspace.read(context.root))
    if context.target:
        events = [event for event in events if event.target == context.target]
    return events


def _choose_event(workspace: Workspace, context: Context, prompt: str) -> str:
    """Pick an Operations Log entry, newest first; the current target's only."""
    events = _target_events(workspace, context)
    if not events:
        raise ValidationError("no Operations Log entries to attach to")
    return choose(
        [
            (
                f"{event.identifier}  {event.timestamp}  {event.target:12} "
                f"{event.outcome:8} {event.summary[:60]}",
                event.identifier,
            )
            for event in reversed(events[-30:])
        ],
        prompt,
    )


def _event_target(workspace: Workspace, root: Path, identifier: str) -> str:
    event = next(
        (
            e
            for e in sitrep.read_events(workspace.read(root))
            if e.identifier == identifier
        ),
        None,
    )
    if event is None:
        raise ValidationError(f"unknown event: {identifier}")
    if event.target == "ENGAGEMENT":
        raise ValidationError("evidence attaches to target entries only")
    return event.target


def _attach_capture_action(workspace: Workspace, context: Context) -> int:
    from .evidence import latest_unattached_capture

    identifier = _choose_event(workspace, context, "Attach capture to> ")
    target = _event_target(workspace, context.root, identifier)
    capture = latest_unattached_capture(workspace, context.root, target)
    if capture is None:
        raise ValidationError(
            f"no unattached NOCAP capture on {target}'s route (run cap … or cap grab first)"
        )
    workspace.change_label = f"capture {capture.identifier} → {identifier}"
    workspace.attach_to_event(context.root, identifier, capture=capture)
    print(f"Attached capture {capture.identifier} ({capture.tool}) to {identifier}")
    return 0


def _screenshot_action(workspace: Workspace, context: Context) -> int:
    from .evidence import schedule_screenshot

    identifier = _choose_event(workspace, context, "Screenshot for> ")
    target = _event_target(workspace, context.root, identifier)
    schedule_screenshot(workspace, context.root, target, identifier)
    return 0


def _history(workspace: Workspace, context: Context, arguments: Sequence[str]) -> None:
    target = ""
    outcome = ""
    values = list(arguments)
    while values:
        value = values.pop(0)
        if value == "--outcome":
            if not values:
                raise ValidationError("--outcome requires " + ", ".join(OUTCOMES))
            outcome = match_word(values.pop(0), OUTCOMES, OUTCOME_ALIASES, "outcome")
        elif not target:
            target = workspace.canonical_target(context.root, value)
        else:
            raise ValidationError("history accepts one target and --outcome")
    events = sitrep.read_events(workspace.read(context.root))
    rows = [event.row() for event in reversed(events)]
    if target:
        rows = [row for row in rows if row[1] == target]
    if outcome:
        rows = [row for row in rows if row[2] == outcome]
    print(format_table(sitrep.NARRATIVE, rows) if rows else "No operations logged.")


def _credential_command(
    workspace: Workspace, context: Context, arguments: Sequence[str]
) -> int:
    text = workspace.read(context.root)
    if arguments and arguments[0] == "view" and len(arguments) > 1:
        if len(arguments) != 2:
            raise ValidationError("creds view accepts one credential ID")
        rows = sitrep.read_global(text, "CREDENTIALS")
        row = next((row for row in rows if row[0] == arguments[1]), None)
        if row is None:
            raise ValidationError(f"unknown credential: {arguments[1]}")
        print(
            "\n".join(
                f"{key}: {value}"
                for key, value in zip(sitrep.CREDENTIALS, row, strict=True)
            )
        )
        return 0
    if not arguments or arguments == ["view"]:
        rows = sitrep.read_global(text, "CREDENTIALS")
        print(format_table(sitrep.CREDENTIALS, rows) if rows else "No credentials.")
        if any(len(value) > 48 for row in rows for value in row):
            print(
                "Long values are abbreviated; use tm creds view ID for the full record."
            )
        return 0
    action, *rest = arguments
    if action == "add":
        secret_type = (
            rest.pop(0).casefold()
            if rest and rest[0].casefold() in {"password", "hash"}
            else ""
        )
        if not secret_type:
            secret_type = choose(
                [("Password", "password"), ("Hash", "hash")], "Credential type> "
            )
        supplied = " ".join(rest).strip()
        if supplied:
            principal, separator, secret = supplied.partition(":")
            if not separator:
                raise ValidationError("credential input must be username:secret")
            source = notes = ""
        else:
            principal = ask("Principal")
            secret = getpass.getpass("Secret: ")
            source = ask("Source", required=False)
            notes = ask("Notes", required=False)
        identifier = workspace.add_credential(
            context.root, principal, secret, secret_type, source, notes
        )
        print(f"Added {identifier} ({principal}, {secret_type})")
        if not supplied and confirm("Works somewhere now?", default=True):
            # Notes were just asked for the credential itself.
            return _confirm_credential(
                workspace, context, [identifier], ask_notes=False
            )
        return 0
    if action == "confirm":
        return _confirm_credential(workspace, context, rest)
    raise ValidationError("creds supports view, add, or confirm")


def _service_label(row: Sequence[str]) -> str:
    port, protocol, _state, service = row[0], row[1], row[2], row[3]
    suffix = f"/{protocol}" if protocol and protocol != "tcp" else ""
    return f"{service or 'unknown'} :{port}{suffix}"


def _port_services(workspace: Workspace, root: Path, targets: Sequence[str]):
    text = workspace.read(root)
    seen: dict[str, tuple[str, str]] = {}
    for target in targets:
        for row in sitrep.read_target(text, target, "PORTS"):
            if row[2] and row[2] != "open":
                continue
            label = _service_label(row)
            version = row[4] if len(row) > 4 else ""
            seen.setdefault(label, (f"{label:20} {version}".rstrip(), label))
    return list(seen.values())


def _service_from_token(token: str, services: Sequence[tuple[str, str]]) -> str:
    """Map '8000', 'tcp:8000', or 'http' to a Ports label; else keep the text."""
    value = token.strip()
    port = value.rsplit(":", 1)[-1].rsplit("/", 1)[0] if value else ""
    for _display, label in services:
        name, _, rest = label.partition(" :")
        if port.isdigit() and rest.split("/")[0] == port:
            return label
    prefix = value.casefold() + " :"
    matches = [
        label for _display, label in services if label.casefold().startswith(prefix)
    ]
    return matches[0] if len(matches) == 1 else value


def _service_like(workspace: Workspace, root: Path, token: str) -> bool:
    """True for a port, proto:port, "name :port", or a service seen in Ports."""
    value = token.strip()
    if re.fullmatch(r"(?:[a-z]+[:/])?\d{1,5}", value, re.IGNORECASE) or " :" in value:
        return True
    services = _port_services(workspace, root, workspace.targets(root))
    return any(
        label.casefold().startswith(value.casefold() + " :") for _d, label in services
    )


def _choose_service(workspace: Workspace, root: Path, targets: Sequence[str]) -> str:
    services = _port_services(workspace, root, targets)
    selected = choose([*services, ("Other…", "")], "Service> ")
    return selected or ask("Service")


# What each confirmed access level means, shown in the picker.
ACCESS_MEANINGS = {
    "authenticated": "logged in to an app or service (web, FTP, SMB, DB); no shell",
    "user": "OS shell or login as a normal user",
    "admin": "OS administrator or root",
    "system": "SYSTEM / root service context",
    "domain": "domain administrator",
}
SHELL_SERVICES = re.compile(
    r"^(ssh|telnet|ms-wbt-server|rdp|winrm|wsman|vnc|rlogin|rsh)\b|:(22|23|3389|5985|5986)\b",
    re.IGNORECASE,
)
APP_SERVICES = re.compile(
    r"^(https?|ssl/http|http-\w+|ftp|www|mysql|ms-sql-s|mssql|postgresql|redis"
    r"|mongodb|oracle(-tns)?)\b",
    re.IGNORECASE,
)


def _choose_credential_access(service: str) -> str:
    """Pick what a credential gives, defaulting from the service."""
    default = "user" if SHELL_SERVICES.search(service) else "authenticated"
    return choose(
        [
            (f"{level:14} {meaning}", level)
            for level, meaning in ACCESS_MEANINGS.items()
        ],
        f"{service or 'It'} gives> ",
        default=default,
    )


def _checked_app_access(access: str, service: str, targets: Sequence[str]) -> str:
    """A web or FTP login is `authenticated`; ask before it raises OS-level Access."""
    if (
        ACCESS_LEVELS.index(access) <= ACCESS_LEVELS.index("authenticated")
        or not APP_SERVICES.search(service)
        or not can_prompt()
    ):
        return access
    names = ", ".join(targets)
    if confirm(
        f"{access} means an OS-level {ACCESS_MEANINGS[access]} on {names}; an "
        f"app's own admin account is 'authenticated'. Record {access} anyway?",
        default=False,
    ):
        return access
    print("Recorded as authenticated.")
    return "authenticated"


def _confirm_credential(
    workspace: Workspace,
    context: Context,
    arguments: Sequence[str],
    *,
    ask_notes: bool = True,
) -> int:
    """creds confirm [ID] [TARGET…] [ACCESS] [SERVICE] [NOTES…]; asks for gaps."""
    text = workspace.read(context.root)
    credentials = sitrep.read_global(text, "CREDENTIALS")
    if not credentials:
        raise ValidationError("no credentials recorded; add one with tm creds add")
    rest = list(arguments)
    prompted = False
    if rest and re.fullmatch(r"C\d{3,}", rest[0]):
        credential = rest.pop(0)
    else:
        credential = choose(
            [(f"{row[0]}  {row[1]}  {row[2]}", row[0]) for row in credentials],
            "Credential> ",
        )
        prompted = True
    targets: list[str] = []
    while rest and workspace.target_exists(context.root, rest[0]):
        targets.append(workspace.canonical_target(context.root, rest.pop(0)))
    confirmable = tuple(value for value in ACCESS_LEVELS if value != "none")
    if (
        not targets
        and not context.target
        and rest
        and not is_word(rest[0], confirmable, ACCESS_ALIASES)
        and not _service_like(workspace, context.root, rest[0])
    ):
        # A mistyped target must not silently become the service.
        known = ", ".join(workspace.targets(context.root)) or "-"
        raise ValidationError(f"unknown target: {rest[0]} (targets: {known})")
    if not targets:
        if context.target:
            targets = [context.target]
        else:
            targets = choose_many(
                [(name, name) for name in workspace.targets(context.root)],
                "Works on (Tab selects several)> ",
            )
            prompted = True
    access = ""
    if rest and is_word(rest[0], confirmable, ACCESS_ALIASES):
        access = match_word(rest.pop(0), confirmable, ACCESS_ALIASES, "access")
    # The service comes first: what a credential gives depends on where it works.
    if rest:
        services = _port_services(workspace, context.root, targets)
        service = _service_from_token(rest.pop(0), services)
    else:
        service = _choose_service(workspace, context.root, targets)
        prompted = True
    if not access:
        access = _choose_credential_access(service)
        prompted = True
    access = _checked_app_access(access, service, targets)
    if rest:
        notes = " ".join(rest)
    else:
        notes = ask("Notes", required=False) if prompted and ask_notes else ""
    for target in targets:
        workspace.confirm_credential(
            context.root, credential, target, access, service, notes
        )
        print(f"Confirmed {credential} on {target} via {service} ({access})")
    return 0


def _input_text(settings: Settings, source: str = "") -> str:
    if source:
        path = Path(source).expanduser()
        if not path.is_file() or path.is_symlink():
            raise ValidationError(f"input file is missing or unsafe: {path}")
        return path.read_text(encoding="utf-8", errors="replace")
    if not sys.stdin.isatty():
        return sys.stdin.read()
    return edit_text(settings, "# Paste input below, save, and close.\n", suffix=".txt")


def _ports_command(
    settings: Settings,
    workspace: Workspace,
    tmux: TmuxService,
    arguments: Sequence[str],
) -> int:
    context = resolve(settings, tmux)
    if arguments and arguments[0] == "add":
        rest = list(arguments[1:])
        target = ""
        if rest and workspace.target_exists(context.root, rest[0]):
            target = workspace.canonical_target(context.root, rest.pop(0))
        target = target or context.target or _target_choice(workspace, context.root)
        source = rest[0] if rest else ""
        if not source and can_prompt():  # a terminal, not piped Nmap output
            # Same as the palette: pick a file from the target folder, or paste.
            source = _pick_nmap_file(context.root, target)
            if source:
                workspace.change_label = f"tm ports add {target} {Path(source).name}"
        content = _input_text(settings, source)
        details = workspace.target_details(context.root, target)
        endpoints = [details["Endpoint"][0]]
        endpoints.extend(re.split(r"[\s,]+", details["Hostnames"][0].strip()))
        ports = parse_nmap_ports(
            content, expected_endpoints=[value for value in endpoints if value]
        )
        if not ports:
            raise ValidationError("input contained no Nmap port rows")
        raw = workspace.store_scan(context.root, target, content)
        os_name = "" if details["OS"][0].strip() else parse_nmap_os(content)
        count = workspace.merge_ports(context.root, target, ports, os_name)
        print(f"Imported {count} port rows for {target}; raw input: {raw}")
        if os_name:
            updated = workspace.target_details(context.root, target)["OS"][0]
            if updated == os_name:
                print(f"Updated {target} OS: {os_name} (from Nmap)")
        return 0
    target = arguments[0] if arguments else context.target
    target = target or _target_choice(workspace, context.root)
    target = workspace.canonical_target(context.root, target)
    rows = sitrep.read_target(workspace.read(context.root), target, "PORTS")
    print(
        format_table(sitrep.PORTS, rows) if rows else f"No ports recorded for {target}."
    )
    return 0


def _task_command(
    workspace: Workspace,
    context: Context,
    arguments: Sequence[str],
    *,
    cleanup: bool,
) -> int:
    table_name = "CLEANUP" if cleanup else "TODO"
    tasks = sitrep.read_tasks(workspace.read(context.root), table_name)
    if not arguments:
        print(
            format_table(sitrep.TASKS, [task.row() for task in tasks])
            if tasks
            else f"No {table_name.lower()} items."
        )
        return 0
    action, *rest = arguments
    if action == "add":
        interactive = not rest
        target = _record_target(workspace, context, interactive=interactive)
        item = (
            " ".join(rest).strip()
            if rest
            else ask("Cleanup item" if cleanup else "Task")
        )
        notes = ask("Notes", required=False) if interactive else ""
        identifier = (
            workspace.add_cleanup(context.root, target, item, notes)
            if cleanup
            else workspace.add_task(context.root, target, item, notes)
        )
        print(f"Added {identifier}")
        return 0
    if action in {"done", "reopen"}:
        reopening = action == "reopen"
        candidates = [task for task in tasks if task.complete == reopening]
        identifier = (
            rest[0]
            if rest
            else choose(
                [
                    (
                        f"{task.identifier}  {task.target}  {task.item}",
                        task.identifier,
                    )
                    for task in candidates
                ],
                "Reopen> " if reopening else "Complete> ",
            )
        )
        if cleanup:
            operation = (
                workspace.reopen_cleanup if reopening else workspace.complete_cleanup
            )
        else:
            operation = workspace.reopen_task if reopening else workspace.complete_task
        operation(context.root, identifier)
        print(f"{'Reopened' if reopening else 'Completed'} {identifier}")
        return 0
    raise ValidationError(f"{table_name.lower()} supports add, done, or reopen")


def _discover_command(
    settings: Settings,
    workspace: Workspace,
    tmux: TmuxService,
    arguments: Sequence[str],
) -> int:
    context = resolve(settings, tmux)
    # Every source ends in an $EDITOR review and a final confirmation, so fail
    # before reading piped input or offering to run a scan.
    require_terminal(
        "tm discover reviews candidates in $EDITOR, so run it from a terminal: "
        "paste the hosts into the editor, or pass a FILE (tm discover hosts "
        "FILE); piped input is not supported"
    )
    source = (
        arguments[0]
        if arguments
        else choose(
            [
                ("Nmap host discovery", "nmap"),
                ("Paste/import host lines", "hosts"),
                ("Paste/import NetExec SMB output", "netexec"),
            ],
            "Discovery source> ",
        )
    )
    value = arguments[1] if len(arguments) > 1 else ""
    if source == "nmap":
        network = value or ask("Authorized IP or CIDR")
        content = run_host_discovery(network)
        candidates = parse_host_candidates(content, "hosts")
    elif source in {"hosts", "netexec"}:
        content = _input_text(settings, value)
        candidates = parse_host_candidates(content, source)
    else:
        raise ValidationError("discovery source must be nmap, hosts, or netexec")
    reviewed = review_candidates(settings, candidates)
    created, skipped = create_reviewed_targets(workspace, context.root, reviewed)
    print(f"Created {len(created)} target(s): {', '.join(created) or '-'}")
    if skipped:
        print(f"Skipped existing: {', '.join(skipped)}")
    return 0


# 2.3.3 validates the whole capture route (workspace, target, prefix) as one
# rule, refusing .nocap, files, and symlink loops before anything is written.
MIN_NOCAP_VERSION = (2, 3, 3)


def _health(settings: Settings, workspace: Workspace, tmux: TmuxService) -> int:
    cap_path = shutil.which("cap")
    cap_ok = True
    cap_detail = "optional; missing"
    if cap_path:
        result = subprocess.run(
            [cap_path, "--version"], text=True, capture_output=True, check=False
        )
        match = re.search(r"\b(\d+)\.(\d+)\.(\d+)\b", result.stdout)
        cap_ok = bool(
            result.returncode == 0
            and match
            and tuple(map(int, match.groups())) >= MIN_NOCAP_VERSION
        )
        cap_detail = result.stdout.strip() if result.returncode == 0 else "unavailable"
        if not cap_ok:
            minimum = ".".join(map(str, MIN_NOCAP_VERSION))
            cap_detail = f"{cap_detail}; TACMUX needs NOCAP {minimum} or newer"
    live_sessions = tmux.sessions()
    hooks_ok = not settings.auto_log or (
        not tmux.legacy_global_autolog_hooks()
        and all(tmux.autolog_hooks_ready(session.name) for session in live_sessions)
    )
    hooks_detail = (
        "disabled"
        if not settings.auto_log
        else f"{len(live_sessions)} TACMUX session(s)"
    )
    checks = [
        ("Python", sys.version_info >= (3, 11), sys.version.split()[0], True),
        ("tmux", tmux.available(), tmux.version(), True),
        (
            "fzf",
            shutil.which("fzf") is not None,
            shutil.which("fzf") or "missing",
            True,
        ),
        (
            "workspace",
            settings.workspace.is_dir() and os.access(settings.workspace, os.W_OK),
            str(settings.workspace),
            True,
        ),
        (
            "notes folder",
            settings.sitrep_root is None
            or (
                settings.sitrep_root.is_dir()
                and not settings.sitrep_root.is_symlink()
                and os.access(settings.sitrep_root, os.W_OK)
            ),
            str(settings.sitrep_root) if settings.sitrep_root else "engagement-local",
            True,
        ),
        (
            "editor",
            shutil.which(settings.editor_argv[0]) is not None,
            " ".join(settings.editor_argv),
            True,
        ),
        (
            "nmap",
            shutil.which("nmap") is not None,
            shutil.which("nmap") or "optional",
            False,
        ),
        ("cap", cap_ok, cap_detail, True),
        ("log hooks", hooks_ok, hooks_detail, True),
        (
            "journal",
            os.environ.get("TACMUX_SHELL_HOOK") == "zsh",
            "zsh hook loaded"
            if os.environ.get("TACMUX_SHELL_HOOK") == "zsh"
            else 'add to ~/.zshrc: eval "$(tacmux shell-init zsh)"',
            False,
        ),
    ]
    invalid: list[tuple[Path, str]] = []
    unpinned = [
        root.name
        for root in workspace.engagement_candidates()
        if workspace.needs_pin(root) and workspace.is_engagement(root)
    ]
    checks.append(
        (
            "notes pins",
            not unpinned,
            "every linked engagement records its notes folder"
            if not unpinned
            else f"{', '.join(unpinned)}: pinned by tm notes or the next change",
            False,
        )
    )
    for root in workspace.engagement_candidates():
        try:
            problems = workspace.validate(root)
            problems.extend(workspace.capture_route_problems(root))
            problems.extend(
                workspace.credential_sync_problems(root, workspace.read(root))
            )
            invalid.extend((root, problem) for problem in problems)
        except (TacmuxError, OSError, ValueError) as exc:
            message = str(exc)
            if "linked SITREP" in message or "No such file" in message:
                message += (
                    " — its notes are not under the configured notes folder; "
                    "point tm notes back at that folder (which pins it), then "
                    "switch again"
                )
            invalid.append((root, message))
    print(f"TACMUX {__version__}\n")
    for label, ok, detail, _required in checks:
        print(f"[{'ok' if ok else '--'}] {label:12} {detail}")
    for root, problem in invalid:
        print(f"[--] {root.name:12} {problem}")
    required_ok = all(ok for _, ok, _, required in checks if required)
    return 0 if required_ok and not invalid else 1


def _internal(arguments: Sequence[str]) -> int:
    if not arguments:
        raise ValidationError("missing internal command")
    settings, _, tmux = _settings_services()
    command, *rest = arguments
    if command == "clip":
        return clipboard_copy(tmux, sys.stdin.buffer.read())
    if command == "status-segment":
        print(status_segment(settings, tmux), end="")
        return 0
    if command == "shot":
        if len(rest) != 3:
            raise ValidationError("shot requires engagement root, target, and event")
        from .evidence import take_screenshot

        root_value, target, identifier = rest
        workspace = Workspace(settings)
        root = Path(root_value)
        workspace.require_engagement(root)
        target = workspace.canonical_target(root, target)
        take_screenshot(workspace, root, target, identifier)
        return 0
    if command == "popup":
        if len(rest) != 3:
            raise ValidationError("popup requires pane, client, and directory")
        pane, client, directory = rest
        executable = shutil.which("tacmux") or str(Path.home() / ".local/bin/tacmux")
        tmux.run(
            [
                "display-popup",
                "-E",
                "-c",
                client,
                "-t",
                pane,
                "-d",
                directory,
                "-w",
                "80%",
                "-h",
                "75%",
                "-e",
                f"TMUX_PANE={pane}",
                "-e",
                f"TACMUX_CLIENT={client}",
                "-e",
                "TACMUX_POPUP=1",
                executable,
                "menu",
            ],
            check=False,
            capture_output=False,
        )
        return 0
    if command == "hooks" and rest == ["repair"]:
        print(tmux.repair_autolog_hooks())
        return 0
    if command == "log":
        if not rest:
            raise ValidationError("log requires an action")
        action, *parameters = rest
        pane = parameters[0] if parameters else os.environ.get("TMUX_PANE", "")
        controller = LogController(settings, tmux)
        if action == "start":
            controller.start(pane)
        elif action == "stop":
            controller.stop(pane)
        elif action == "toggle":
            controller.toggle(pane)
        elif action == "capture":
            controller.capture(pane)
        elif action == "status":
            print(controller.status(pane))
        else:
            raise ValidationError(f"unknown log action: {action}")
        return 0
    raise ValidationError(f"unknown internal command: {command}")


def _palette_target(workspace: Workspace, context: Context) -> str:
    if context.target:
        return context.target
    return _target_choice(
        workspace, context.root, _recent_target(workspace, context.root)
    )


def _pick_nmap_file(root: Path, target: str) -> str:
    """An Nmap output file from the target folder, or "" to paste output instead."""
    folder = root / "targets" / target
    candidates = {
        path
        for pattern in ("*.nmap", "scans/*.nmap", "scans/*.txt")
        for path in folder.glob(pattern)
        if path.is_file() and not path.is_symlink()
    }
    if not candidates:
        return ""
    ordered = sorted(candidates, key=lambda path: path.stat().st_mtime, reverse=True)
    return choose(
        [
            *((str(path.relative_to(folder)), str(path)) for path in ordered),
            ("Paste output…", ""),
        ],
        "Nmap output> ",
    )


def _import_nmap_file(
    settings: Settings, workspace: Workspace, tmux: TmuxService, context: Context
) -> int:
    target = _palette_target(workspace, context)
    workspace.change_label = f"tm ports add {target}"
    return _ports_command(settings, workspace, tmux, ["add", target])


def _add_hostname(workspace: Workspace, tmux: TmuxService, context: Context) -> int:
    target = _palette_target(workspace, context)
    details = workspace.target_details(context.root, target)
    endpoint = details["Endpoint"][0]
    current = details["Hostnames"][0].split()
    added = [name for name in re.split(r"[\s,]+", ask("Hostname(s)")) if name]
    names = list(dict.fromkeys([*current, *added]))
    workspace.change_label = f"hostname {' '.join(added)} → {target}"
    workspace.set_target_detail(context.root, target, "Hostnames", " ".join(names))
    print(f"Updated {target} Hostnames: {' '.join(names)}")
    _copy_hosts_line(tmux, endpoint, added)
    return 0


def _edit_log_entry(
    settings: Settings, workspace: Workspace, tmux: TmuxService, context: Context
) -> int:
    events = sitrep.read_events(workspace.read(context.root))
    if not events:
        raise ValidationError("the Operations Log is empty")
    selected = choose(
        [
            (
                f"{event.identifier}  {event.timestamp}  {event.target:12} "
                f"{event.outcome:8} {event.summary[:60]}",
                event.identifier,
            )
            for event in reversed(events[-30:])
        ],
        "Entry> ",
    )
    return _log_command(settings, workspace, tmux, ["edit", selected])


def _palette_header(workspace: Workspace, context: Context) -> str:
    if not context.target:
        return f"{context.root.name} / OPS"
    details = workspace.target_details(context.root, context.target)
    return (
        f"{context.root.name} / {context.target} · {details['Endpoint'][0]} · "
        f"Access: {details['Access'][0]} · Status: {details['Status'][0]}"
    )


def _wait_in_popup() -> None:
    from .evidence import screenshot_scheduled

    # Never hold the popup open over a pending screenshot: flameshot captures
    # the whole screen, popup included.
    if os.environ.get("TACMUX_POPUP") != "1" or screenshot_scheduled():
        return
    try:
        input("\n[Enter] to close ")
    except (EOFError, KeyboardInterrupt):
        pass


def _palette(settings: Settings, workspace: Workspace, tmux: TmuxService) -> int:
    from .palette import ACTION_KEYS, ACTIONS, SESSION_PREFIX

    context = resolve(settings, tmux)
    choices: list[tuple[str, str, str]] = [
        (action.label, action.key, action.preview()) for action in ACTIONS
    ]
    choices.extend(
        (
            f"⇄  {display}",
            f"{SESSION_PREFIX}{value}",
            "Switch to this session (starts it when stopped).\\n\\n"
            "Direct command:\\n  tm switch   ·   Prefix+E",
        )
        for display, value in _session_choices(workspace, tmux)
    )
    try:
        selected = choose(
            choices,
            "TACMUX> ",
            header=_palette_header(workspace, context),
            fill=True,
        )
    except Cancelled:
        return 0
    if selected.startswith(SESSION_PREFIX):
        return _attach_selection(tmux, selected.removeprefix(SESSION_PREFIX))
    action = ACTION_KEYS[selected]
    try:
        if action.key == "ports":
            result = _import_nmap_file(settings, workspace, tmux, context)
        elif action.key == "hostname":
            result = _add_hostname(workspace, tmux, context)
        elif action.key == "edit_entry":
            result = _edit_log_entry(settings, workspace, tmux, context)
        elif action.key in {"attach_capture", "screenshot"} and not _target_events(
            workspace, context
        ):
            # Nothing to attach to yet: start the entry with it instead.
            print("No log entries yet; starting a new one with it.")
            flag = "-c" if action.key == "attach_capture" else "-s"
            result = _dispatch(settings, workspace, tmux, "log", [flag])
        elif action.key == "attach_capture":
            result = _attach_capture_action(workspace, context)
        elif action.key == "screenshot":
            result = _screenshot_action(workspace, context)
        else:
            command, *rest = action.argv
            result = _dispatch(settings, workspace, tmux, command, rest)
    except Cancelled:
        return 0  # Esc: close the popup without waiting
    except TacmuxError as exc:
        print(f"tacmux: {exc}", file=sys.stderr)
        result = 1
    _wait_in_popup()
    return result


def _default_entry(settings: Settings, workspace: Workspace, tmux: TmuxService) -> int:
    """Bare `tm`: the palette inside TACMUX sessions, the switcher elsewhere."""
    if os.environ.get("TMUX") and tmux.current_context()[0] is not None:
        return _palette(settings, workspace, tmux)
    return _switch(settings, workspace, tmux)


def _change_label(command: str, rest: Sequence[str]) -> str:
    if command == "creds":  # never copy secrets into the journal label
        return f"tm creds {rest[0] if rest else ''}".strip()
    text = " ".join(["tm", command, *rest])
    return text if len(text) <= 120 else text[:119] + "…"


def _undo_preview(before: str, current: str) -> list[str]:
    import difflib

    lines: list[str] = []
    for line in difflib.unified_diff(
        current.splitlines(), before.splitlines(), lineterm="", n=0
    ):
        if line.startswith(("---", "+++", "@@")) or not line[1:].strip():
            continue
        if line[1:].startswith("<!--"):
            continue
        credential = re.match(r"^([+-])\| (C\d{3,}) ", line)
        if credential:
            line = f"{credential.group(1)} credential {credential.group(2)} row"
        lines.append(line[:110])
    return lines


def _undo(workspace: Workspace, context: Context, arguments: Sequence[str]) -> int:
    change = workspace.last_change(context.root)
    if change is None:
        print("Nothing to undo.")
        return 0
    _path, entry = change
    current = workspace.read(context.root)
    print(f"Last change: {entry.get('label', '-')}  ({entry.get('time', '-')})")
    workspace.require_undoable(entry, current)
    preview = _undo_preview(entry["before"], current)
    for line in preview[:14]:
        print(f"  {line}")
    if len(preview) > 14:
        print(f"  … {len(preview) - 14} more line(s)")
    if not ({"--yes", "-y"} & set(arguments)) and not confirm("Undo this change?"):
        raise ValidationError("undo cancelled")
    workspace.undo_last_change(context.root, expected=change)
    print(f"Undid: {entry.get('label', '-')}")
    images = re.findall(r"\]\(<(images/[^>]+)>\)", current)
    restored = set(re.findall(r"\]\(<(images/[^>]+)>\)", entry["before"]))
    for image in sorted(set(images) - restored):
        print(f"Image left on disk: {image}")
    return 0


def _flow_target(workspace: Workspace, context: Context) -> str:
    """The current target, or a picker defaulting to the most recent one."""
    if context.target:
        return context.target
    try:
        return _target_choice(
            workspace, context.root, _recent_target(workspace, context.root)
        )
    except NonInteractiveError:
        # These commands take no target argument; say what does work instead.
        # Inside tmux the pane's own target must match TACMUX_TARGET_NAME, so
        # that variable only helps outside tmux.
        outside = "" if os.environ.get("TMUX") else ", set TACMUX_TARGET_NAME=<TARGET>"
        raise NonInteractiveError(
            f"missing target: run this in the target's session{outside}, "
            "or run it at a terminal to pick one"
        ) from None


def _take_option(words: list[str], names: set[str], *, value: bool = False):
    """Remove an option (and its value) from words; return the value or a flag."""
    for index, word in enumerate(words):
        if word == "--":
            return None if value else False
        if word in names:
            if not value:
                words.pop(index)
                return True
            if index + 1 >= len(words):
                raise ValidationError(f"{word} requires a value")
            result = words[index + 1]
            del words[index : index + 2]
            return result
    return None if value else False


def _new_credential(workspace: Workspace, root: Path) -> str:
    secret_type = choose(
        [("Password", "password"), ("Hash", "hash")], "Credential type> "
    )
    principal = ask("Principal")
    secret = getpass.getpass("Secret: ")
    source = ask("Source", required=False)
    identifier = workspace.add_credential(
        root, principal, secret, secret_type, source, ""
    )
    print(f"Added {identifier} ({principal}, {secret_type})")
    return identifier


def _access_command(
    settings: Settings,
    workspace: Workspace,
    tmux: TmuxService,
    arguments: Sequence[str],
    *,
    target: str = "",
) -> int:
    """tm access [LEVEL] [PRINCIPAL] [HOW…] [--via SERVICE] [--cred CID] [-c] [-s]"""
    from .evidence import offer_capture, schedule_screenshot

    context = resolve(settings, tmux)
    words = list(arguments)
    via = _take_option(words, {"--via"}, value=True) or ""
    credential = _take_option(words, {"--cred"}, value=True) or ""
    capture_requested = _take_option(words, {"-c", "--capture"})
    screenshot = _take_option(words, {"-s", "--screenshot"})
    if "--" in words:
        words.remove("--")
    interactive = not words
    target = target or _flow_target(workspace, context)
    details = workspace.target_details(context.root, target)
    granted = tuple(value for value in ACCESS_LEVELS if value != "none")
    if words and is_word(words[0], granted, ACCESS_ALIASES):
        level = match_word(words.pop(0), granted, ACCESS_ALIASES, "access")
    else:
        level = choose([(v, v) for v in granted], "Access gained> ", default="user")
    if words:
        principal = words.pop(0)
    else:
        principal = ask("As (principal)", default=details["Principal"][0], prefill=True)
    how = " ".join(words).strip()
    if not how and interactive:
        how = ask("How (exploit, technique, path)", required=False)
    if not via and interactive:
        services = _port_services(workspace, context.root, [target])
        via = choose(
            [
                *services,
                ("local (on the target)", "local"),
                ("Other…", "other"),
                ("Skip", ""),
            ],
            "Via> ",
        )
        if via == "other":
            via = ask("Via")
    credential_access = ""
    if credential:
        # The credential's own capability: a web login that enabled an exploit
        # is "authenticated" even when the exploit gave a shell.
        credential, _, stated = credential.partition(":")
        if not re.fullmatch(r"C\d{3,}", credential):
            raise ValidationError("--cred expects a credential ID such as C001[:LEVEL]")
        credential_access = (
            match_word(stated, granted, ACCESS_ALIASES, "credential access")
            if stated
            else "authenticated"
        )
    elif interactive:
        rows = sitrep.read_global(workspace.read(context.root), "CREDENTIALS")
        credential = choose(
            [
                ("None", ""),
                *((f"{row[0]}  {row[1]}  {row[2]}", row[0]) for row in rows),
                ("New credential…", "new"),
            ],
            "Credential used> ",
        )
        if credential == "new":
            credential = _new_credential(workspace, context.root)
        if credential:
            credential_access = choose(
                [(v, v) for v in granted],
                f"{credential} itself gives> ",
                default="authenticated",
            )
    route = f" via {via}" if via and via != "local" else ""
    summary = f"Access: {level} as {principal}"
    details_text = " — ".join(part for part in (route.strip(), how) if part)
    method = " via ".join(part for part in (how, via if via != "local" else "") if part)
    capture = (
        workspace.inspect_capture(context.root, target)
        if capture_requested
        else (offer_capture(workspace, context.root, target) if interactive else None)
    )
    current = details["Access"][0] or "none"
    identifier = workspace.record_access(
        context.root,
        target,
        level,
        summary,
        principal=principal,
        method=method,
        notes=details_text,
        credential=credential,
        credential_access=credential_access,
        service=via if via and via != "local" else "",
        capture=capture,
    )
    after = workspace.target_details(context.root, target)["Access"][0]
    print(f"Logged {identifier} success: {target} — {summary}")
    if after != current:
        print(f"Access {current} → {after}")
        if not method:
            print('Method/Path is empty: add how, e.g. tm access LEVEL AS "HOW"')
    elif level == after:
        print(
            f"Access stays {after}; Principal and Method/Path updated"
            if method
            else f"Access stays {after}; Principal updated; Method/Path unchanged"
        )
    else:
        print(f"Access stays {after} (already above {level})")
    copied = _collect_shells(settings, workspace, context.root, target)
    if copied:
        print(f"Shell logs  {len(copied)} new file(s) → captures/…/shells/")
    if not screenshot and interactive:
        screenshot = confirm("Take a screenshot for this entry?", default=False)
    if screenshot:
        schedule_screenshot(workspace, context.root, target, identifier)
    return 0


REMOTE_SHELL_HINTS = (
    "penelope",
    "nc",
    "ncat",
    "socat",
    "pwncat",
    "pwncat-cs",
    "rlwrap",
    "ssh",
    "evil-winrm",
    "evil-winrm-py",
    "python",
    "python3",
    "msfconsole",
    "telnet",
)


def _article(word: str) -> str:
    return "an" if word[:1].lower() in "aeio" else "a"  # "a user"


def _pane_number(pane: str) -> int:
    digits = pane.lstrip("%")
    return int(digits) if digits.isdigit() else 0


def _preview_text(lines: list[str]) -> str:
    # The picker shows this through printf '%b', so escape it first.
    return "\\n".join(line.replace("\\", "\\\\") for line in lines)


def _choose_shell_pane(tmux: TmuxService, root: Path, target: str) -> str:
    """Pick the pane holding the target shell; never a plain local shell."""
    here = os.environ.get("TMUX_PANE", "")
    popup = bool(os.environ.get("TACMUX_POPUP"))
    # Run directly, the current pane is this command (tmux reports it as python,
    # like penelope), so hide it. From the popup it is the pane you came from.
    panes = [
        info
        for info in tmux.pane_info(tmux.session_name(root, target))
        if info.command
        and info.command not in SHELL_COMMANDS
        and (popup or info.pane != here)
    ]
    if not panes:
        print(f"No pane in {target}'s session runs a remote shell; not showing proof.")
        return ""
    panes.sort(
        key=lambda info: (
            info.command not in REMOTE_SHELL_HINTS,
            not (info.pane == here if popup else info.last),
            -info.activity,
            -_pane_number(info.pane),
        )
    )
    choices = []
    for info in panes:
        tail = tmux.pane_tail(info.pane)
        prompt_line = tail[-1].strip() if tail else ""
        if len(prompt_line) > 60:
            prompt_line = prompt_line[:59] + "…"
        label = "  ".join(
            part for part in (info.index, info.command, info.title, prompt_line) if part
        )
        choices.append((label, info.pane, _preview_text(tail)))
    choices.append(("Skip", "", ""))
    try:
        return choose(
            choices,
            "Show proof in pane> ",
            default=panes[0].pane,
            header="Enter = best guess · below: the pane's last lines",
            # Labels carry the remote prompt; give them the full width.
            preview_window="down,55%,wrap",
        )
    except Cancelled:
        return ""
    except NonInteractiveError:
        print("Pick the target-shell pane from a terminal to show proof; skipped.")
        return ""


PROOF_KINDS = ("user", "root")
PROOF_ALIASES = {
    "local": "user",
    "u": "user",
    "proof": "root",
    "r": "root",
    "system": "root",
}


def _proof_paths(kind: str, details: Mapping[str, tuple[str, str]]) -> list[str]:
    windows = details["OS"][0].casefold().startswith("win")
    principal = details["Principal"][0]
    if windows:
        owner = principal.split("\\")[-1] if principal else "Administrator"
        local = f"C:\\Users\\{owner}\\Desktop\\local.txt"
        proof = "C:\\Users\\Administrator\\Desktop\\proof.txt"
        extra = [
            f"C:\\Users\\{owner}\\Desktop\\user.txt",
            "C:\\Users\\Administrator\\Desktop\\root.txt",
        ]
    else:
        home = (
            f"/home/{principal}"
            if principal and principal != "root"
            else "/home/<user>"
        )
        local, proof, extra = (
            f"{home}/local.txt",
            "/root/proof.txt",
            [f"{home}/user.txt", "/root/root.txt"],
        )
    first = [local, proof] if kind == "user" else [proof, local]
    return [*first, *extra]


def _proof_command(
    settings: Settings,
    workspace: Workspace,
    tmux: TmuxService,
    arguments: Sequence[str],
    *,
    target: str = "",
) -> int:
    """tm proof [user|root] [VALUE] [PATH] [--show] [-s|--no-screenshot]"""
    from .evidence import offer_capture, schedule_screenshot

    context = resolve(settings, tmux)
    words = list(arguments)
    show = _take_option(words, {"--show"})
    screenshot = _take_option(words, {"-s", "--screenshot"})
    no_screenshot = _take_option(words, {"--no-screenshot"})
    if "--" in words:
        words.remove("--")
    interactive = not words
    target = target or _flow_target(workspace, context)
    details = workspace.target_details(context.root, target)
    if not details["OS"][0].strip() and (interactive or show) and can_prompt():
        # Paths and the proof command differ by OS; never guess Linux.
        os_name = choose(
            [("Windows", "Windows"), ("Linux", "Linux")],
            f"{target} OS is not recorded> ",
        )
        workspace.set_target_detail(context.root, target, "OS", os_name)
        print(f"Updated {target} OS: {os_name}")
        details = workspace.target_details(context.root, target)
    if words and is_word(words[0], PROOF_KINDS, PROOF_ALIASES):
        kind = match_word(words.pop(0), PROOF_KINDS, PROOF_ALIASES, "proof kind")
    else:
        kind = choose(
            [
                ("user (local.txt / user.txt)", "user"),
                ("root (proof.txt / root.txt)", "root"),
            ],
            "Proof> ",
        )
    value = words.pop(0) if words else ask("Flag value")
    suggestions = _proof_paths(kind, details)
    if words:
        path = " ".join(words)
    elif interactive and not forced_noninteractive():
        path = choose([*((p, p) for p in suggestions), ("Other…", "")], "Path> ")
        path = path or ask("Path")
    elif not details["OS"][0].strip():
        path = "local.txt" if kind == "user" else "proof.txt"  # OS unknown: no guess
    else:
        path = suggestions[0]
    filename = re.split(r"[\\/]", path)[-1] or path
    summary = f"{kind.capitalize()} flag ({filename})"
    capture = offer_capture(workspace, context.root, target) if interactive else None
    identifier = workspace.add_event(
        context.root, target, "success", summary, path, capture=capture, code=value
    )
    print(f"Logged {identifier} success: {target} — {summary}")
    windows = details["OS"][0].casefold().startswith("win")
    implied = "user" if kind == "user" else ("system" if windows else "admin")
    current = details["Access"][0] or "none"
    if ACCESS_LEVELS.index(current) < ACCESS_LEVELS.index(implied):
        if interactive and confirm(
            f"Access is {current}. Also record {_article(implied)} {implied} shell "
            "(only if you have one)?",
            default=True,
        ):
            owner = (
                details["Principal"][0]
                if kind == "user"
                else ("SYSTEM" if windows else "root")
            )
            # The flag shows the level, not how it was reached: ask now, while
            # the operator knows. Skipping leaves Method/Path empty.
            how = ask("How did you get it? (Enter to skip)", required=False)
            workspace.mutate(
                context.root,
                lambda text: raise_access(text, target, implied, owner, how),
            )
            print(f"Access {current} → {implied}" + (f" ({how})" if how else ""))
        elif not interactive:
            print(
                f"hint: Access is {current}; record a shell with tm access {implied} …"
            )
    pane = ""
    if not show and interactive:
        show = confirm(
            "Show the proof in your target-shell pane (hostname, whoami, IP, cat)?",
            default=False,
        )
    if show:
        pane = _choose_shell_pane(tmux, context.root, target)
    delay = "0.4"
    if pane:
        # cmd /c runs the same line from cmd.exe and PowerShell alike.
        line = (
            f'cmd /c "hostname & whoami & ipconfig & type {path}"'
            if windows
            else f"hostname; whoami; ip a; cat {shlex.quote(path)}"
        )
        tmux.run(["send-keys", "-t", pane, "-l", line], check=False)
        tmux.run(["send-keys", "-t", pane, "Enter"], check=False)
        delay = "1.5"
    copied = _collect_shells(settings, workspace, context.root, target)
    if copied:
        print(f"Shell logs  {len(copied)} new file(s) → captures/…/shells/")
    if not screenshot and not no_screenshot and (interactive or can_prompt()):
        screenshot = confirm("Take the proof screenshot now?", default=True)
    # Ask before scheduling: from the palette popup, the popup must close before
    # the screenshot fires, so close-out then follows the shot in a new popup.
    close_after = (
        kind == "root"
        and (interactive or can_prompt())
        and confirm(
            f"Close out {target} after this (checklist, readable logs, stop)?",
            default=False,
        )
    )
    popup = bool(os.environ.get("TACMUX_POPUP"))
    scheduled = False
    if screenshot and not no_screenshot:
        follow = _close_popup(context.root, target) if close_after and popup else None
        scheduled = schedule_screenshot(
            workspace,
            context.root,
            target,
            identifier,
            delay=delay,
            then=follow,
            # A normal tmux pane has no popup to dismiss. Wait here rather
            # than putting the checklist (or a stopped session) in the shot.
            wait=close_after and not popup,
        )
    if close_after and popup and scheduled:
        print(f"Close-out for {target} opens after the screenshot.")
    elif close_after:
        return _close_command(settings, workspace, tmux, [target])
    elif kind == "root":
        print(f"Done with {target}? tm close (checklist, readable logs, stop)")
    return 0


def _close_popup(root: Path, target: str) -> list[str]:
    """A popup running tm close for the target, waiting for Enter at the end."""
    executable = shutil.which("tacmux") or str(Path.home() / ".local/bin/tacmux")
    client = os.environ.get("TACMUX_CLIENT", "")
    pane = os.environ.get("TMUX_PANE", "")
    return [
        "tmux",
        "display-popup",
        "-E",
        *(["-c", client] if client else []),
        *(["-t", pane] if pane else []),
        "-d",
        str(root),
        "-w",
        "80%",
        "-h",
        "75%",
        *(["-e", f"TMUX_PANE={pane}"] if pane else []),
        "-e",
        "TACMUX_POPUP=1",
        "sh",
        "-c",
        '"$0" close "$1"; printf "\\nPress Enter to close. "; read -r _',
        executable,
        target,
    ]


PROOF_SUMMARY = re.compile(r"^(user|root) flag\b", re.IGNORECASE)


def _close_items(
    workspace: Workspace, root: Path, target: str
) -> list[tuple[str, str]]:
    text = workspace.read(root)
    details = sitrep.details_map(text, target)
    access = details["Access"][0] or "none"
    items: list[tuple[str, str]] = []
    if access == "none":
        items.append(("!  Access none — record the access you gained", "access"))
    else:
        principal = details["Principal"][0] or "-"
        items.append((f"✓  Access {access} as {principal}", "ok"))
    todo = [
        t
        for t in sitrep.read_tasks(text, "TODO")
        if t.target == target and not t.complete
    ]
    if todo:
        items.append((f"!  {len(todo)} open TODO — complete or leave", "todo"))
    cleanup = [
        t
        for t in sitrep.read_tasks(text, "CLEANUP")
        if t.target == target and not t.complete
    ]
    for task in cleanup:
        items.append(
            (
                f"!  Cleanup {task.identifier}: {task.item[:50]} (release gate)",
                "cleanup",
            )
        )
    events = [e for e in sitrep.read_events(text) if e.target == target]
    proofs = [
        e for e in events if e.outcome == "success" and PROOF_SUMMARY.match(e.summary)
    ]
    items.append(
        (f"✓  Proof: {', '.join(e.identifier for e in proofs)}", "ok")
        if proofs
        else ("·  No proof recorded (info)", "proof")
    )
    confirmed = any(
        entry[0] == target
        for row in sitrep.read_global(text, "CREDENTIALS")
        for entry in sitrep.parse_confirmed_access(row[5])
    )
    items.append(
        ("✓  Credential confirmed", "ok")
        if confirmed
        else ("·  No confirmed credential (info)", "creds")
    )
    return items


def _busy_panes(tmux: TmuxService, root: Path, target: str) -> list[str]:
    name = tmux.session_name(root, target)
    return [
        f"{pane} {command}"
        for pane, command in tmux.panes(name)
        if command and command not in SHELL_COMMANDS
    ]


def _stop_after_close(tmux: TmuxService, root: Path, target: str, *, yes: bool) -> bool:
    label = target or "OPS"
    if not tmux.target_running(root, target):
        return False
    busy = _busy_panes(tmux, root, target)
    if busy:
        detail = ", ".join(busy)
        if yes:
            print(f"Stopping {label} with running programs: {detail}")
        elif not confirm(
            f"{label} still runs {detail}. Stop it anyway?", default=False
        ):
            print(f"Left {label} running.")
            return False
    print(f"Stopping {label}")
    tmux.stop(root, target)
    return True


def _close_target(
    settings: Settings,
    workspace: Workspace,
    tmux: TmuxService,
    root: Path,
    target: str,
    *,
    yes: bool,
    no_stop: bool,
) -> int:
    context = Context(root, target)
    _print_status(workspace, tmux, context, target)
    status = "complete"
    summary = ""
    if not yes:
        while True:
            print()
            choice = choose(
                [*_close_items(workspace, root, target), ("→  Continue", "continue")],
                f"Close {target} (Enter fixes a line)> ",
            )
            if choice == "continue":
                break
            if choice == "access":
                _access_command(settings, workspace, tmux, [], target=target)
            elif choice == "proof":
                _proof_command(settings, workspace, tmux, [], target=target)
            elif choice == "todo":
                _task_command(workspace, context, ["done"], cleanup=False)
            elif choice == "cleanup":
                _task_command(workspace, context, ["done"], cleanup=True)
            elif choice == "creds":
                _confirm_credential(workspace, context, [])
        status = choose(
            [(value, value) for value in TARGET_STATUSES],
            "Status> ",
            default="complete",
        )
        summary = ask("Final summary (optional)", required=False)
    if workspace.target_details(root, target)["Status"][0] != status:
        workspace.set_target_detail(root, target, "Status", status)
        print(f"Updated {target} Status: {status}")
    if summary:
        identifier = workspace.add_event(root, target, "success", summary)
        print(f"Logged {identifier} success: {target} — {summary}")
    saved, copied = _snapshot(settings, workspace, tmux, root, target)
    _report_snapshot(root, saved, copied)
    # Cleanup is the release gate: say so last, before the session goes away.
    still_open = [
        task
        for task in sitrep.read_tasks(workspace.read(root), "CLEANUP")
        if task.target == target and not task.complete
    ]
    if still_open:
        print(f"Reminder: {len(still_open)} cleanup item(s) still open on {target}:")
        for task in still_open:
            print(f"  {task.identifier}  {task.item}")
    names = workspace.target_details(root, target)["Hostnames"][0].split()
    # A finished box's vhosts otherwise pile up in /etc/hosts across boxes.
    if (
        names
        and status == "complete"
        and not yes
        and confirm(f"Remove {' '.join(names)} from /etc/hosts?", default=False)
    ):
        _copy_hosts_removal(tmux, names)
    if not no_stop:
        _stop_after_close(tmux, root, target, yes=yes)
    return 0


def _close_engagement(
    settings: Settings,
    workspace: Workspace,
    tmux: TmuxService,
    root: Path,
    *,
    yes: bool,
    no_stop: bool,
) -> int:
    _print_status(workspace, tmux, Context(root, ""), "")
    text = workspace.read(root)
    open_cleanup = [t for t in sitrep.read_tasks(text, "CLEANUP") if not t.complete]
    if open_cleanup:
        print("\nOpen cleanup (release gate):")
        for task in open_cleanup:
            print(f"  {task.identifier}  {task.target:12} {task.item}")
        while (
            not yes
            and open_cleanup
            and confirm("Mark a cleanup item done now?", default=False)
        ):
            _task_command(workspace, Context(root, ""), ["done"], cleanup=True)
            text = workspace.read(root)
            open_cleanup = [
                t for t in sitrep.read_tasks(text, "CLEANUP") if not t.complete
            ]
    if not yes and not confirm(
        "Save readable logs and stop every session of this engagement?", default=True
    ):
        raise ValidationError("engagement close cancelled")
    current_root, current_target = tmux.current_context()
    inside = (
        current_target
        if current_root is not None and current_root.resolve() == root.resolve()
        else None
    )
    live = [t for t in workspace.targets(root) if tmux.target_running(root, t)]
    # The session running this command is stopped last so the output survives.
    ordered = [t for t in live if t != inside] + [t for t in live if t == inside]
    from .render import refresh_readable

    # Readable logs need no live session: render every pane log, and copy
    # shell logs for every target, including ones stopped earlier.
    try:
        saved = refresh_readable(root)
    except OSError as exc:
        print(f"tacmux: readable logs failed: {exc}", file=sys.stderr)
        saved = []
    copied = [
        path
        for name in workspace.targets(root)
        for path in _collect_shells(settings, workspace, root, name)
    ]
    _report_snapshot(root, saved, copied)
    if open_cleanup:
        print(f"Reminder: {len(open_cleanup)} cleanup item(s) still open.")
    if not no_stop:
        # Other targets, then OPS, then the session running this command.
        sequence = [t for t in ordered if t != inside] + [""]
        if inside:
            sequence.append(inside)
        for target in sequence:
            _stop_after_close(tmux, root, target, yes=yes)
    return 0


def _close_command(
    settings: Settings,
    workspace: Workspace,
    tmux: TmuxService,
    arguments: Sequence[str],
) -> int:
    """tm close [TARGET | --engagement] [--yes] [--no-stop]"""
    context = resolve(settings, tmux)
    words = list(arguments)
    yes = bool(_take_option(words, {"--yes", "-y"}))
    no_stop = bool(_take_option(words, {"--no-stop"}))
    engagement = bool(_take_option(words, {"--engagement"}))
    if words:
        target = workspace.canonical_target(context.root, words[0])
    elif engagement:
        target = ""
    elif context.target:
        target = context.target
    elif yes:
        target = ""
    else:
        target = choose(
            [
                ("Entire engagement", ""),
                *((t, t) for t in workspace.targets(context.root)),
            ],
            "Close> ",
            default="",
        )
    if target:
        return _close_target(
            settings, workspace, tmux, context.root, target, yes=yes, no_stop=no_stop
        )
    return _close_engagement(
        settings, workspace, tmux, context.root, yes=yes, no_stop=no_stop
    )


def _dispatch(
    settings: Settings,
    workspace: Workspace,
    tmux: TmuxService,
    command: str,
    rest: list[str],
) -> int:
    workspace.change_label = _change_label(command, rest)
    if command == "menu":
        return _palette(settings, workspace, tmux)
    if command == "undo":
        return _undo(workspace, resolve(settings, tmux), rest)
    if command == "snap":
        return _snap_command(settings, workspace, tmux, rest)
    if command == "evidence":
        return _evidence_command(settings, workspace, tmux, rest)
    if command == "access":
        return _access_command(settings, workspace, tmux, rest)
    if command in {"proof", "flag"}:
        return _proof_command(settings, workspace, tmux, rest)
    if command == "close":
        return _close_command(settings, workspace, tmux, rest)
    if command == "switch":
        return _switch(settings, workspace, tmux)
    if command == "notes":
        from .notes import notes_command

        return notes_command(settings, workspace, rest)
    if command == "init":
        from .config import display_path

        if len(rest) > 2:
            raise ValidationError("usage: tm init [NAME] [ENDPOINT]")
        name = rest[0] if rest else ask("Engagement name")
        endpoint = rest[1] if len(rest) > 1 else ""
        existed = (settings.workspace / name).exists()
        root = workspace.create_engagement(name)
        print(root)
        if (root / "SITREP.md").is_symlink():
            where = display_path(workspace.sitrep_path(root))
            if existed:
                print(f"Opened existing {root.name}; SITREP: {where}")
            else:
                print(f"SITREP: {where} (notes folder: change with tm notes)")
                print(
                    "Warning: this external notes location receives raw "
                    "credentials stored in SITREP."
                )
        target = ""
        if workspace.targets(root):
            if endpoint:
                raise ValidationError(
                    f"{root.name} already has targets; use tm target add NAME ENDPOINT"
                )
        elif endpoint:
            # One box, one target: `tm init Fractal 192.168.1.5` → FRACTAL.
            target = _default_target_name(settings, name)
        elif can_prompt() and confirm("Add the first target now?", default=True):
            target = ask(
                "Target name",
                default=_default_target_name(settings, name),
                prefill=True,
            )
            endpoint = ask("Endpoint")
        if target:
            target = workspace.add_target(root, target, endpoint)
            print(f"Created {target} ({endpoint}): {root / 'targets' / target}")
            return _offer_session(tmux, root, target)
        print("Run tm switch to enter the operations session.")
        return 0
    if command == "health":
        return _health(settings, workspace, tmux)
    if command == "stop":
        return _stop(workspace, tmux, rest)
    if command == "target":
        return _target_command(settings, workspace, tmux, rest)
    if command == "status":
        context = resolve(settings, tmux)
        if rest and rest[0].casefold() in OPS_WORDS:
            context, rest = Context(context.root, ""), []
        _print_status(workspace, tmux, context, rest[0] if rest else "")
        return 0
    if command == "sitrep":
        return _sitrep_command(settings, workspace, tmux, rest)
    if command == "log":
        return _log_command(settings, workspace, tmux, rest)
    if command == "done":
        return _log_command(settings, workspace, tmux, rest, forced_outcome="success")
    if command == "fail":
        return _log_command(settings, workspace, tmux, rest, forced_outcome="failed")
    if command == "history":
        context = resolve(settings, tmux)
        _history(workspace, context, rest)
        return 0
    if command == "creds":
        return _credential_command(workspace, resolve(settings, tmux), rest)
    if command == "ports":
        return _ports_command(settings, workspace, tmux, rest)
    if command == "todo":
        return _task_command(workspace, resolve(settings, tmux), rest, cleanup=False)
    if command == "cleanup":
        return _task_command(workspace, resolve(settings, tmux), rest, cleanup=True)
    if command == "discover":
        return _discover_command(settings, workspace, tmux, rest)
    if command == "clip":
        return clipboard_copy(tmux, sys.stdin.buffer.read())
    raise ValidationError(f"unknown command: {command}\n\n{USAGE}")


# A single word such as -x or --flag; quoted text with spaces is log text.
OPTION_TOKEN = re.compile(r"--?[A-Za-z][A-Za-z0-9_-]*(=\S*)?")
EVIDENCE_OPTIONS = (
    "-c",
    "--capture",
    "--capture-id",
    "-i",
    "--image",
    "-s",
    "--screenshot",
    "-l",
    "--last",
)
# Options each command accepts before the "--" sentinel. Everything else that
# starts with "-" is refused so a mistyped flag is never recorded as data.
COMMAND_OPTIONS: dict[str, frozenset[str]] = {
    "log": frozenset(EVIDENCE_OPTIONS),
    "done": frozenset(EVIDENCE_OPTIONS),
    "fail": frozenset(EVIDENCE_OPTIONS),
    "target": frozenset({"--clear", "--all", "--none"}),
    "history": frozenset({"--outcome"}),
    "undo": frozenset({"--yes", "-y"}),
    "access": frozenset({"--via", "--cred", "-c", "--capture", "-s", "--screenshot"}),
    "proof": frozenset({"--show", "-s", "--screenshot", "--no-screenshot"}),
    "close": frozenset({"--yes", "-y", "--no-stop", "--engagement"}),
    "flag": frozenset({"--show", "-s", "--screenshot", "--no-screenshot"}),
}
SENTINEL_AWARE = frozenset({"log", "done", "fail"})


def _checked_arguments(command: str, arguments: Sequence[str]) -> list[str]:
    allowed = COMMAND_OPTIONS.get(command, frozenset())
    checked: list[str] = []
    for index, value in enumerate(arguments):
        if value == "--":
            if command in SENTINEL_AWARE:
                return [*checked, *arguments[index:]]
            return [*checked, *arguments[index + 1 :]]
        if OPTION_TOKEN.fullmatch(value) and value not in allowed:
            raise ValidationError(
                f"unknown option {value} for tm {command}; put -- before text "
                f"that starts with '-' (see tm {command} --help)"
            )
        checked.append(value)
    return checked


def _default_target_name(settings: Settings, name: str) -> str:
    """NAME in capitals, without a leading notes-folder prefix (PG-Kevin → KEVIN)."""
    upper = name.upper()
    folder = settings.sitrep_root.name.upper() if settings.sitrep_root else ""
    prefix = f"{folder}-"
    if folder and upper.startswith(prefix) and len(upper) > len(prefix):
        return upper[len(prefix) :]
    return upper


def _shell_init(arguments: Sequence[str]) -> int:
    from . import journal

    shell = arguments[0] if arguments else ""
    if shell != "zsh":
        raise ValidationError(
            "tm shell-init supports zsh only for now: "
            'add eval "$(tacmux shell-init zsh)" to ~/.zshrc'
        )
    print(
        journal.zsh_snippet(sys.executable, str(Path(journal.__file__).resolve())),
        end="",
    )
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    try:
        if arguments and arguments[0] in {"help", "--help", "-h"}:
            topic = arguments[1] if len(arguments) > 1 else ""
            print(command_help(topic) if topic else USAGE, end="")
            return 0
        if (
            arguments
            and arguments[0] in known_help_topics()
            and wants_help(arguments[1:])
        ):
            print(command_help(arguments[0]), end="")
            return 0
        if arguments and arguments[0] in {"version", "--version", "-v"}:
            print(f"tacmux {__version__}")
            return 0
        if arguments and arguments[0] == "shell-init":
            return _shell_init(arguments[1:])
        if arguments and arguments[0] == "_internal":
            return _internal(arguments[1:])
        if arguments and arguments[0] == "_complete":
            return _completion_values(arguments[1:])
        settings, workspace, tmux = _settings_services()
        if arguments[:1] != ["health"]:  # health only reads
            workspace.initialize()
        if not arguments:
            return _default_entry(settings, workspace, tmux)
        if arguments == ["switch"]:
            return _switch(settings, workspace, tmux)
        command, *rest = arguments
        # Verb first ("tm add ports") is a common slip; run the real form.
        if rest and rest[0] in VERB_FIRST.get(command, ()):
            command, rest = rest[0], [command, *rest[1:]]
        rest = _checked_arguments(command, rest)
        return _dispatch(settings, workspace, tmux, command, rest)
    except Cancelled:
        return 0  # Esc in a picker: nothing was recorded
    except (KeyboardInterrupt, EOFError):
        # A prompt leaves the cursor after its label; finish that line first.
        print("\ntacmux: cancelled", file=sys.stderr)
        return 130
    except (TacmuxError, OSError, ValueError) as exc:
        print(f"tacmux: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
