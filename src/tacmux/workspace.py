"""Filesystem-backed engagement operations with SITREP as the source of truth."""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, replace
from datetime import datetime, timezone
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from typing import Callable, Iterator, Sequence

from .config import Settings
from .errors import (
    ConflictError,
    ExternalToolError,
    SafetyError,
    TacmuxError,
    ValidationError,
)
from . import sitrep


TARGET_DIRECTORIES = ("scans", "payloads", "loot", "screenshots", "working")
UNDO_LIMIT = 25
OUTCOMES = ("info", "success", "partial", "failed")
TARGET_STATUSES = ("new", "active", "blocked", "complete")
ACCESS_LEVELS = ("none", "authenticated", "user", "admin", "system", "domain")
IMAGE_LIMIT = 25 * 1024 * 1024
IMAGE_SUFFIXES = {".gif", ".jpeg", ".jpg", ".png", ".webp"}


@dataclass(slots=True, frozen=True)
class CaptureRecord:
    identifier: str
    status: str
    tool: str
    path: str
    command: str
    finished: str = ""  # NOCAP finished_at (or started_at), ISO 8601 UTC


def utc_now() -> str:
    """UTC to the second: SITREP stays readable (see evidence._passed_over)."""
    return (
        datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def validate_name(value: str, kind: str = "name") -> str:
    result = value.strip()
    if not result:
        raise ValidationError(f"{kind} cannot be empty")
    if result in {".", ".."} or "/" in result or "\0" in result:
        raise ValidationError(f"{kind} cannot contain path separators")
    if any(ord(character) < 32 or ord(character) == 127 for character in result):
        raise ValidationError(f"{kind} cannot contain control characters")
    if len(result) > 80:
        raise ValidationError(f"{kind} cannot exceed 80 characters")
    return result


def validate_value(value: str, field: str, *, required: bool = True) -> str:
    result = value.strip()
    if required and not result:
        raise ValidationError(f"{field} cannot be empty")
    if "\0" in result or "\n" in result or "\r" in result:
        raise ValidationError(f"{field} must be a single line")
    return result


def validate_code(value: str) -> str:
    """A code block may span lines but holds no other control characters."""
    result = value.strip("\n").rstrip()
    if any(
        (ord(character) < 32 and character not in "\n\t") or ord(character) == 127
        for character in result
    ):
        raise ValidationError("code cannot contain control characters")
    return result


def validate_confirmation_component(value: str, field: str) -> str:
    result = validate_value(value, field)
    if ";" in result or "·" in result:
        raise ValidationError(f"{field} cannot contain ';' or '·'")
    return result


# "engagement" and "ops" are TACMUX's own scopes; ".nocap" is NOCAP's metadata
# directory under captures/, which NOCAP refuses as a route.
RESERVED_TARGET_NAMES = frozenset({"engagement", "ops", ".nocap"})


def validate_target_name(value: str) -> str:
    return validate_confirmation_component(
        validate_name(value, "target name"), "target name"
    )


def raise_access(
    text: str,
    target: str,
    access: str,
    principal: str = "",
    method: str = "",
    *,
    refine: bool = False,
) -> str:
    """Raise a target's Access (never lower it); set Principal/Method with it.

    With `refine`, the same level also updates Principal/Method: an explicit
    access record says how the current level was actually reached. A raise
    without a method clears Method/Path, because the old value described how
    the lower level was reached.
    """
    current = sitrep.details_map(text, target)["Access"][0] or "none"
    rank, now = ACCESS_LEVELS.index(access), ACCESS_LEVELS.index(current)
    if rank < now or (rank == now and not refine):
        return text
    if rank > now:
        text = sitrep.set_detail(text, target, "Access", access)
    if principal:
        text = sitrep.set_detail(text, target, "Principal", principal)
    if method or rank > now:
        text = sitrep.set_detail(text, target, "Method/Path", method)
    return text


def confirmation_text(
    text: str,
    credential: str,
    target: str,
    access: str,
    service: str,
    notes: str = "",
) -> str:
    """Record where a credential works and raise the target's Access with it."""
    credentials = sitrep.read_global(text, "CREDENTIALS")
    match = next((row for row in credentials if row[0] == credential), None)
    if match is None:
        raise ValidationError(f"unknown credential: {credential}")
    entries = sitrep.parse_confirmed_access(match[5])
    key = (target.casefold(), service.casefold())
    replacement = (target, service, access)
    for index, entry in enumerate(entries):
        if (entry[0].casefold(), entry[1].casefold()) == key:
            entries[index] = replacement
            break
    else:
        entries.append(replacement)
    match[5] = sitrep.render_confirmed_access(entries)
    match[7] = utc_now()
    if notes:
        tagged = f"[{target} / {service}] {notes}"
        match[8] = f"{match[8]}; {tagged}" if match[8] else tagged
    updated = sitrep.write_global(text, "CREDENTIALS", credentials)
    return raise_access(
        updated, target, access, match[1], f"Credential {credential} via {service}"
    )


def _validated_confirmation(
    access: str, service: str, notes: str
) -> tuple[str, str, str]:
    access = access.casefold()
    if access not in ACCESS_LEVELS or access == "none":
        raise ValidationError(
            "confirmed access must be authenticated, user, admin, system, or domain"
        )
    return (
        access,
        validate_confirmation_component(service, "service"),
        validate_value(notes, "notes", required=False),
    )


def _private_directory(path: Path) -> None:
    if path.exists() and path.is_symlink():
        raise SafetyError(f"refusing linked directory: {path}")
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(path, 0o700)


def _atomic_write(path: Path, text: str) -> None:
    _private_directory(path.parent)
    if path.exists() and path.is_symlink():
        raise SafetyError(f"refusing linked file: {path}")
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.", dir=path.parent
    )
    temporary = Path(temporary_name)
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


NOTES_PIN = "notes_root"

PLACEHOLDER_IMAGE = re.compile(
    r"\*\*Image:\*\* _Not attached\._\n\n\*\*Caption:\*\* _[^\n]*_"
)


def _add_screenshots(body: str, summary: str, links: Sequence[str]) -> str:
    """Insert image links: replace the placeholder, extend Screenshots, or add it."""
    if not links:
        return body
    alt = summary.replace("\\", "\\\\").replace("]", "\\]")
    rendered = "\n\n".join(
        f"![{alt}](<{link}>)\n\n**Caption:** {summary}" for link in links
    )
    if PLACEHOLDER_IMAGE.search(body):
        return PLACEHOLDER_IMAGE.sub(lambda _m: rendered, body, count=1)
    heading = "#### Screenshots\n\n"
    if heading in body:
        start = body.index(heading) + len(heading)
        following = body.find("\n#### ", start)
        if following < 0:
            return f"{body.rstrip()}\n\n{rendered}"
        return f"{body[:following].rstrip()}\n\n{rendered}\n{body[following:]}"
    section = f"{heading}{rendered}"
    return f"{body.rstrip()}\n\n{section}" if body.strip() else section


class Workspace:
    def __init__(self, settings: Settings):
        self.settings = settings
        self.change_label = ""

    def initialize(self) -> None:
        _private_directory(self.settings.workspace)

    def pinned_notes_root(self, root: Path) -> Path | None:
        """The notes folder recorded when the engagement was created (3.4+)."""
        pin = self._contained(root, ".tacmux", NOTES_PIN)
        if not pin.is_file():
            return None
        value = pin.read_text(encoding="utf-8").strip()
        if not value or "\n" in value or not Path(value).is_absolute():
            raise SafetyError(f"invalid notes pin: {pin}")
        return Path(value)

    def notes_root(self, root: Path) -> Path:
        """Where this engagement's external SITREP lives (pin, else config)."""
        pinned = self.pinned_notes_root(root)
        if pinned is not None:
            return pinned
        if self.settings.sitrep_root is None:
            raise SafetyError("external SITREP requires paths.sitrep_root")
        return self.settings.sitrep_root

    def _write_pin(self, root: Path, notes_root: Path) -> None:
        _atomic_write(self._contained(root, ".tacmux", NOTES_PIN), f"{notes_root}\n")

    def needs_pin(self, root: Path) -> bool:
        """A pre-3.4 linked engagement that has no notes pin yet."""
        try:
            return (root / "SITREP.md").is_symlink() and self.pinned_notes_root(
                root
            ) is None
        except (TacmuxError, OSError):
            return False

    def pin_legacy(self, root: Path, *, strict: bool = False) -> bool:
        """Record the notes folder of a pre-3.4 linked engagement.

        Returns True when a pin was written. Only pins a link that validates
        under the configured root, so a broken link is never blessed. With
        strict, a valid engagement whose pin cannot be written raises, so a
        caller about to change the configured root can stop first.
        """
        if not self.needs_pin(root) or self.settings.sitrep_root is None:
            return False
        try:
            self._resolve_sitrep(root)
        except (TacmuxError, OSError):
            return False  # already unreachable under this root; nothing to keep
        try:
            self._write_pin(root, self.settings.sitrep_root)
        except (TacmuxError, OSError) as exc:
            if strict:
                raise SafetyError(
                    f"cannot record the notes folder of {root.name}: {exc}"
                ) from exc
            return False
        return True

    def _configured_sitrep(self, root: Path) -> Path:
        notes_root = self.notes_root(root)
        if not notes_root.is_dir() or notes_root.is_symlink():
            raise SafetyError(
                f"configured SITREP root is missing or linked: {notes_root}"
            )
        expected = notes_root / root.name / "SITREP.md"
        try:
            expected.resolve(strict=False).relative_to(notes_root.resolve(strict=True))
        except (OSError, ValueError) as exc:
            raise SafetyError(
                f"external SITREP escapes configured root: {expected}"
            ) from exc
        return expected

    def _resolve_sitrep(self, root: Path, *, require_exists: bool = True) -> Path:
        link = root / "SITREP.md"
        if link.is_symlink():
            expected = self._configured_sitrep(root)
            try:
                actual = link.resolve(strict=require_exists)
            except OSError as exc:
                raise SafetyError(f"cannot resolve linked SITREP: {link}") from exc
            if actual != expected.resolve(strict=require_exists):
                raise SafetyError(
                    f"linked SITREP has an unexpected destination: {link}"
                )
            if expected.is_symlink():
                raise SafetyError(f"refusing linked external SITREP: {expected}")
            path = expected
        else:
            path = self._contained(root, "SITREP.md")
        if require_exists and (not path.is_file() or path.is_symlink()):
            raise ValidationError(f"SITREP is missing or unsafe: {path}")
        return path

    def _contained(self, root: Path, *parts: str) -> Path:
        base = root.resolve(strict=True)
        candidate = root.joinpath(*parts)
        current = root
        for part in parts:
            current /= part
            if current.exists() and current.is_symlink():
                raise SafetyError(f"refusing linked TACMUX path: {current}")
        try:
            candidate.resolve(strict=False).relative_to(base)
        except (OSError, ValueError) as exc:
            raise SafetyError(f"path escapes engagement: {candidate}") from exc
        return candidate

    def is_engagement(self, root: Path) -> bool:
        if not (
            root.is_dir()
            and not root.is_symlink()
            and (root / ".tacmux/version").is_file()
            and (root / "SITREP.md").is_file()
        ):
            return False
        try:
            self._resolve_sitrep(root)
        except (SafetyError, ValidationError, OSError):
            return False
        return True

    def engagements(self) -> list[Path]:
        return [
            root for root in self.engagement_candidates() if self.is_engagement(root)
        ]

    def engagement_candidates(self) -> list[Path]:
        """Include marked workspaces whose note needs repair."""
        if not self.settings.workspace.is_dir():
            return []
        return sorted(
            (
                child
                for child in self.settings.workspace.iterdir()
                if child.is_dir()
                and not child.is_symlink()
                and (child / ".tacmux/version").is_file()
            ),
            key=lambda path: path.name.casefold(),
        )

    def create_engagement(self, name: str) -> Path:
        name = validate_name(name, "engagement name")
        self.initialize()
        root = self._contained(self.settings.workspace, name)
        if root.exists():
            if self.is_engagement(root):
                return root
            raise ConflictError(
                f"directory exists but is not a TACMUX engagement: {root}"
            )
        root.mkdir(mode=0o700)
        external_directory: Path | None = None
        external_created = False
        try:
            for relative in (
                ".tacmux",
                "credentials",
                "credentials/keys",
                "captures",
                "captures/.nocap",
                "captures/ops",
                "logs",
                "targets",
            ):
                _private_directory(root / relative)
            _atomic_write(root / ".tacmux/version", "3\n")
            document = sitrep.initial_document(name)
            if self.settings.sitrep_root is None:
                _atomic_write(root / "SITREP.md", document)
            else:
                destination = self._configured_sitrep(root)
                external_directory = destination.parent
                if external_directory.exists():
                    raise ConflictError(
                        f"external engagement notes already exist: {external_directory}"
                    )
                external_directory.mkdir(mode=0o700)
                external_created = True
                _atomic_write(destination, document)
                os.symlink(destination, root / "SITREP.md")
                self._write_pin(root, self.settings.sitrep_root)
            self._sync_credentials(root, document)
        except BaseException:
            shutil.rmtree(root, ignore_errors=True)
            if external_directory is not None and external_created:
                shutil.rmtree(external_directory, ignore_errors=True)
            raise
        return root

    def validate_notes_folder(self, folder: Path) -> Path:
        """A real, writable directory outside the workspace and not a note."""
        if folder.is_symlink():
            raise SafetyError(f"refusing linked notes folder: {folder}")
        resolved = folder.resolve(strict=False)
        if not resolved.is_dir():
            raise ValidationError(f"notes folder does not exist: {folder}")
        if not os.access(resolved, os.W_OK):
            raise ValidationError(f"notes folder is not writable: {folder}")
        workspace = self.settings.workspace.resolve(strict=False)
        if resolved == workspace or resolved.is_relative_to(workspace):
            raise ValidationError("notes folder must be outside the workspace")
        if (resolved / "SITREP.md").exists():
            raise ValidationError(
                f"{folder} is an engagement's note folder; pick its parent"
            )
        return resolved

    def move_notes(self, root: Path, folder: Path) -> Path:
        """Move an engagement's note folder (SITREP + images) to another root."""
        destination_root = self.validate_notes_folder(folder)
        with self.locked(root):
            link = root / "SITREP.md"
            if not link.is_symlink():
                raise ValidationError(
                    f"{root.name} keeps its SITREP in the workspace; nothing to move"
                )
            source = self._resolve_sitrep(root).parent
            old_root = source.parent
            if old_root == destination_root:
                raise ValidationError(f"{root.name} is already in {folder}")
            destination = destination_root / root.name
            if destination.exists() or destination.is_symlink():
                raise ConflictError(f"notes already exist: {destination}")
            if os.stat(source).st_dev != os.stat(destination_root).st_dev:
                raise ValidationError(
                    "notes folders are on different filesystems; move the folder "
                    f"manually to {destination}, then relink {link}"
                )
            os.rename(source, destination)
            try:
                self._relink(root, destination / "SITREP.md")
                self._write_pin(root, destination_root)
                self._resolve_sitrep(root)
            except BaseException:
                os.rename(destination, source)
                self._relink(root, source / "SITREP.md")
                self._write_pin(root, old_root)
                raise
        return destination / "SITREP.md"

    def _relink(self, root: Path, destination: Path) -> None:
        directory = self._contained(root, ".tacmux")
        temporary = directory / f".link.{os.getpid()}.{os.urandom(4).hex()}"
        os.symlink(destination, temporary)
        try:
            os.replace(temporary, root / "SITREP.md")
        except BaseException:
            temporary.unlink(missing_ok=True)
            raise

    def find_root(self, path: Path) -> Path | None:
        candidate = path.resolve(strict=False)
        for parent in (candidate, *candidate.parents):
            if self.is_engagement(parent):
                return parent
        return None

    def targets(self, root: Path) -> list[str]:
        self.require_engagement(root)
        target_root = self._contained(root, "targets")
        return sorted(
            (
                child.name
                for child in target_root.iterdir()
                if child.is_dir() and not child.is_symlink()
            ),
            key=str.casefold,
        )

    def require_engagement(self, root: Path) -> None:
        if not self.is_engagement(root):
            raise ValidationError(f"not a TACMUX v3 engagement: {root}")

    def sitrep_path(self, root: Path) -> Path:
        self.require_engagement(root)
        return self._resolve_sitrep(root)

    def read(self, root: Path) -> str:
        path = self.sitrep_path(root)
        try:
            return path.read_text(encoding="utf-8")
        except OSError as exc:
            raise ValidationError(f"cannot read {path}: {exc}") from exc

    @contextmanager
    def locked(self, root: Path) -> Iterator[None]:
        self.require_engagement(root)
        lock_path = self._contained(root, ".tacmux", "lock")
        descriptor = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            _private_directory(self._contained(root, "credentials", "keys"))
            self.pin_legacy(root)
            yield
        finally:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
            os.close(descriptor)

    def mutate(
        self,
        root: Path,
        operation: Callable[[str], str],
        *,
        transparent: bool = False,
    ) -> str:
        """Apply operation to SITREP under the lock.

        A transparent change (automatic bookkeeping such as marking a target
        active when its session starts) is not an undo step of its own. It is
        folded into the latest undo snapshot instead, so `tm undo` still
        reverts the operator's last change and keeps the bookkeeping.
        """
        with self.locked(root):
            previous = self.read(root)
            updated = operation(previous)
            if not transparent:
                return self._commit(root, previous, updated)
            fold = self._prepare_fold(root, previous, operation)
            if fold is None:
                return self._commit(root, previous, updated)
            result = self._commit(root, previous, updated, journal=False)
            if result != previous and fold:
                path, entry = fold
                entry["after_sha256"] = hashlib.sha256(result.encode()).hexdigest()
                try:
                    _atomic_write(path, json.dumps(entry))
                except OSError:
                    # Keep undo consistent: record the change as its own step.
                    self._journal_change(root, previous, result)
            return result

    def _prepare_fold(
        self, root: Path, previous: str, operation: Callable[[str], str]
    ) -> tuple[Path, dict] | tuple[()] | None:
        """Plan folding a transparent change into the latest undo snapshot.

        Returns the entry to rewrite after the SITREP commit succeeds, an empty
        tuple when there is no history to protect, or None when the change must
        be journaled normally instead.
        """
        try:
            change = self.last_change(root)
        except TacmuxError:
            return None
        if change is None:
            return ()
        path, entry = change
        previous_hash = hashlib.sha256(previous.encode()).hexdigest()
        if entry.get("after_sha256") != previous_hash:
            return None
        if entry.get("barrier"):
            return path, entry  # history still starts here; only advance the hash
        try:
            entry["before"] = sitrep.normalize_document(operation(entry["before"]))
        except (TacmuxError, KeyError, ValueError):
            return None
        return path, entry

    def _commit(
        self,
        root: Path,
        previous: str,
        updated: str,
        *,
        allow_reference_problems: bool = False,
        journal: bool = True,
        undo_barrier: bool = False,
    ) -> str:
        if not updated.endswith("\n"):
            updated += "\n"
        updated = sitrep.normalize_document(updated)
        problems = self.validate(root, updated)
        if problems and not allow_reference_problems:
            raise ValidationError("; ".join(problems))
        try:
            existing = set(self.capture_route_problems(root, previous))
        except (TacmuxError, KeyError, ValueError):
            existing = set()
        added = [
            problem
            for problem in self.capture_route_problems(root, updated)
            if problem not in existing
        ]
        if added:
            raise ValidationError("; ".join(added))
        path = self.sitrep_path(root)
        try:
            current = path.read_text(encoding="utf-8")
        except OSError as exc:
            raise ValidationError(f"cannot re-read {path}: {exc}") from exc
        if current != previous:
            raise ConflictError("SITREP changed in another editor; retry the command")
        os.chmod(path, 0o600)
        if updated != previous:
            try:
                _atomic_write(path, updated)
            except OSError:
                # replace() can succeed before the directory fsync fails. The
                # saved note must retain its matching target tree and evidence.
                if path.read_text(encoding="utf-8") != updated:
                    raise
                print(
                    "tacmux: SITREP saved, but write durability could not be confirmed",
                    file=sys.stderr,
                )
        if journal and (updated != previous or undo_barrier):
            self._journal_change(root, previous, updated, barrier=undo_barrier)
        try:
            self._sync_credentials(root, updated)
        except (OSError, TacmuxError) as exc:
            print(
                "tacmux: SITREP saved; credential files need repair. "
                f"Run tm sitrep sync before using them: {exc}",
                file=sys.stderr,
            )
        return updated

    # Undo journal ---------------------------------------------------------
    # Each committed change stores the previous SITREP and a hash of the new
    # one. Undo restores only while SITREP still matches that hash, so manual
    # Obsidian or $EDITOR work is never overwritten. Target directory operations
    # start a new history: a document-only undo cannot safely reverse them.

    def _undo_directory(self, root: Path) -> Path:
        directory = self._contained(root, ".tacmux", "undo")
        _private_directory(directory)
        return directory

    @staticmethod
    def _target_identities(text: str) -> set[str]:
        return {section.name for section in sitrep.target_sections(text)}

    def _journal_change(
        self, root: Path, previous: str, updated: str, *, barrier: bool = False
    ) -> None:
        try:
            directory = self._undo_directory(root)
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
            previous_targets = self._target_identities(previous)
            updated_targets = self._target_identities(updated)
            barrier = barrier or previous_targets != updated_targets
            entry = {
                "time": utc_now(),
                "label": self.change_label or "TACMUX change",
                "after_sha256": hashlib.sha256(updated.encode()).hexdigest(),
            }
            if barrier:
                entry["barrier"] = True
            else:
                entry["before"] = previous
            _atomic_write(directory / f"{stamp}.json", json.dumps(entry))
            entries = sorted(directory.glob("*.json"))
            # Persist the boundary before pruning: even interrupted cleanup
            # must not expose snapshots from the old target directory layout.
            stale_entries = (
                [path for path in entries if path.name != f"{stamp}.json"]
                if barrier
                else entries[:-UNDO_LIMIT]
            )
            for stale in stale_entries:
                stale.unlink(missing_ok=True)
        except (OSError, TacmuxError) as exc:
            print(f"tacmux: undo journal not written: {exc}", file=sys.stderr)

    def last_change(self, root: Path) -> tuple[Path, dict] | None:
        directory = self._undo_directory(root)
        entries = sorted(directory.glob("*.json"))
        if not entries:
            return None
        path = entries[-1]
        try:
            return path, json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ValidationError(f"undo journal entry is unreadable: {path}") from exc

    def require_undoable(self, entry: dict, current: str) -> None:
        # Recognize pre-boundary journal entries too, so upgrades fail clearly
        # rather than trying to restore a document for a different target tree.
        if entry.get("barrier") or self._target_identities(
            entry["before"]
        ) != self._target_identities(current):
            raise ValidationError(
                "undo history starts after target directory changes; "
                "target add/rename/delete cannot be undone. "
                "Only later SITREP-only changes can be undone"
            )

    def undo_last_change(self, root: Path, *, expected: tuple[Path, dict]) -> dict:
        with self.locked(root):
            change = self.last_change(root)
            if change != expected:
                raise ConflictError(
                    "undo history changed while awaiting confirmation; "
                    "run tm undo again to preview the latest change"
                )
            if change is None:
                raise ValidationError("nothing to undo")
            path, entry = change
            current = self.read(root)
            self.require_undoable(entry, current)
            if hashlib.sha256(current.encode()).hexdigest() != entry["after_sha256"]:
                raise ConflictError(
                    "SITREP changed after that TACMUX change (manual or other edit); "
                    "undo refused — fix it with tm sitrep or tm log edit"
                )
            self._commit(root, current, entry["before"], journal=False)
            path.unlink(missing_ok=True)
        return entry

    def _target_path(self, root: Path, target: str) -> Path:
        target = validate_target_name(target)
        return self._contained(root, "targets", target)

    def target_exists(self, root: Path, target: str) -> bool:
        return target.casefold() in {name.casefold() for name in self.targets(root)}

    def canonical_target(self, root: Path, target: str) -> str:
        matches = [
            name for name in self.targets(root) if name.casefold() == target.casefold()
        ]
        if not matches:
            raise ValidationError(f"unknown target: {target}")
        return matches[0]

    def add_target(self, root: Path, name: str, endpoint: str) -> str:
        name = validate_target_name(name)
        if name.casefold() in RESERVED_TARGET_NAMES:
            raise ValidationError(f"reserved target name: {name}")
        endpoint = validate_value(endpoint, "endpoint")
        with self.locked(root):
            existing = self.targets(root)
            if name.casefold() in {value.casefold() for value in existing}:
                raise ConflictError(f"target already exists: {name}")
            path = self._target_path(root, name)
            path.mkdir(mode=0o700)
            try:
                for directory in TARGET_DIRECTORIES:
                    _private_directory(path / directory)
                previous = self.read(root)
                updated = sitrep.add_target(previous, name, endpoint)
                self._commit(root, previous, updated, undo_barrier=True)
            except BaseException:
                shutil.rmtree(path, ignore_errors=True)
                raise
        return name

    def target_details(self, root: Path, target: str) -> dict[str, tuple[str, str]]:
        target = self.canonical_target(root, target)
        text = self.read(root)
        missing, orphaned = self._target_identity_drift(root, text)
        if missing or orphaned:
            raise ValidationError(self._target_identity_problem(missing, orphaned))
        return sitrep.details_map(text, target)

    def _target_identity_drift(
        self, root: Path, text: str
    ) -> tuple[list[str], list[str]]:
        directories = set(self.targets(root))
        headings = {section.name for section in sitrep.target_sections(text)}
        missing = sorted(directories - headings, key=str.casefold)
        orphaned = sorted(headings - directories, key=str.casefold)
        return missing, orphaned

    @staticmethod
    def _target_identity_problem(missing: list[str], orphaned: list[str]) -> str:
        if len(missing) == len(orphaned) == 1:
            old, new = missing[0], orphaned[0]
            command = f"tm target rename {shlex.quote(old)} {shlex.quote(new)}"
            return (
                f"target identity mismatch: directory {old} has SITREP heading "
                f"{new}; restore the heading or run: {command}"
            )
        parts = []
        if missing:
            parts.append("directories missing SITREP headings: " + ", ".join(missing))
        if orphaned:
            parts.append("SITREP headings missing directories: " + ", ".join(orphaned))
        return "target identity mismatch: " + "; ".join(parts)

    def syncable_missing_targets(self, root: Path, text: str) -> list[str]:
        missing, orphaned = self._target_identity_drift(root, text)
        if orphaned:
            raise ValidationError(self._target_identity_problem(missing, orphaned))
        return missing

    def write_target_list(
        self, root: Path, selected: Sequence[str]
    ) -> tuple[Path, int]:
        with self.locked(root):
            available = {name.casefold(): name for name in self.targets(root)}
            targets: list[str] = []
            for value in selected:
                target = available.get(value.casefold())
                if target is None:
                    raise ValidationError(f"unknown target: {value}")
                if target not in targets:
                    targets.append(target)
            document = self.read(root)
            endpoints = list(
                dict.fromkeys(
                    sitrep.details_map(document, target)["Endpoint"][0]
                    for target in targets
                )
            )
            path = self._contained(root, "targets.txt")
            _atomic_write(path, "".join(f"{endpoint}\n" for endpoint in endpoints))
            return path, len(endpoints)

    def set_target_detail(
        self,
        root: Path,
        target: str,
        field: str,
        value: str,
        notes: str | None = None,
        *,
        transparent: bool = False,
    ) -> None:
        target = self.canonical_target(root, target)
        value = validate_value(value, field, required=False)
        if field == "Status" and value not in TARGET_STATUSES:
            raise ValidationError("status must be new, active, blocked, or complete")
        self.mutate(
            root,
            lambda text: sitrep.set_detail(text, target, field, value, notes),
            transparent=transparent,
        )

    def rename_target(self, root: Path, old: str, new: str) -> str:
        old = self.canonical_target(root, old)
        new = validate_target_name(new)
        if new.casefold() in RESERVED_TARGET_NAMES:
            raise ValidationError(f"reserved target name: {new}")
        if new.casefold() in {
            name.casefold()
            for name in self.targets(root)
            if name.casefold() != old.casefold()
        }:
            raise ConflictError(f"target already exists: {new}")
        with self.locked(root):
            old_path = self._target_path(root, old)
            new_path = self._target_path(root, new)
            text = self.read(root)
            missing, orphaned = self._target_identity_drift(root, text)
            heading_already_changed = missing == [old] and orphaned == [new]
            if (missing or orphaned) and not heading_already_changed:
                raise ValidationError(self._target_identity_problem(missing, orphaned))
            details_target = new if heading_already_changed else old
            details = sitrep.details_map(text, details_target)
            route = details["Capture Route"][0]
            capture_path = self._contained(root, "captures", route) if route else None
            route_has_files = bool(
                capture_path
                and capture_path.exists()
                and any(path.is_file() for path in capture_path.rglob("*"))
            )
            capture_renamed = False
            old_capture: Path | None = None
            new_capture: Path | None = None
            old_path.rename(new_path)
            try:
                updated = sitrep.rename_target(
                    text,
                    old,
                    new,
                    heading_already_changed=heading_already_changed,
                )
                if route.casefold() == ".nocap":
                    # Left over from before .nocap was reserved. That directory
                    # is NOCAP's shared metadata: assign a new route, move nothing.
                    if self._contained(root, "captures", new).exists():
                        raise ConflictError(
                            "capture route already exists for renamed target: "
                            f"captures/{new}"
                        )
                    updated = sitrep.set_detail(updated, new, "Capture Route", new)
                elif not route_has_files and route == old:
                    updated = sitrep.set_detail(updated, new, "Capture Route", new)
                    old_capture = self._contained(root, "captures", old)
                    new_capture = self._contained(root, "captures", new)
                    # Move only a real route directory; a stray file stays put.
                    if old_capture.is_dir():
                        if new_capture.exists():
                            raise ConflictError(
                                "capture route already exists for renamed target: "
                                f"{new_capture}"
                            )
                        old_capture.rename(new_capture)
                        capture_renamed = True
                self._commit(root, text, updated, undo_barrier=True)
            except BaseException:
                if capture_renamed and old_capture and new_capture:
                    new_capture.rename(old_capture)
                new_path.rename(old_path)
                raise
        return new

    def deletion_references(self, root: Path, target: str) -> list[str]:
        target = self.canonical_target(root, target)
        text = self.read(root)
        references: list[str] = []
        if any(event.target == target for event in sitrep.read_events(text)):
            references.append("operations log events")
        if any(task.target == target for task in sitrep.read_tasks(text, "TODO")):
            references.append("TODO items")
        if any(task.target == target for task in sitrep.read_tasks(text, "CLEANUP")):
            references.append("cleanup items")
        if any(
            confirmation_target == target
            for row in sitrep.read_global(text, "CREDENTIALS")
            for confirmation_target, _service, _access in sitrep.parse_confirmed_access(
                row[5]
            )
        ):
            references.append("confirmed credentials")
        if sitrep.read_target(text, target, "PORTS"):
            references.append("port records")
        route = sitrep.details_map(text, target)["Capture Route"][0]
        if route:
            capture = self._contained(root, "captures", route)
            if capture.exists() and any(path.is_file() for path in capture.rglob("*")):
                references.append("NOCAP captures")
        return references

    def delete_target(self, root: Path, target: str) -> None:
        target = self.canonical_target(root, target)
        with self.locked(root):
            references = self.deletion_references(root, target)
            if references:
                raise ConflictError(
                    f"cannot delete {target}; clear its " + ", ".join(references)
                )
            path = self._target_path(root, target)
            deleting = self._contained(root, ".tacmux", "deleting")
            _private_directory(deleting)
            staged = deleting / f"{target}-{os.getpid()}"
            path.rename(staged)
            try:
                previous = self.read(root)
                updated = sitrep.remove_target(previous, target)
                self._commit(root, previous, updated, undo_barrier=True)
            except BaseException:
                staged.rename(path)
                raise
            try:
                shutil.rmtree(staged)
            except OSError as exc:
                raise SafetyError(
                    f"target was removed but staged data remains at {staged}: {exc}"
                ) from exc

    def record_access(
        self,
        root: Path,
        target: str,
        access: str,
        summary: str,
        *,
        principal: str = "",
        method: str = "",
        notes: str = "",
        credential: str = "",
        credential_access: str = "",
        service: str = "",
        capture: CaptureRecord | None = None,
        images: Sequence[Path] = (),
        code: str = "",
    ) -> str:
        """One undoable change: success event + Access raise + credential use."""
        target = self.canonical_target(root, target)
        access = access.casefold()
        if access not in ACCESS_LEVELS or access == "none":
            raise ValidationError(
                "access must be authenticated, user, admin, system, or domain"
            )
        principal = validate_value(principal, "principal", required=False)
        method = validate_value(method, "method", required=False)
        if credential:
            confirmed, service, _ = _validated_confirmation(
                credential_access or access, service or "access", ""
            )

        def extra(text: str) -> str:
            text = raise_access(text, target, access, principal, method, refine=True)
            if credential:
                text = confirmation_text(text, credential, target, confirmed, service)
            return text

        return self.add_event(
            root,
            target,
            "success",
            summary,
            notes,
            capture=capture,
            images=images,
            transform=extra,
            code=code,
        )

    def attach_to_event(
        self,
        root: Path,
        identifier: str,
        *,
        capture: CaptureRecord | None = None,
        images: Sequence[Path] = (),
    ) -> None:
        """Add a capture and/or screenshots to an existing Operations Log entry."""
        image_sources = [self._validate_image(path) for path in images]
        if capture is None and not image_sources:
            raise ValidationError("nothing to attach")
        created_images: list[Path] = []
        with self.locked(root):
            previous = self.read(root)
            events = sitrep.read_events(previous)
            index = next(
                (i for i, event in enumerate(events) if event.identifier == identifier),
                None,
            )
            if index is None:
                raise ValidationError(f"unknown event: {identifier}")
            event = events[index]
            body = event.body
            capture_id = event.capture_id
            if capture:
                if capture_id:
                    raise ConflictError(
                        f"{identifier} already has capture {capture_id}"
                    )
                if any(other.capture_id == capture.identifier for other in events):
                    raise ConflictError(
                        f"capture is already attached: {capture.identifier}"
                    )
                capture_id = capture.identifier
                evidence = self._evidence_sections(capture)
                head, marker, tail = body.partition("#### Screenshots")
                if marker:
                    body = f"{head.rstrip()}\n\n{evidence}\n\n{marker}{tail}".strip()
                else:
                    body = f"{body}\n\n{evidence}".strip()
            try:
                links = [
                    self._copy_event_image(root, source, created_images)
                    for source in image_sources
                ]
                body = _add_screenshots(body, event.summary, links)
                events[index] = replace(event, capture_id=capture_id, body=body)
                self._commit(root, previous, sitrep.write_events(previous, events))
            except BaseException:
                for path in created_images:
                    path.unlink(missing_ok=True)
                raise

    def add_event(
        self,
        root: Path,
        target: str,
        outcome: str,
        summary: str,
        notes: str = "",
        *,
        capture: CaptureRecord | None = None,
        images: Sequence[Path] = (),
        transform: Callable[[str], str] | None = None,
        code: str = "",
    ) -> str:
        if target != "ENGAGEMENT":
            target = self.canonical_target(root, target)
        if outcome not in OUTCOMES:
            raise ValidationError("outcome must be info, success, partial, or failed")
        summary = validate_value(summary, "summary")
        notes = validate_value(notes, "notes", required=False)
        code = validate_code(code)
        image_sources = [self._validate_image(path) for path in images]
        created_images: list[Path] = []
        identifier = ""
        with self.locked(root):
            previous = self.read(root)
            events = sitrep.read_events(previous)
            if capture and any(
                event.capture_id == capture.identifier for event in events
            ):
                raise ConflictError(
                    f"capture is already attached: {capture.identifier}"
                )
            identifier = sitrep.next_event_id(events)
            try:
                image_links = [
                    self._copy_event_image(root, source, created_images)
                    for source in image_sources
                ]
                body = self._event_body(summary, notes, capture, image_links, code)
                event = sitrep.Event(
                    identifier,
                    utc_now(),
                    target,
                    outcome,
                    summary,
                    capture.identifier if capture else "",
                    body,
                )
                updated = sitrep.append_event(previous, event)
                if transform is not None:
                    updated = transform(updated)
                self._commit(root, previous, updated)
            except BaseException:
                for path in created_images:
                    path.unlink(missing_ok=True)
                raise
        return identifier

    @staticmethod
    def _validate_image(path: Path) -> Path:
        source = path.expanduser()
        if source.is_symlink() or not source.is_file():
            raise ValidationError(f"image is missing or unsafe: {source}")
        if re.search(r"[\x00-\x1f\x7f\\<>#?%]", source.name):
            raise ValidationError(
                "image filename cannot contain control characters, \\, <, >, #, ?, or %"
            )
        size = source.stat().st_size
        if not 0 < size <= IMAGE_LIMIT:
            raise ValidationError(
                f"image must be between 1 byte and {IMAGE_LIMIT} bytes"
            )
        if source.suffix.casefold() not in IMAGE_SUFFIXES:
            raise ValidationError(f"unsupported image type: {source.suffix or '-'}")
        try:
            with source.open("rb") as stream:
                header = stream.read(12)
        except OSError as exc:
            raise ValidationError(f"cannot read image {source}: {exc}") from exc
        valid = (
            header.startswith(b"\x89PNG\r\n\x1a\n")
            or header.startswith(b"\xff\xd8\xff")
            or header.startswith((b"GIF87a", b"GIF89a"))
            or (header.startswith(b"RIFF") and header[8:12] == b"WEBP")
        )
        if not valid:
            raise ValidationError(
                f"file does not match a supported image format: {source}"
            )
        return source

    def _copy_event_image(self, root: Path, source: Path, created: list[Path]) -> str:
        directory = self.sitrep_path(root).parent / "images"
        _private_directory(directory)
        destination = directory / source.name
        counter = 2
        while destination.exists() or destination.is_symlink():
            destination = directory / f"{source.stem}-{counter}{source.suffix.lower()}"
            counter += 1
        descriptor, temporary_name = tempfile.mkstemp(
            prefix=f".{destination.name}.", dir=directory
        )
        temporary = Path(temporary_name)
        try:
            os.close(descriptor)
            shutil.copyfile(source, temporary)
            os.chmod(temporary, 0o600)
            with temporary.open("rb") as stream:
                os.fsync(stream.fileno())
            os.replace(temporary, destination)
            directory_descriptor = os.open(directory, os.O_RDONLY)
            try:
                os.fsync(directory_descriptor)
            finally:
                os.close(directory_descriptor)
            created.append(destination)
        except BaseException:
            temporary.unlink(missing_ok=True)
            raise
        return f"images/{destination.name}"

    @staticmethod
    def _fenced_command(command: str) -> str:
        longest = max((len(run) for run in re.findall(r"`+", command)), default=0)
        fence = "`" * max(3, longest + 1)
        return f"{fence}bash\n{command}\n{fence}"

    def _event_body(
        self,
        summary: str,
        notes: str,
        capture: CaptureRecord | None,
        images: Sequence[str],
        code: str = "",
    ) -> str:
        """Code block, then details, then evidence sections (no placeholders)."""
        sections: list[str] = []
        if code:
            sections.append(sitrep.fenced(code))
        if notes:
            sections.append(notes)
        if capture:
            sections.append(self._evidence_sections(capture))
        if images:
            alt = summary.replace("\\", "\\\\").replace("]", "\\]")
            rendered = "\n\n".join(
                f"![{alt}](<{path}>)\n\n**Caption:** {summary}" for path in images
            )
            sections.append(f"#### Screenshots\n\n{rendered}")
        return "\n\n".join(sections)

    def _evidence_sections(self, capture: CaptureRecord) -> str:
        return (
            "#### Evidence\n\n"
            f"- **Status:** {capture.status}\n"
            f"- **Tool:** {capture.tool}\n"
            f"- **Path:** captures/{capture.path}\n\n"
            "#### Command\n\n"
            f"{self._fenced_command(capture.command)}"
        )

    def inspect_capture(
        self, root: Path, target: str, selector: str = ""
    ) -> CaptureRecord:
        binary = shutil.which("cap")
        if binary is None:
            raise ExternalToolError("cap is required for --capture")
        route = "ops"
        if target != "ENGAGEMENT":
            target = self.canonical_target(root, target)
            route = self.target_details(root, target)["Capture Route"][0]
        environment = os.environ | {
            "NOCAP_WORKSPACE": str(root),
            "TACMUX_TARGET": "captures",
            "NOCAP_ROUTE_PREFIX": route,
        }
        try:
            result = subprocess.run(
                [binary, "inspect", "--json", *(["--", selector] if selector else [])],
                text=True,
                capture_output=True,
                check=False,
                timeout=10,
                env=environment,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ExternalToolError(
                f"cannot inspect latest NOCAP capture: {exc}"
            ) from exc
        if result.returncode:
            raise ExternalToolError(
                (result.stderr or "NOCAP has no retained capture").strip()
            )
        try:
            value = json.loads(result.stdout)["capture"]
            record = CaptureRecord(
                validate_value(value["id"], "capture ID"),
                validate_value(value["status"], "capture status"),
                validate_value(value.get("effective_tool", "unknown"), "capture tool"),
                validate_value(value["path"], "capture path"),
                validate_value(
                    value.get("command", ""),
                    "capture command",
                    required=False,
                ),
                str(value.get("finished_at") or value.get("started_at") or ""),
            )
        except (KeyError, TypeError, json.JSONDecodeError) as exc:
            raise ExternalToolError("cap inspect returned invalid JSON") from exc
        if record.status in {"deleted", "deleting", "running"}:
            raise ValidationError(
                f"capture is not retained and finished: {record.status}"
            )
        relative = Path(record.path)
        if relative.is_absolute() or ".." in relative.parts:
            raise SafetyError(f"capture path is unsafe: {record.path}")
        evidence = self._contained(root, "captures", *relative.parts)
        if evidence.is_symlink() or not evidence.is_file():
            raise ValidationError(f"capture evidence is missing: {record.path}")
        expected = route.rstrip("/") + "/"
        if not record.path.startswith(expected):
            if relative.parts[0].casefold() == ".nocap":
                raise ValidationError(
                    f"capture {record.identifier} was recorded inside NOCAP's metadata "
                    "directory, before TACMUX reserved .nocap; it stays readable "
                    f"with cap inspect {record.identifier}, but TACMUX cannot attach it"
                )
            raise ValidationError(
                f"latest capture belongs to another route: {record.path}"
            )
        return record

    def add_credential(
        self,
        root: Path,
        principal: str,
        secret: str,
        secret_type: str,
        source: str = "",
        notes: str = "",
    ) -> str:
        principal = validate_value(principal, "principal")
        secret = validate_value(secret, "secret")
        secret_type = secret_type.casefold()
        if secret_type not in {"password", "hash"}:
            raise ValidationError("credential type must be password or hash")

        created: list[str] = []

        def operation(text: str) -> str:
            rows = sitrep.read_global(text, "CREDENTIALS")
            for row in rows:
                if row[1] == principal and row[2] == secret_type and row[3] == secret:
                    raise ConflictError(f"credential already exists: {row[0]}")
            identifier = sitrep.next_id(rows, "C")
            created.append(identifier)
            rows.append(
                [
                    identifier,
                    principal,
                    secret_type,
                    secret,
                    source,
                    "",
                    utc_now(),
                    "",
                    notes,
                ]
            )
            return sitrep.write_global(text, "CREDENTIALS", rows)

        self.mutate(root, operation)
        return created[0]

    def confirm_credential(
        self,
        root: Path,
        credential: str,
        target: str,
        access: str,
        service: str,
        notes: str = "",
    ) -> None:
        target = self.canonical_target(root, target)
        validate_confirmation_component(target, "target name")
        access, service, notes = _validated_confirmation(access, service, notes)
        self.mutate(
            root,
            lambda text: confirmation_text(
                text, credential, target, access, service, notes
            ),
        )

    def add_task(self, root: Path, target: str, task: str, notes: str = "") -> str:
        if target != "ENGAGEMENT":
            target = self.canonical_target(root, target)
        task = validate_value(task, "task")
        created: list[str] = []

        def operation(text: str) -> str:
            tasks = sitrep.read_tasks(text, "TODO")
            identifier = sitrep.next_id([[value.identifier] for value in tasks], "T")
            created.append(identifier)
            tasks.append(sitrep.Task(identifier, target, task, utc_now(), notes=notes))
            return sitrep.write_tasks(text, "TODO", tasks)

        self.mutate(root, operation)
        return created[0]

    def complete_task(self, root: Path, identifier: str) -> None:
        self._set_task_completion(root, "TODO", identifier, complete=True)

    def reopen_task(self, root: Path, identifier: str) -> None:
        self._set_task_completion(root, "TODO", identifier, complete=False)

    def add_cleanup(self, root: Path, target: str, item: str, notes: str = "") -> str:
        if target != "ENGAGEMENT":
            target = self.canonical_target(root, target)
        item = validate_value(item, "cleanup item")
        created: list[str] = []

        def operation(text: str) -> str:
            tasks = sitrep.read_tasks(text, "CLEANUP")
            identifier = sitrep.next_id([[value.identifier] for value in tasks], "X")
            created.append(identifier)
            tasks.append(sitrep.Task(identifier, target, item, utc_now(), notes=notes))
            return sitrep.write_tasks(text, "CLEANUP", tasks)

        self.mutate(root, operation)
        return created[0]

    def complete_cleanup(self, root: Path, identifier: str) -> None:
        self._set_task_completion(root, "CLEANUP", identifier, complete=True)

    def reopen_cleanup(self, root: Path, identifier: str) -> None:
        self._set_task_completion(root, "CLEANUP", identifier, complete=False)

    def _set_task_completion(
        self, root: Path, name: str, identifier: str, *, complete: bool
    ) -> None:
        def operation(text: str) -> str:
            tasks = sitrep.read_tasks(text, name)
            index = next(
                (
                    position
                    for position, value in enumerate(tasks)
                    if value.identifier == identifier
                ),
                None,
            )
            if index is None:
                raise ValidationError(f"unknown {name.lower()} item: {identifier}")
            task = tasks[index]
            if task.complete == complete:
                state = "completed" if complete else "open"
                raise ConflictError(f"{identifier} is already {state}")
            tasks[index] = replace(
                task,
                complete=complete,
                completed_at=utc_now() if complete else "",
            )
            return sitrep.write_tasks(text, name, tasks)

        self.mutate(root, operation)

    def merge_ports(
        self,
        root: Path,
        target: str,
        ports: Sequence[Sequence[str]],
        os_name: str = "",
    ) -> int:
        """Merge port rows; an empty target OS takes os_name in the same change."""
        target = self.canonical_target(root, target)
        if not ports:
            raise ValidationError("input contained no Nmap port rows")
        os_name = validate_value(os_name, "OS", required=False)

        def operation(text: str) -> str:
            existing = sitrep.read_target(text, target, "PORTS")
            indexed = {(row[0], row[1]): row for row in existing}
            for port, protocol, state, service, version in ports:
                key = (port, protocol)
                notes = indexed.get(key, ["", "", "", "", "", "", ""])[6]
                indexed[key] = [
                    port,
                    protocol,
                    state,
                    service,
                    version,
                    utc_now(),
                    notes,
                ]
            rows = sorted(
                indexed.values(),
                key=lambda row: (int(row[0]) if row[0].isdigit() else 65536, row[1]),
            )
            text = sitrep.write_target(text, target, "PORTS", rows)
            if os_name and not sitrep.details_map(text, target)["OS"][0].strip():
                text = sitrep.set_detail(text, target, "OS", os_name)
            return text

        self.mutate(root, operation)
        return len(ports)

    def store_scan(
        self, root: Path, target: str, content: str, label: str = "nmap"
    ) -> Path:
        target = self.canonical_target(root, target)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        directory = self._target_path(root, target) / "scans"
        _private_directory(directory)
        path = directory / f"{label}-{stamp}.txt"
        counter = 1
        while path.exists():
            path = directory / f"{label}-{stamp}-{counter}.txt"
            counter += 1
        _atomic_write(path, content if content.endswith("\n") else content + "\n")
        return path

    @staticmethod
    def _credential_files(text: str) -> dict[str, str]:
        rows = sitrep.read_global(text, "CREDENTIALS")
        pairs = [f"{row[1]}:{row[3]}" for row in rows]
        users = list(dict.fromkeys(row[1] for row in rows))
        passwords = list(dict.fromkeys(row[3] for row in rows if row[2] == "password"))
        hashes = list(dict.fromkeys(row[3] for row in rows if row[2] == "hash"))
        return {
            name: "".join(f"{value}\n" for value in values)
            for name, values in (
                ("creds.txt", pairs),
                ("users.txt", users),
                ("passwords.txt", passwords),
                ("hashes.txt", hashes),
            )
        }

    def _sync_credentials(self, root: Path, text: str) -> None:
        directory = self._contained(root, "credentials")
        _private_directory(directory)
        for name, content in self._credential_files(text).items():
            path = self._contained(root, "credentials", name)
            if path.is_file() and path.read_text(encoding="utf-8") == content:
                if path.stat().st_mode & 0o777 != 0o600:
                    os.chmod(path, 0o600)
                continue
            _atomic_write(path, content)

    def credential_sync_problems(self, root: Path, text: str) -> list[str]:
        problems = []
        for name, content in self._credential_files(text).items():
            path = self._contained(root, "credentials", name)
            if not path.is_file() or path.read_text(encoding="utf-8") != content:
                problems.append(f"credentials/{name} is stale; run tm sitrep sync")
        return problems

    def capture_route_problems(self, root: Path, text: str | None = None) -> list[str]:
        """Capture routes NOCAP would refuse.

        `tacmux health` reports these. They never block an unrelated SITREP
        write: `_commit` rejects only a change that adds one, so an obstructed
        route or a target left over from before `.nocap` was reserved cannot
        freeze logging on every other target.
        """
        document = self.read(root) if text is None else text
        problems: list[str] = []
        metadata = self._contained(root, "captures") / ".nocap"
        if metadata.exists() and not metadata.is_symlink() and not metadata.is_dir():
            problems.append(
                "captures/.nocap is not a directory; NOCAP cannot record any capture "
                "in this engagement"
            )
        routes = [("ops", "")] + [
            (
                sitrep.details_map(document, section.name)["Capture Route"][0],
                section.name,
            )
            for section in sitrep.target_sections(document)
        ]
        for route, target in routes:
            if not route:
                continue
            owner = f"{target} capture route" if target else "capture route"
            if route.casefold() == ".nocap":
                problems.append(
                    f"{target} uses the reserved capture route {route}, NOCAP's "
                    f"metadata directory; rename the target to give it a new route"
                )
                continue
            try:
                path = self._contained(root, "captures", route)
            except TacmuxError:
                continue  # a linked route; validate reports it
            if path.exists() and not path.is_dir():
                fix = (
                    f"; move the file aside or run tm target update {shlex.quote(target)} route NEW"
                    if target
                    else "; move the file aside"
                )
                problems.append(f"{owner} is not a directory: captures/{route}{fix}")
        return problems

    def validate(self, root: Path, text: str | None = None) -> list[str]:
        self.require_engagement(root)
        document = self.read(root) if text is None else text
        if sitrep.uses_legacy_format(document):
            raise ValidationError("legacy SITREP format; run tacmux sitrep sync")
        sitrep.read_global(document, "CREDENTIALS")
        sections = sitrep.target_sections(document)
        section_names = {section.name for section in sections}
        directory_names = set(self.targets(root))
        problems: list[str] = []
        missing, orphaned = self._target_identity_drift(root, document)
        if missing or orphaned:
            problems.append(self._target_identity_problem(missing, orphaned))
        endpoints: dict[str, str] = {}
        routes: dict[str, str] = {}
        for target in sorted(section_names):
            validate_target_name(target)
            details = sitrep.details_map(document, target)
            endpoint = details["Endpoint"][0]
            if not endpoint:
                raise ValidationError(f"{target} Endpoint cannot be empty")
            if endpoint in endpoints:
                raise ValidationError(
                    f"targets {endpoints[endpoint]} and {target} "
                    f"share Endpoint {endpoint}"
                )
            endpoints[endpoint] = target
            if details["Status"][0] not in TARGET_STATUSES:
                raise ValidationError(f"{target} has an invalid Status")
            if details["Access"][0] not in ACCESS_LEVELS:
                raise ValidationError(f"{target} has an invalid Access level")
            route = validate_name(details["Capture Route"][0], "capture route")
            if route.casefold() == "ops":
                raise ValidationError(f"{target} uses the reserved capture route: ops")
            if route.casefold() in routes:
                raise ValidationError(
                    f"targets {routes[route.casefold()]} and {target} "
                    f"share Capture Route {route}"
                )
            routes[route.casefold()] = target
            for row in sitrep.read_target(document, target, "PORTS"):
                if not row[0].isdigit() or not 1 <= int(row[0]) <= 65535:
                    raise ValidationError(f"{target} has an invalid port: {row[0]}")
                if row[1] not in {"tcp", "udp", "sctp"}:
                    raise ValidationError(f"{target} has an invalid protocol: {row[1]}")
        capture_root = self._contained(root, "captures")
        for child in capture_root.iterdir():
            if child.is_symlink():
                problems.append(f"linked capture route: {child.name}")
                continue
            if (
                child.is_dir()
                and child.name.casefold() not in {".nocap", "ops", *routes}
                and any(path.is_file() for path in child.rglob("*"))
            ):
                problems.append(f"unassigned capture route with files: {child.name}")
        credential_rows = sitrep.read_global(document, "CREDENTIALS")
        credential_ids = [row[0] for row in credential_rows]
        if len(credential_ids) != len(set(credential_ids)):
            raise ValidationError("duplicate credential IDs")
        for row in credential_rows:
            if not re.fullmatch(r"C\d{3,}", row[0]):
                raise ValidationError(f"invalid credential ID: {row[0]}")
            if row[2] not in {"password", "hash"}:
                raise ValidationError(f"invalid credential type: {row[2]}")
            confirmations = sitrep.parse_confirmed_access(row[5])
            confirmation_keys: set[tuple[str, str]] = set()
            for target, service, access in confirmations:
                validate_confirmation_component(target, "confirmed target")
                validate_confirmation_component(service, "confirmed service")
                key = (target.casefold(), service.casefold())
                if key in confirmation_keys:
                    raise ValidationError(
                        f"duplicate confirmed target/service on credential {row[0]}"
                    )
                confirmation_keys.add(key)
                if target not in directory_names:
                    problems.append(
                        f"credential {row[0]} references missing target: {target}"
                    )
                if access not in ACCESS_LEVELS or access == "none":
                    raise ValidationError(
                        f"invalid confirmed access on credential {row[0]}: {access}"
                    )
            if bool(confirmations) != bool(row[7]):
                raise ValidationError(
                    f"credential {row[0]} confirmation timestamp is inconsistent"
                )
        targets = directory_names | {"ENGAGEMENT"}
        for name, prefix in (("TODO", "T"), ("CLEANUP", "X")):
            tasks = sitrep.read_tasks(document, name)
            identifiers = [task.identifier for task in tasks]
            if len(identifiers) != len(set(identifiers)):
                raise ValidationError(f"duplicate IDs in {name.lower()}")
            for task in tasks:
                if not re.fullmatch(rf"{prefix}\d{{3,}}", task.identifier):
                    raise ValidationError(
                        f"invalid ID in {name.lower()}: {task.identifier}"
                    )
                if task.target not in targets:
                    problems.append(
                        f"{name.lower()} references missing target: {task.target}"
                    )
        events = sitrep.read_events(document)
        event_ids = [event.identifier for event in events]
        if len(event_ids) != len(set(event_ids)):
            raise ValidationError("duplicate Operations Log event IDs")
        captures = [event.capture_id for event in events if event.capture_id]
        if len(captures) != len(set(captures)):
            raise ValidationError("duplicate NOCAP capture IDs in Operations Log")
        for event in events:
            if event.target not in targets:
                problems.append(
                    f"operations log references missing target: {event.target}"
                )
            if event.outcome not in OUTCOMES:
                raise ValidationError(
                    f"invalid Operations Log outcome: {event.outcome}"
                )
        return problems

    def repair_scaffolding(self, root: Path, endpoints: dict[str, str]) -> list[str]:
        """Add missing target sections. Existing malformed tables are never replaced."""
        with self.locked(root):
            previous = self.read(root)
            missing = self.syncable_missing_targets(root, previous)
            text = sitrep.ensure_scaffolding(previous)
            for target in missing:
                endpoint = validate_value(
                    endpoints.get(target, ""), f"endpoint for {target}"
                )
                text = sitrep.add_target(text, target, endpoint)
            problems = self.validate(root, text)
            self._commit(
                root,
                previous,
                text,
                allow_reference_problems=True,
            )
            problems.extend(self.credential_sync_problems(root, self.read(root)))
            return problems

    def upgrade_sitrep(self, root: Path) -> Path | None:
        with self.locked(root):
            previous = self.read(root)
            if not sitrep.uses_legacy_format(previous):
                return None
            backup_directory = self._contained(root, ".tacmux", "backups")
            _private_directory(backup_directory)
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            backup = backup_directory / f"SITREP-before-operations-log-{stamp}.md"
            counter = 2
            while backup.exists():
                backup = backup_directory / (
                    f"SITREP-before-operations-log-{stamp}-{counter}.md"
                )
                counter += 1
            _atomic_write(backup, previous)
            self._commit(root, previous, sitrep.upgrade_legacy(previous))
            return backup


NMAP_PORT = re.compile(
    r"^\s*(\d{1,5})/(tcp|udp|sctp)\s+(\S+)\s+(\S+)(?:\s+(.*?))?\s*$",
    re.IGNORECASE,
)


def parse_nmap_ports(
    content: str, *, expected_endpoints: Sequence[str] = ()
) -> list[list[str]]:
    reports = re.findall(r"(?m)^Nmap scan report for (.+)$", content)
    if len(reports) > 1:
        raise ValidationError("port import requires a single-host Nmap report")
    if reports and expected_endpoints:
        report = reports[0].strip()
        match = re.fullmatch(r"(.+?) \(([^()]+)\)", report)
        observed = list(match.groups()) if match else [report]

        def canonical(value: str) -> str:
            try:
                return str(ipaddress.ip_address(value))
            except ValueError:
                return value.casefold().rstrip(".")

        allowed = {canonical(value) for value in expected_endpoints}
        if not any(canonical(value) in allowed for value in observed):
            raise ValidationError("Nmap report does not match the selected target")
    ports: dict[tuple[str, str], list[str]] = {}
    for line in content.splitlines():
        match = NMAP_PORT.match(line)
        if not match:
            continue
        port, protocol, state, service, version = match.groups()
        number = int(port)
        if number < 1 or number > 65535:
            continue
        row = [port, protocol.lower(), state, service, (version or "").strip()]
        ports[(port, protocol.lower())] = row
    return list(ports.values())


NMAP_SERVICE_OS = re.compile(r"(?m)^Service Info:.*?\bOS: ([^;\n]+)")
NMAP_SMB_OS = re.compile(
    r"(?m)^\|[ _]?smb-os-discovery:[ \t]*\n(?:\|[ \t]{2,}.*\n)*?\|[ _]\s*OS: (.+)$"
)


def parse_nmap_os(content: str) -> str:
    """The OS a single-host Nmap report names, or "" when it is absent or unclear.

    smb-os-discovery is the more specific source on Windows. Samba answers it
    with a fake "Windows 6.1 (Samba ...)", so that value is ignored and the
    Service Info line decides. Conflicting Service Info values are not guessed.
    """
    service = {value.strip() for value in NMAP_SERVICE_OS.findall(content)}
    service.discard("")
    smb = ""
    match = NMAP_SMB_OS.search(content)
    if match and "samba" not in match.group(1).casefold():
        # "Windows Server 2016 Standard 14393 (Windows Server 2016 Standard 6.3)"
        smb = re.sub(r"\s*\(.*\)\s*$", "", match.group(1)).strip()
    if smb.casefold().startswith("windows"):
        return smb
    if len(service) == 1:
        return service.pop()
    return smb if not service else ""


def parse_host_candidates(content: str, kind: str = "hosts") -> list[tuple[str, str]]:
    candidates: dict[str, tuple[str, str]] = {}
    for line in content.splitlines():
        stripped = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", line).strip()
        if not stripped or stripped.startswith("#"):
            continue
        ip = ""
        name = ""
        grepable = re.search(
            r"\bHost:\s+([^ ]+)\s+\(([^)]*)\).*\bStatus:\s+Up", stripped
        )
        normal = re.search(
            r"^Nmap scan report for (?:(.*?) \()?([^ ()]+)\)?$", stripped
        )
        if grepable:
            ip, name = grepable.group(1), grepable.group(2)
        elif stripped.startswith("Host:"):
            continue
        elif normal:
            possible_name, possible_ip = normal.groups()
            ip, name = possible_ip, possible_name or ""
        elif kind == "netexec":
            match = re.search(r"\b((?:\d{1,3}\.){3}\d{1,3})\b", stripped)
            if match:
                ip = match.group(1)
                remainder = stripped[match.end() :].split()
                if remainder and remainder[0].isdigit():
                    remainder = remainder[1:]
                if remainder and re.fullmatch(r"[A-Za-z0-9_.-]+", remainder[0]):
                    name = remainder[0]
        else:
            fields = stripped.split()
            for field in fields:
                try:
                    ipaddress.ip_address(field.strip("[](),"))
                except ValueError:
                    continue
                ip = field.strip("[](),")
                other = next((value for value in fields if value != field), "")
                name = other
                break
        try:
            endpoint = str(ipaddress.ip_address(ip))
        except ValueError:
            continue
        candidate_name = validate_name(name or endpoint, "candidate name")
        candidates[endpoint] = (candidate_name, endpoint)
    return list(candidates.values())
