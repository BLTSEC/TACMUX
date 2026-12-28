# Changelog

## Unreleased

## 3.4.15 — 2026-12-28

### Fixed

- The package builds with uv 0.13 and 0.14 without downloading an older
  `uv_build`, so installing offline with a current uv works again.

## 3.4.14 — 2026-12-09

### Changed

- `tacmux health` requires NOCAP 2.3.3 or newer, which validates the whole
  capture route, and names the minimum when the installed version is older.
- `.nocap`, NOCAP's metadata directory under `captures/`, is reserved as a
  target name and Capture Route in any letter case. Adding, renaming, host
  import, and route updates refuse it; import refuses before creating any
  target.

### Fixed

- A capture route NOCAP would refuse no longer goes unnoticed until capture
  time. `tacmux health` reports a file where a route's directory belongs, a
  `captures/.nocap` that is not a directory, and a `.nocap` target created
  before the reservation, and a change that would add such a route is refused.
  Existing problems never block notes or logs.
- Renaming a legacy `.nocap` target gives it a new route and leaves
  `captures/.nocap` untouched. Captures recorded there before NOCAP 2.3.1 stay
  readable with `cap inspect ID`; TACMUX explains why it will not attach them.
- Renaming a target whose route is blocked by a regular file leaves the file
  where it is and gives the target a fresh route, instead of moving the file
  to the new name.

## 3.4.13 — 2026-11-23

### Documentation

- The endpoint-after-revert help says TACMUX *offers* to save logs and restart
  the session, and that scripts and agents stop the target first.

## 3.4.12 — 2026-11-22

### Fixed

- In the Prefix+M popup, pickers that follow printed output (the `tm evidence`
  counts, the `tm close` status table, the `tm proof` prompts) use 60% again;
  at full height fzf scrolled that output away (3.4.11). Only the palette and
  the switcher fill their popup.
- `tm proof --help` and the operator guide describe the pane picker's order:
  remote-shell programs first, then the pane you came from.

### Documentation

- The keybindings guide shows the optional status-line lines for the
  engagement name and the `[TARGET · access · LOG]` badge.

## 3.4.11 — 2026-11-22

### Changed

- Pickers fill a popup (the Prefix+M palette and the Prefix+E switcher) instead
  of using 60% of it; inline pickers keep 60% so the pane stays visible.
- The `tm proof --show` pane picker and `tm evidence` show their preview below
  the list, so a pane's remote prompt and long file names are no longer cut off.

### Fixed

- The palette's "Add hostname / vhost" icon was misaligned in some terminals.
- The access prompt reads "Also record an admin shell" (was "a admin").

## 3.4.10 — 2026-11-22

### Fixed

- The status-line badge (`[TARGET · access · LOG]`) brings its own dark
  background. On a green or yellow status bar, such as the operator-loadout
  theme, its green or yellow text was invisible.

## 3.4.9 — 2026-11-13

### Changed

- `tm close` on a complete target with Hostnames offers to copy an
  `/etc/hosts` command that removes those names (default no), so finished
  boxes' vhosts stop piling up. Other aliases and comments are kept.
- `tm add ports`, `tm add target|creds|todo|cleanup` and `tm update target`
  run as `tm ports add`, `tm target update` and so on.

### Fixed

- `tm access` and `tm proof` with no target session and no terminal now say
  how to choose one (run in the target's session, `TACMUX_TARGET_NAME` outside
  tmux, or a terminal) instead of "pass it as an argument"; they take no target
  argument.

## 3.4.8 — 2026-11-10

### Fixed

- When copying the `/etc/hosts` command fails (the clipboard tool exits
  nonzero), TACMUX prints the full command again instead of saying "Copied".
  3.4.7 hid it, so a failed copy left you pasting the old clipboard contents.

## 3.4.7 — 2026-11-10

### Changed

- The `/etc/hosts` command TACMUX copies (new endpoint, or a hostname added in
  the palette) now removes only those hostname aliases from older mappings before
  adding the current one, preserving other aliases and comments. After a box
  reset the old mapping no longer stays first and wins.
  The terminal shows a one-line summary; the long command is on the clipboard.
- "📎 Attach latest capture" and "📷 Screenshot → entry" in the palette start
  a new entry (`tm log -c` / `tm log -s`) when there is none to attach to,
  instead of stopping with an error.

## 3.4.6 — 2026-11-10

### Changed

- The `tm proof --show` pane picker now tells panes apart. Each row shows the
  on-screen `window.pane` number, the `@pinned_title` pane option, the running
  program and the pane's last line (usually the remote prompt), and the preview
  shows its recent output. The pane you came from (or the pane the Prefix+M
  palette was opened from) is the default, so Enter usually picks the shell.
- When `tm proof` records the shell it implies, it asks how you got it
  (Enter skips) and stores the answer in Method/Path. A flag shows the level,
  not the path, so this left Method/Path blank on most boxes.
- After a root proof, `tm proof` offers `tm close` (default no). In a normal
  pane the screenshot finishes before the checklist opens. From the Prefix+M
  popup the close-out opens in a new popup after the screenshot, so the popup
  is never in the proof screenshot.

### Fixed

- When tmux can't schedule the screenshot, TACMUX reports the tmux error
  instead of saying "select a region" for a screenshot that never comes.
- `tm proof --show` no longer offers the pane running `tm proof` itself. tmux
  reports it as `python`, the same as penelope, so it could rank first.

## 3.4.5 — 2026-11-04

### Fixed

- `tm access` without HOW or a non-local `--via` no longer writes its generic
  summary ("Access: system as SYSTEM") into Method/Path. At the same level it
  keeps the recorded method. When Access rises it clears Method/Path, because
  the old value described how the lower level was reached, and it prints a hint
  to add HOW. A proof's implied shell clears it the same way.
- A capture that finished within the same second as a later entry counts as
  passed over and is not offered again. Timestamps stay whole seconds, so
  SITREP stays readable; a capture that finished after the entry in that same
  second can still be attached with `-c`.
- Unit and tmux integration tests drop any inherited engagement context
  (`TACMUX_*`, `NOCAP_*`, `TMUX*`, `TARGET`) and use fixture-local config and
  workspace defaults, so running the tests inside TACMUX cannot modify the
  operator's active engagement.

## 3.4.4 — 2026-11-04

### Fixed

- Recording a proof no longer writes the flag title into Method/Path. When
  `tm proof` also records the implied shell ("also record a system shell?"), it
  raises Access and sets Principal but leaves Method/Path as it was.
- `tm access` at the target's current Access level now updates Principal and
  Method/Path, so recording how you got the shell after the proof gives the
  real method. Access is still never lowered, and a lower-level access record
  changes nothing in Details.

## 3.4.3 — 2026-11-04

### Added

- `tm ports add` fills an empty target OS from the Nmap report, in the same
  SITREP change (and undo step) as the ports. It reads the `smb-os-discovery`
  OS on Windows, otherwise the `Service Info: OS:` line. A recorded OS is never
  overwritten, Samba's fake "Windows 6.1 (Samba …)" is ignored, and conflicting
  values are left unset.

### Fixed

- `tm creds confirm` no longer lets a web or FTP login raise a target to an
  OS-level Access by accident. It asks for the service first, explains each
  access level in the picker, and defaults to `authenticated` for app logins
  (`user` for SSH, RDP, WinRM, telnet, and VNC). Choosing `user` or higher for a
  web or FTP login asks first; the default answer records `authenticated`.
  Explicit words in scripts are kept as given.
- Guided `tm proof` (and `--show`) asks for the target's OS when it is not
  recorded instead of assuming Linux, so Windows boxes get Windows proof paths
  and the Windows command line in the shell pane. The answer is saved to the
  target's OS field.
- The same NOCAP capture is no longer offered (default Yes) at every success,
  access, and proof entry: only output newer than the target's last entry is
  offered.
- `tm creds add` no longer asks for Notes a second time when it goes straight
  on to "Works somewhere now?".
- Database logins (MySQL, MSSQL, PostgreSQL, Redis, MongoDB, Oracle) get the
  same `authenticated` guard as web and FTP logins.
- A direct `tm proof KIND VALUE` without a path records just `proof.txt` or
  `local.txt` when the OS is unknown, instead of a Linux path.

### Changed

- The suggested first target drops a leading notes-folder prefix:
  `tm init PG-Kevin 192.0.2.5` under the `PG` folder creates target `KEVIN`.
- A root proof ends with a one-line reminder: `Done with TARGET? tm close`.

## 3.4.2 — 2026-11-04

### Fixed

- `tm close` recognizes proofs recorded by `tm proof` (and `/flag`) in 3.4. The
  checklist matched only lowercase `user flag …` titles, so it reported "No
  proof recorded" and its fix-up step would have recorded a duplicate.
- Esc in a picker cancels quietly with exit status 0: no `selection cancelled`
  message, no failed row in the command journal or `tm evidence`, and the
  Prefix+M popup closes without waiting for Enter. Esc at "Show proof in pane"
  skips that step and still offers the screenshot. Ctrl-C at a prompt prints
  `cancelled` on its own line.
- `tm stop ops`, `tm snap ops`, and `tm status ops` name the operations session,
  as the switcher and messages already call it (`engagement` works too).
- `tm evidence` lists Prefix+S exact captures (`scrollback_*.log`) with a count
  in the summary.

### Changed

- `tm init NAME ENDPOINT` starts a box in one line: the engagement plus a
  target named after it in capitals (`tm init Fractal 192.168.120.5` →
  `FRACTAL`). Without an endpoint the Target name prompt is prefilled the same
  way. The offer to open the new session now also works outside tmux.
- Bare `tm target` shows the targets and then offers add, update, rename,
  delete, or export; `tm target list` (also `status`, `ls`) shows the table, and
  actions accept unique prefixes (`tm target up os Linux`).
- `tm ports add` without a file at a terminal offers the target folder's Nmap
  output (`*.nmap`, `scans/*`) like the palette, with "Paste output…" last.
  Piped input and an explicit file are unchanged.

## 3.4.1 — 2026-11-04

### Fixed

- Readable-log rendering keeps memory bounded on hostile or corrupt pane output:
  cursor-down stops at the screen bottom, inserted blanks fall off the right
  margin, huge numeric parameters are capped, and erase operations run in
  constant Python time. A log that still fails to render is reported and
  skipped, so `tm stop` and `tm close` always finish.
- `tm notes` no longer switches the notes folder when it cannot record an
  existing engagement's folder (which would have hidden that engagement); it
  stops and names the engagement instead.
- `tm health` is read-only again: it reports engagements whose notes folder is
  not recorded yet instead of recording it, and it no longer creates or
  re-permissions the workspace.
- `tm evidence` lists SITREP entries and screenshots in its picker; entries open
  in the pager and screenshots in your image viewer.

## 3.4.0 — 2026-11-04

### Upgrade notes

- Operations Log entries are written as Obsidian callouts colored by outcome
  (`> [!success] Title`, then an `ID` · `time` · `target` line). Older entries
  are still read and are rewritten in the new form on the next change, keeping
  all text; a long old summary gets a short title.
- `tm snap`, `tm stop`, and `tm close` no longer capture pane scrollback. They
  write a readable `.txt` next to each raw pane log, rendered from that log.
  `[behavior] snapshot_on_stop` keeps its name and now means this. Prefix+S
  still saves an exact capture.
- `tm notes` edits `[paths] sitrep_root` in `config.toml` in place.
- The command journal is part of TACMUX: add
  `eval "$(tacmux shell-init zsh)"` to `~/.zshrc` (the installer's managed
  block now includes it). Restart open shells with `exec zsh`.

### Added

- `tm notes [NAME|PATH|none]`: choose the notes folder for new engagements,
  e.g. one per course (`tm notes PG`). `tm notes move ENG FOLDER` relocates an
  engagement's note folder with its images.
- Readable pane logs for every raw log, including panes already closed.
- `tm evidence [TARGET]` (palette 🗂, replacing 📸): SITREP entries, command
  journal, readable pane logs, penelope logs, captures, and screenshots, with a
  picker that opens any in `$PAGER`.
- `tacmux shell-init zsh`: command journal `logs/commands.tsv` with epoch,
  seconds, exit, target, pane, cwd, command. `tm health` reports it.
- `Title :: details` entry text; ```` ```cmd``` ```` becomes a code block;
  `-l/--last` adds your last command. The palette prompts for Title, Command
  (prefilled with your last command), and Details.
- The switcher tags engagements with their notes folder (`[PG]`) and lists live
  sessions first and completed engagements last.

### Changed

- Penelope logs are also copied after `tm access` and `tm proof`; their README
  lists the UTC offsets in effect when the logs were written.
- `tm proof` and `tm access` entries use the title/code/details shape
  (`User flag (local.txt)` with the value as code; `Access: user as app`).
- Entries no longer carry empty placeholders (Image not attached, Draft
  findings, Notes).
- `tm close --engagement` writes readable copies of every pane log and copies
  shell logs for every target, including targets stopped earlier.

### Fixed

- Changing `sitrep_root` no longer hides existing engagements: each one records
  its notes folder in `.tacmux/notes_root` (older engagements are pinned on
  their next change, by `tm notes`, or by `tm health`).
- Automatic snapshots could save output from a period when logging was turned
  off and on again with Prefix+T; readable copies use only logged bytes.

## 3.3.0 — 2026-11-03

### Upgrade notes

- `tm init` and `tm target add` may now ask follow-up questions at a terminal
  (first target, open the session). Scripts and agents are unaffected.
- `tm proof` typed at a terminal now offers the screenshot (default yes); add
  `--no-screenshot` to skip it.
- `--show` no longer types into the pane you ran `tm` from; you pick the
  target-shell pane.

### Added

- Starting a box: `tm init NAME` offers to add the first target and, inside
  tmux, to open its session. `tm target add` offers to open the new session.
- Box reverted with a new IP: `tm target update TARGET endpoint IP` from OPS
  offers to snapshot and restart the running session, and copies the
  `/etc/hosts` line for the target's hostnames (with a reminder to remove the
  old one).

### Fixed

- Screenshots taken from the palette popup no longer include the popup: it
  closes as soon as a screenshot is scheduled instead of waiting for Enter.
- `tm proof --show` (and the palette's "show proof") let you pick the pane that
  holds the target shell, listing penelope, `nc`, `ssh`, and evil-winrm first
  and never a plain local shell. Before, they typed into the invoking pane,
  which was usually your own shell, so the proof showed the attacking machine.
  The Windows line now uses `cmd /c "… & … "`, which runs in both cmd and
  PowerShell.
- `tm proof VALUE` typed at a terminal now offers the proof screenshot;
  previously only the palette or `-s` took one.
- Flag path suggestions are full paths for HTB-style flags
  (`/home/<user>/user.txt`, `/root/root.txt`, and Windows Desktop paths).
- Quoted text that starts with a dash (`tm fail "-sC scan timed out"`) is
  recorded instead of being refused as an unknown option. A single bare word
  such as `-sC` is still treated as an option.
- Service names typed in another case (`HTTP`) now match the Ports table
  (`http :8000`).

- Steps that open `$EDITOR` without a terminal (scripts, pipes, agents) now say
  they need an interactive terminal, instead of "pass it as an argument".
- `tm discover` checks for a terminal before reading any piped input or
  offering to scan. It says to paste the hosts into the editor or pass a FILE.
  Piped discovery input never completed: even 3.0 cancelled at the final
  confirmation. The usage guide and help no longer claim it works.
- `tm undo` previews name screenshots (`screenshot → E010`), capture
  attachments, hostname additions, and palette Nmap imports instead of the
  generic "TACMUX change" or "tm menu".

## 3.2.2 — 2026-11-03

### Fixed

- Automatic snapshots (`tm snap`, `tm stop`, `tm close`) skip panes whose
  logging was turned off with prefix+`T` and report how many were skipped.
  Output an operator deliberately kept out of the logs, such as raw breach-data
  queries, is no longer written to disk at stop or close. prefix+`S` still
  saves a pane explicitly.
- The tmux integration test's shell starts with an empty `.zshrc`, so zsh's
  new-user menu no longer swallows the first keystroke sent to a pane.

## 3.2.1 — 2026-11-03

### Fixed

- `tm close`, including `--yes`, ends with a reminder listing the target's
  open cleanup items (the release gate) before the session stops. Engagement
  close already did this.
- Renaming or deleting a target, or changing its endpoint, from inside that
  target's own session now says to stop it from OPS or another shell, because
  `tm stop` there would end the current shell.

## 3.2.0 — 2026-11-03

### Upgrade notes

- `tm stop` now saves the rendered text of every pane and copies matching
  penelope session logs before stopping. Set `[behavior] snapshot_on_stop =
  false` or `[integrations] shell_log_dirs = []` to opt out.
- Prefix+`S` (and every TACMUX scrollback snapshot) joins wrapped lines.
- Interactive success entries (`tm done` with no text, the palette's
  ✓ Step worked) now offer the latest unattached NOCAP capture and an optional
  screenshot. Direct `tm done TEXT` is unchanged unless `-c`, `-i`, or `-s` is
  given.
- `tm flag` is an alias of the new `tm proof`.

### Added

- `tm access [LEVEL] [PRINCIPAL] [HOW…] [--via S] [--cred CID[:LEVEL]] [-c] [-s]`:
  records the access you gained as one undoable step: a success entry,
  Access/Principal/Method raised (never lowered), and the credential that was
  used. The credential's own confirmed access defaults to `authenticated`
  (`C001:user` states more), so a login that enabled an exploit is not
  overstated. The palette's ★ Got access offers the level, the via service from
  Ports, and the credential as pickers.
- `tm proof|flag [user|root] [VALUE] [PATH]`: the flag path is suggested from
  the target's OS and Principal. Access is never raised automatically (reading
  a flag is not a shell): the interactive flow asks first and scripts get a
  hint. `--show` types the proof commands into the invoking pane, and a
  screenshot is taken by default in interactive use.
- Screenshots: `tm done|log|fail -s`, the proof flow, and the palette's
  📷 entry run a flameshot region capture after any popup closes. The PNG is
  stored under `targets/<T>/screenshots/` and attached to the entry.
- 📎 Attach latest capture: attach the newest unattached NOCAP capture
  (`cap …` or `cap grab`) to any earlier entry. Screenshots can be added to
  earlier entries too.
- `tm snap [TARGET]`: rendered pane snapshots, plus a copy of shell-handler
  logs into `captures/<target>/shells/`. Penelope sessions are matched by
  endpoint with or without a hostname, including `downloads/`. The copy is
  idempotent and owner-only, skips symlinks and files over 100 MiB, and writes
  a README with the local UTC offset.
- `tm close [TARGET|--engagement] [--yes] [--no-stop]`:
  - a checklist with inline fixes: Access, open TODO, the cleanup release gate,
    proof, and a confirmed credential
  - then Status, an optional final summary, snapshots and shell logs, and stop
  - panes still running programs need confirmation
  - engagement close stops other targets, then OPS, then the session running
    the command
- Palette: ★ Got access, ⚑ Proof / flag, 📎 Attach latest capture,
  📷 Screenshot → entry, 📸 Snapshot panes now, ⏹ Close out.
- Configuration: `[behavior] snapshot_on_stop` and
  `[integrations] shell_log_dirs`.

### Changed

- `tm creds confirm` and the new access recording share one pure helper, so a
  credential confirmation and an access record raise Access identically.

## 3.1.2 — 2026-11-03

### Fixed

- Opening a session for a `new` target no longer fails when TACMUX cannot mark
  it `active` (for example while SITREP is mid-edit or invalid); a warning is
  printed and the session opens.
- Only a bare `help` argument is a help request: `tm done help desk password
  reused` records the entry, while `tm done help` still shows help.
- In the operations session, `tm creds confirm C001 WEB1 …` with a mistyped
  target is refused with the known targets listed, instead of the typo silently
  becoming the service.
- The palette's Nmap import lists `*.nmap` and files under `scans/` only, not
  every `.txt` in the target folder.
- `docs/USAGE.md`: only the palette's hostname action copies the `/etc/hosts`
  line.

## 3.1.1 — 2026-11-03

### Changed

- README rewritten for 3.1: palette-first quick start, how input works
  (omitted arguments, prefixes, `--help`, non-interactive mode, undo), grouped
  commands, keys, and a safety note that `.tacmux/undo/` also holds secrets.
- 3.1.0 release notes gained upgrade notes listing behavior that differs from
  3.0.

### Fixed

- The tmux integration test for the Prefix+`M` popup binding is portable across
  tmux releases: it checks the pane's real directory instead of
  `display-message` output, which some releases print with escaped `$`.
  No runtime code changed.

## 3.1.0 — 2026-11-03

### Upgrade notes

Behavior that differs from 3.0. No command was removed; every 3.0 command and
direct form still works.

- Bare `tm` inside a TACMUX session opens the action palette instead of the
  switcher. Sessions are listed in the palette, and `tm switch` and Prefix+`E`
  still open the switcher directly. Outside TACMUX sessions bare `tm` is
  unchanged.
- Prefix+`M` now opens the palette, replacing tmux's default "clear marked
  pane" binding.
- Interactive `tm log` in a target session records to that target without the
  "Record for>" prompt; the operations session still asks.
- Arguments starting with `-` that are not options of that command are refused
  (for example `tm todo add --x`); put `--` before such text.
- `tm log s|p|f TEXT` treats the first word as the outcome success, partial,
  or failed; 3.0 recorded it as text.
- Without a terminal (pipes, scripts, agents) or with
  `TACMUX_NONINTERACTIVE=1`, TACMUX no longer reads prompt answers from stdin,
  opens fzf, or launches an editor; it fails and names the missing argument.
  Target deletion requires an interactive exact-name confirmation.
- An interactive `tm creds add` ends with "Works somewhere now? [Y/n]"; answer
  `n` to keep the 3.0 behavior.
- `tm creds confirm` from the operations session without a target opens a
  multi-select target picker instead of a single choice.
- Starting a session for a `new` target sets its Status to `active` (written
  to SITREP, folded into the latest undo step).
- SITREP changes also write an undo journal under `.tacmux/undo/` (25 entries,
  owner-only; it holds earlier SITREP copies, including credentials).
- The status-line segment shows Access: `[WEB01 · user · LOG]` instead of
  `[WEB01 LOG]`.
- `tacmux clip` is no longer listed in usage or completion; it still works.

### Added

- Action palette: bare `tm` inside a TACMUX session, `tm menu` anywhere, and
  Prefix+`M` as a popup. One fuzzy list holds plain-English actions (failed,
  step worked, found credential, credential works, TODO, cleanup, Nmap import,
  hostname, field edits, log edits, undo, status) and every session, with a
  preview showing the equivalent direct command. The popup binding passes the
  invoking pane, client, and directory shell-quoted, so directory names are
  never executed.
- `tm undo` reverts the most recent TACMUX change to SITREP from a 25-entry
  journal. It refuses when SITREP changed outside TACMUX afterwards, masks
  credential rows in its preview, and applies only the entry it previewed
  (a concurrent change refuses instead). Target add/rename/delete start a new
  undo history because directory changes cannot be undone; later SITREP-only
  changes remain undoable. A failed commit leaves no journal entry. `--yes`
  serves scripts and agents.
- `tm fail TEXT` for dead ends and `tm history --outcome OUTCOME` filtering.
- Per-command help: `tm COMMAND --help`, `tm COMMAND help`, and
  `tm help COMMAND` print forms, accepted words, and examples without touching
  SITREP.
- Non-interactive mode: with no terminal, or `TACMUX_NONINTERACTIVE=1`,
  TACMUX never prompts, opens fzf, or launches an editor and names the missing
  argument instead. Target deletion always requires an interactive exact-name
  confirmation; piped input cannot authorize it.
- Credential confirmation across several targets at once, with the service
  chosen from the targets' Ports table (`445`, `tcp:8000`, or a picker), and an
  optional "Works somewhere now?" step after an interactive `creds add`.
- The status-line segment shows the target's Access (`[WEB01 · user · LOG]`,
  `none` highlighted) using an mtime-keyed cache rather than parsing SITREP on
  every refresh.

### Changed

- Every positional argument may be omitted and is asked for, e.g.
  `tm target update access` opens the Access picker for the current target.
- Vocabulary words accept unique prefixes and aliases (`acc`, `st`, `as`,
  `via`; `root`→admin, `shell`→user, `auth`→authenticated; outcomes `f`/`p`/`s`
  as the first word of `tm log`). Ambiguous words open a pre-filtered picker.
- Inside a target session, log entries belong to that target without asking;
  the operations session still asks, defaulting to the most recently used
  target.
- Text prompts support line editing; editable values are prefilled in place.
- Starting a session for a `new` target marks it `active`. This bookkeeping is
  folded into the latest undo step rather than becoming one, so `tm undo` still
  reverts the operator's last change.
- Usage text leads with the palette and groups commands by purpose.

### Fixed

- `tm log --help` and other help requests no longer become Operations Log
  entries; unknown options such as a mistyped `-x` are refused, and `--`
  records literal text that starts with a dash.
- Installer tests no longer read the host's XDG or TACMUX configuration.

## 3.0.0 — 2026-09-05

### Added

- Full credential detail with `tm creds view ID`, direct event editing with
  `tm log edit ID`, and earlier capture selection with `--capture-id ID`.
- Optional external Markdown storage for the canonical SITREP, with a validated
  workspace link and no editor-specific dependency or synchronization service.
- Capture- and screenshot-assisted Operations Log entries through `tm done` and
  `tm log`, including evidence metadata, editable captions, and draft-finding
  space.
- Native Markdown TODO and Cleanup checklists with completion and reopen helpers.
- Owner-only `credentials/keys/` storage for engagement SSH keys, including
  automatic repair for existing v3 engagement layouts.
- Native Zsh completion for `tacmux` and the recommended `tm` alias, with
  contextual engagement, target, record-ID, status, and file suggestions.
- Interactive and direct `target update` helpers for durable target details.
- Endpoint-only `targets.txt` generation with All, None, and fzf multi-select
  modes for direct use by assessment tools.

### Changed

- Current state now leads into one chronological Operations Log; the former
  Narrative and separate Completed tables no longer split the walkthrough.
- Credentials now keep confirmed target, service, access, and timestamp on the
  credential row instead of maintaining a separate check ledger.
- Auto-log hooks are session-local and are repaired whenever a TACMUX session
  is opened, covering new windows and splits without touching unrelated tmux
  sessions.

### Fixed

- Credential-export failures no longer undo target or image changes after the
  corresponding SITREP update has committed.
- Manual table edits preserve literal domain and password backslashes.
- Single-target port imports reject multi-host or mismatched Nmap reports.
- Damaged notes are reported without blocking unrelated sessions, and health
  includes marked engagements with missing or invalid SITREP links.
- Unchanged credential files are no longer rewritten after unrelated actions.
- Release automation validates the complete main-branch tree before publishing.
- Managed tables, checklists, and Operations Log events now have blank lines
  inside their TACMUX markers so Obsidian recognizes the enclosed Markdown.
- Screenshot links retain literal filenames inside angle brackets so Obsidian
  resolves images whose names contain spaces or `@` characters.
- Zsh completion initialization ignores insecure third-party completion paths
  instead of prompting or aborting during non-interactive shell startup.
- Manual target-heading changes are detected before SITREP repair; an

unambiguous change can be completed through the normal target rename command.

### Changed

- Rebuilt TACMUX around tmux, fzf, `$EDITOR`, target directories, and one
  operator-editable `SITREP.md`; Textual and the engagement-management model
  are no longer part of the runtime.
- Engagements now use human-readable parent and target directories, central
  pane logs, engagement-wide NOCAP captures, and full per-target working trees.
- Narrative, notes, and completed operational steps are one lightweight
  timeline driven by `tacmux log`, `tacmux done`, and `tacmux history`.

### Added

- Focused helpers for credentials and hashes, credential checks, normalized
  Nmap port ingestion, TODO/Completed work, cleanup obligations, target status,
  guarded target deletion, and foreground reviewed host identification.
- A unified fzf switcher that starts stopped target/operations sessions and
  switches to live ones from inside or outside tmux.

### Removed

- Scope, authorization windows, lifecycle state, findings, attack paths,
  archives, exports, detached discovery jobs, themes, and legacy imports.

- TACMUX's complete tmux preset; v3 ships integration bindings only.

### Added

- Refreshed the banner with real TACMUX CLI commands and synthetic documentation-only targets.

## 2.5.1 — 2026-09-01

### Added

- A reproducible cockpit tour: a VHS tape and renderer build the animated tour
  and the Targets still from the repository's public synthetic fixture, so the
  README shows the current interface without any engagement data.

### Changed

- The operator guide calls the cockpit's five surfaces views, matching the
  release notes and the downstream operator documentation.

## 2.5.0 — 2026-09-01

### Changed

- Single-file exports now use purpose-led Handoff and Full context profiles,
  render authored Markdown inline without duplicating SITREP tables, and place
  exact manifest JSON before any evidence excerpts.
- Full-context exports prioritize cited evidence, normalize the local engagement
  root, report evidence coverage, and limit excerpts to 128 KiB per file and
  1 MiB total. The former profile names remain accepted as CLI aliases.

## 2.4.1 — 2026-08-31

### Changed

- Engagement creation can front-load authorization metadata and optional UTC
  testing windows alongside known scope.
- New findings default to Draft so an incomplete narrative is never presented
  as confirmed by the creation form.
- The offline external-to-internal acceptance example is now independently
  synthetic and uses new reserved-address identities and narratives.

### Fixed

- Generated documents, manifest updates, discovery artifacts, deletion staging,
  evidence inspection, and handoff exports consistently refuse linked parent
  paths that leave the engagement boundary.
- All persisted engagement, target, service, activity, access, finding,
  attack-path, and cleanup timestamps are validated when present.
- Evidence paths containing Markdown table delimiters no longer corrupt
  generated activity or SITREP tables.

## 2.4.0 — 2026-08-31

### Added

- Recent-first Records with a visible kind filter, creation timestamps for
  findings and attack paths, Scope/Jobs search, contextual empty states, and
  trusted copy actions for target endpoints and document paths.
- Invalid engagement workspaces remain visible in the picker with diagnostics
  while open, archive, and deletion actions stay unavailable.
- Ruff linting for Python source and tests in CI.
- Cockpit access to engagement authorization details and selected-step notes in
  the attack-path builder.

### Changed

- Repeated pasted addresses retain all unique hostnames, and later service
  observations no longer erase richer existing product or version details with
  blank fields.
- The picker and cockpit now live in focused screen modules while the Textual
  application entry point remains a small application shell.
- Records use bounded display columns, evidence references are prioritized
  deterministically, and authorization-window banner text describes partial
  windows explicitly.

### Fixed

- Data-entry and discovery dialogs remain keyboard-scrollable at 80x24.
- Unsafe linked documents no longer crash Documents or escape engagement
  editor/pager containment, and pane-provided log directories cannot leave the
  configured workspace.

## 2.3.0 — 2026-08-31

### Added

- In-cockpit keyboard reference, keyboard-scrollable read panes, readable job
  scope/profile labels, job-log paging, and originating-target selection.
- Regression coverage for mixed IPv4/IPv6 discovery, closed lifecycle guards,
  literal operator text, refresh selection, contextual tmux identity, and
  installer ownership.

### Changed

- Closed engagements are review-only until explicitly reopened.
- Discovery job JSON is portable and contains neither executable command lines
  nor TACMUX-generated absolute paths. Commands remain rebuilt from current
  ready scope at execution time.
- Discovery imports accepting more than ten targets default detached-session
  creation off.
- Generated Markdown is written only when its content changes, and cockpit
  refreshes retain the highlighted object.
- Reinstalls honor configured data paths, preserve skip-tmux mode, and refuse
  unrelated command links before replacing the application; ignored developer
  bytecode is excluded from the staged install.
- The Python requirement is now 3.11.4 or newer.

### Fixed

- Mixed IPv4/IPv6 scope handling is explicitly family-safe, and authored files
  referenced as evidence no longer collide in the Documents table.
- Submitting a cockpit filter no longer opens or attaches the highlighted row.
- Operator strings containing Rich markup characters remain literal.
- Editor suspension failures, target cleanup failures, and invalid CLI activity
  results now surface as operator-facing errors.
- Contextual CLI commands reject stale inherited session identity.

### Removed

- The obsolete workspace import and migration surface.

## 2.2.0 — 2026-08-31

### Added

- A complete, contrast-checked BLTSEC operator palette and Nerd Font navigation
  and lifecycle symbols paired with text labels.

### Changed

- The engagement picker, cockpit banner, tabs, tables, split panes, forms,
  modals, and footer now share a responsive BLTSEC-inspired visual system.
- Critical lifecycle and authorization state occupies a dedicated banner line
  so it remains visible at the 80-column minimum.

## 2.1.0 — 2026-08-31

### Added

- Compact and evidence-rich single-file Markdown handoffs for report drafting,
  human transfer, or use in an external notes system.
- Opt-in detached full-TCP discovery followed by `-sV` only for ports found
  open, with careful/fast pacing, IPv4/IPv6 separation, and partial-result import.

### Changed

- Manifest commits and generated Markdown rendering now happen once per operator
  action, with only affected cockpit panes refreshed afterward.
- Structured access fields warn on likely credential material without blocking
  authorized evidence capture.
- Full tmux installs retain the complete operator keymap, including logging shortcuts,
  and reinstalling preserves the previously selected tmux mode.
- Critical lifecycle state now leads the cockpit banner, narrow footer labels are
  shorter, and closed engagements hide active-only shortcuts and commands.

### Fixed

- Enhanced discovery job specifications no longer advertise a nonexistent
  single `results.xml` artifact.

## 2.0.0 — 2026-08-31

TACMUX v2 replaces the original Zsh command suite with a Python/Textual operator
cockpit. It is a deliberate workflow reset, not an in-place manifest upgrade.

### Added

- Keyboard-driven engagement picker and five-tab cockpit for targets, scope,
  records, situation, and documents.
- Stable engagement and target identities independent of display names,
  directories, addresses, and tmux session names.
- Network and domain scope, per-entry exclusions, pivot relationships, and
  guarded Add/Merge/Ignore discovery reconciliation.
- Authorization windows, active/closed lifecycle, cleanup ledger, structured
  access/activity/findings, and confirmed attack paths.
- Detached target, operations, and fixed-profile Nmap discovery sessions.
- Import-only observed service inventory with retained XML provenance.
- Terminal topology, generated SITREP, evidence preview/paging, and verified
  target or engagement archives with guarded restore and deletion.
- In-pane `note`, `activity`, `sitrep`, and trusted `clip` commands.
- A dedicated BLTSEC cockpit theme.
- Optional read-only NOCAP timeline integration.

### Changed

- Installation uses `uv` and Python 3.11 or newer.
- The TUI and contextual action menus replace the original flag-heavy and fzf flows;
  fzf is no longer required.
- Automatic pane logging is limited to TACMUX-owned sessions by default.
- Markdown stays in the engagement workspace and opens through `$VISUAL`,
  `$EDITOR`, or `vi`; there is no Obsidian integration.

### Removed

- AutoRecon integration, shell completions, and the original Zsh core.
- The former `logview` and `logrender` commands. v2 provides cleaned previews and
  full-file pager handoff inside the Documents tab.
- Course or academy lesson management. Training exercises remain ordinary,
  separate engagements.
