from __future__ import annotations

import argparse
import os
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path

from .agent import Agent, AgentError
from .config import Config, load_env_file
from .csv_store import CsvStore, CsvStoreError
from .models import AccountResult, Status


def _log(message: str) -> None:
    print(f"[{datetime.now():%H:%M:%S}] {message}", flush=True)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pwrot",
        description="Assisted CSV password-rotation agent: open each site, log in, "
        "reset the password (using email OTP/links) and record the result.",
    )
    parser.add_argument(
        "-c",
        "--config",
        default=None,
        help="path to config.yaml (default: config.yaml when present; "
        "built-in defaults when --csv is supplied)",
    )
    sub = parser.add_subparsers(dest="command", required=False)

    for name, help_text in (
        ("run", "rotate the passwords in the CSV"),
        ("plan", "show what would happen without changing anything"),
    ):
        command = sub.add_parser(name, help=help_text)
        command.add_argument("--csv", help="input CSV (default: csv.path from config)")
        command.add_argument("--out", help="output CSV (default: <name>-rotated.csv)")
        command.add_argument(
            "--site", action="append", default=[], metavar="DOMAIN", help="limit to a domain"
        )
        command.add_argument("--limit", type=int, default=None, help="maximum rows this run")
        report_group = command.add_mutually_exclusive_group()
        report_group.add_argument(
            "--mask", action="store_true", help="mask passwords in the JSON report (default)"
        )
        report_group.add_argument(
            "--include-passwords",
            action="store_true",
            help="store plaintext old/new passwords in the JSON report (sensitive)",
        )
        if name == "run":
            command.add_argument("--live", action="store_true", help="actually change passwords")
            command.add_argument(
                "--assist",
                action="store_true",
                help="keep the browser open at a blocker and wait for you to clear it",
            )

    sub.add_parser("doctor", help="check the environment and credentials")

    from .browser_store import BROWSER_KEYS

    sync = sub.add_parser(
        "sync-passwords",
        aliases=["brave-sync"],
        help="write rotated passwords into a Chromium browser's password manager",
    )
    sync.add_argument(
        "--report",
        help="pwrot JSON report written with --include-passwords "
        "(default: report.path from config)",
    )
    sync.add_argument("--csv", help="CSV whose passwords should be written to the browser")
    sync.add_argument(
        "--browser",
        choices=("auto", *BROWSER_KEYS),
        help="target browser (default: passwords.browser from config; brave-sync = brave)",
    )
    sync.add_argument(
        "--user-data-dir", help="browser User Data folder (default: auto-detect)"
    )
    sync.add_argument("--profile", help="browser profile folder (default: Default)")
    sync.add_argument("--dry-run", action="store_true", help="show matches without writing")
    sync.add_argument(
        "--wait", action="store_true", help="wait until the browser is closed, then sync"
    )
    sync.add_argument(
        "--list", action="store_true", help="list detected browser password stores and exit"
    )
    return parser


def _load_config(args, allow_defaults: bool = False) -> Config:
    """Load config.yaml, or use built-in defaults when allowed."""
    requested = args.config or os.environ.get("PWROT_CONFIG")
    config_path = Path(requested).expanduser() if requested else Path("config.yaml")
    if not config_path.is_absolute():
        config_path = Path.cwd() / config_path
    config_path = config_path.resolve()

    load_env_file(config_path.parent / ".env")
    load_env_file(Path.cwd() / ".env")

    if config_path.is_file():
        return Config.load(config_path)
    if requested:
        raise FileNotFoundError(f"Config not found: {config_path}")
    if allow_defaults or (
        args.command in ("run", "plan") and getattr(args, "csv", None)
    ):
        return Config.defaults(config_path)
    raise FileNotFoundError(
        f"Config not found: {config_path}\n"
        "Pass --csv PATH to use built-in defaults, or create config.yaml."
    )


def _discover_csvs(config: Config) -> list[tuple[Path, int]]:
    """Find usable password CSVs in the config, current folder and Downloads."""
    paths: list[Path] = []
    configured = config.get("csv.path")
    if configured:
        paths.append(config.resolve(configured))
    roots = [Path.cwd(), Path.home() / "Downloads"]
    for root in roots:
        if not root.is_dir():
            continue
        for candidate in root.iterdir():
            if candidate.is_file() and candidate.suffix.lower() == ".csv":
                paths.append(candidate)

    found: list[tuple[Path, int]] = []
    seen: set[Path] = set()
    for path in paths:
        try:
            resolved = path.expanduser().resolve()
        except OSError:
            continue
        if resolved in seen or resolved.name.lower().endswith("-rotated.csv"):
            continue
        seen.add(resolved)
        try:
            store = CsvStore(resolved)
            credentials = store.list_credentials()
        except (CsvStoreError, OSError):
            continue
        if credentials:
            found.append((resolved, len(credentials)))
    return found


def _wizard(args) -> int:
    """Run the zero-argument guided flow for end users."""
    print("")
    print("pwrot — guided password rotation")
    print("Use only on accounts you own or are explicitly authorized to manage.")
    print("")

    config = _load_config(args, allow_defaults=True)
    candidates = _discover_csvs(config)

    if not candidates:
        raw = input("Path to your password CSV: ").strip().strip('"')
        if not raw:
            print("No CSV selected. Nothing changed.")
            return 1
        try:
            path = Path(raw).expanduser().resolve()
            store = CsvStore(path)
            count = len(store.list_credentials())
        except (CsvStoreError, OSError) as exc:
            print(f"Could not read that CSV: {exc}")
            return 1
        if not count:
            print("That CSV has no usable url/password rows. Nothing changed.")
            return 1
    elif len(candidates) == 1:
        path, count = candidates[0]
        print(f"Using CSV: {path}")
    else:
        print("Found these password CSVs:")
        for index, (candidate, rows) in enumerate(candidates[:10], 1):
            print(f"  {index}. {candidate}  ({rows} accounts)")
        raw = input("Choose a number or enter a CSV path: ").strip().strip('"')
        try:
            choice = int(raw)
            path, count = candidates[choice - 1]
        except (ValueError, IndexError):
            try:
                path = Path(raw).expanduser().resolve()
                store = CsvStore(path)
                count = len(store.list_credentials())
            except (CsvStoreError, OSError) as exc:
                print(f"Could not read that CSV: {exc}")
                return 1
        if not count:
            print("That CSV has no usable url/password rows. Nothing changed.")
            return 1

    store = CsvStore(path)
    credentials = store.list_credentials()
    output = store.output_path
    relogin = bool(config.get("verification.relogin", True))
    sync = bool(config.get("passwords.sync", False))

    print("")
    print(f"Accounts:       {len(credentials)}")
    print(f"Output CSV:     {output}")
    print(f"Report:         {config.resolve(config.get('report.path', 'output/run.json'))}")
    print(f"Re-login check: {'on' if relogin else 'off'}")
    print(f"Browser sync:   {'on' if sync else 'off'}")
    print("")
    preview = [credential.site for credential in credentials[:5]]
    if preview:
        print("First accounts:")
        for site in preview:
            print(f"  - {site}")
        if len(credentials) > len(preview):
            print(f"  ... and {len(credentials) - len(preview)} more")
        print("")

    confirmation = input(
        f"Type ROTATE to change all {len(credentials)} passwords, or press Enter to cancel: "
    ).strip()
    if confirmation != "ROTATE":
        print("Cancelled. Nothing changed.")
        return 0

    run_args = argparse.Namespace(
        csv=str(path),
        out=None,
        site=[],
        limit=None,
        mask=True,
        include_passwords=False,
        live=True,
        assist=False,
    )
    return _run(run_args, config)


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

    args = build_parser().parse_args(argv)
    if args.command is None:
        try:
            return _wizard(args)
        except (EOFError, KeyboardInterrupt):
            print("\nCancelled. Nothing changed.")
            return 1
        except (AgentError, CsvStoreError, FileNotFoundError) as exc:
            print(f"ERROR: {exc}")
            return 1

    try:
        config = _load_config(args)
    except Exception as exc:
        print(f"ERROR: {exc}")
        return 1

    try:
        if args.command == "doctor":
            return _doctor(config)
        if args.command in ("sync-passwords", "brave-sync"):
            return _sync_passwords(args, config)
        if args.command == "plan":
            return _plan(args, config)
        return _run(args, config)
    except (AgentError, CsvStoreError) as exc:
        print(f"ERROR: {exc}")
        return 1
    except KeyboardInterrupt:
        print("\nInterrupted. Partial results are saved in the report.")
        return 130


def _path_from_args(value: str | None, config: Config, setting: str) -> Path | None:
    if value:
        path = Path(os.path.expandvars(value)).expanduser()
        return path.resolve() if not path.is_absolute() else path
    configured = config.get(setting)
    if not configured:
        return None
    return config.resolve(configured)


def _make_store(args, config: Config) -> CsvStore:
    csv_path = _path_from_args(args.csv, config, "csv.path")
    if csv_path is None:
        raise AgentError("No CSV given. Use --csv PATH or set csv.path in config.yaml.")
    output = _path_from_args(args.out, config, "csv.output")
    return CsvStore(csv_path, output_path=output)


def _sync_enabled(config: Config) -> bool:
    """Whether a live run should write results into the browser's store."""
    value = config.get("passwords.sync")
    if value is None:
        value = config.get("brave.sync_passwords")
    return bool(value)


def _password_browser(config: Config) -> str:
    value = config.get("passwords.browser")
    if value is None:
        # Legacy brave: section means the user explicitly managed Brave.
        value = "brave" if config.get("brave.user_data_dir") else "auto"
    return str(value or "auto")


def _password_user_data(config: Config) -> str | None:
    value = config.get("passwords.user_data_dir")
    if value is None:
        value = config.get("brave.user_data_dir")
    return str(value) if value else None


def _password_profile(config: Config) -> str:
    return str(
        config.get("passwords.profile") or config.get("brave.profile") or "Default"
    )


def _run(args, config: Config) -> int:
    store = _make_store(args, config)
    assist = bool(getattr(args, "assist", False)) or bool(config.get("assist.enabled", False))
    if assist and not args.live:
        _log("assist mode only pauses during live runs; this is a dry run")
    if assist and not sys.stdin.isatty():
        _log(
            "assist mode needs an interactive console; run pwrot directly in a "
            "terminal (not detached/redirected) or human pauses will be skipped"
        )
    agent = Agent(
        config,
        store,
        live=bool(args.live),
        log=_log,
        include_passwords=bool(getattr(args, "include_passwords", False)),
        assist=assist,
    )
    results = agent.run(only_sites=args.site or None, limit=args.limit)
    code = _summarise(results, agent, store, live=bool(args.live))
    if args.live and _sync_enabled(config):
        _sync_password_results(results, config, rotated_csv=store.output_path)
    return code


def _sync_password_results(
    results: list[AccountResult], config: Config, rotated_csv: Path | None = None
) -> None:
    """Best-effort sync of freshly rotated passwords into a browser store."""
    from .browser_store import (
        SyncError,
        get_browser,
        guess_browser,
        resolve_user_data_dir,
        update_logins,
        updates_from_results,
    )

    updates = updates_from_results(results)
    if not updates:
        return
    browser = _password_browser(config)
    spec = None
    try:
        user_data = resolve_user_data_dir(
            _password_user_data(config), browser=None if browser == "auto" else browser
        )
        spec = get_browser(browser) or get_browser(guess_browser(user_data))
        synced = update_logins(
            user_data, updates, profile=_password_profile(config), browser=spec
        )
    except SyncError as exc:
        print(f"\nPassword-manager sync skipped: {exc}")
        if rotated_csv is not None:
            print(f'Close the browser, then run: pwrot sync-passwords --csv "{rotated_csv}"')
        else:
            print("Close the browser, then run: pwrot sync-passwords")
        return
    label = spec.label if spec is not None else "Password manager"
    print(f"\n{label}")
    for result in synced:
        detail = f" ({', '.join(result.matched)})" if result.matched else ""
        print(f"  {result.status:10} {result.site}{detail}")


def _sync_passwords(args, config: Config) -> int:
    from .browser_store import (
        LoginUpdate,
        SyncError,
        discover_profiles,
        get_browser,
        guess_browser,
        is_browser_running,
        resolve_user_data_dir,
        update_logins,
        updates_from_report,
    )

    if args.list:
        found = discover_profiles(None if args.browser in (None, "auto") else args.browser)
        if not found:
            print("No Chromium password stores detected.")
            return 1
        for item in found:
            profiles = ", ".join(item.profiles)
            print(f"{item.browser.label:18} {item.user_data_dir} (profiles: {profiles})")
        return 0

    if args.csv:
        csv_path = _path_from_args(args.csv, config, "csv.path")
        if csv_path is None:
            print("ERROR: No CSV given.")
            return 1
        credentials = CsvStore(csv_path).list_credentials()
        updates = [
            LoginUpdate(
                site=credential.site,
                url=credential.url,
                username=credential.username,
                new_password=credential.password,
            )
            for credential in credentials
        ]
    else:
        report = (
            Path(os.path.expandvars(args.report)).expanduser().resolve()
            if args.report
            else config.resolve(config.get("report.path", "output/run.json"))
        )
        try:
            updates = updates_from_report(report)
        except SyncError as exc:
            print(f"ERROR: {exc}")
            return 1
    if not updates:
        print("No rotated passwords found. Pass --csv or --report.")
        return 0

    # "brave-sync" keeps its historical meaning: target Brave unless overridden.
    browser = args.browser
    if browser is None:
        browser = "brave" if args.command == "brave-sync" else _password_browser(config)
    if browser == "auto":
        browser = None

    user_data_value = args.user_data_dir or _password_user_data(config)
    profile = args.profile or _password_profile(config)
    spec = None
    try:
        user_data = resolve_user_data_dir(user_data_value, browser=browser)
        spec = get_browser(browser) or get_browser(guess_browser(user_data))
        running_key = spec.key if spec is not None else None
        if args.wait and not args.dry_run and is_browser_running(running_key):
            label = spec.label if spec is not None else "browser"
            print(f"Waiting for {label} to close (Ctrl+C to cancel)...")
            while is_browser_running(running_key):
                time.sleep(2)
        synced = update_logins(
            user_data, updates, profile=profile, dry_run=bool(args.dry_run), browser=spec
        )
    except SyncError as exc:
        print(f"ERROR: {exc}")
        return 1

    label = spec.label if spec is not None else "Password manager"
    print(f"{label}: {user_data} (profile: {profile})")
    for result in synced:
        detail = f" ({', '.join(result.matched)})" if result.matched else ""
        if result.reason and result.reason != "dry run (no changes written)":
            detail += f" [{result.reason}]"
        print(f"  {result.status:10} {result.site} <{result.username}>{detail}")
    return 0 if all(result.ok for result in synced) else 1


def _plan(args, config: Config) -> int:
    store = _make_store(args, config)
    agent = Agent(
        config,
        store,
        live=False,
        log=_log,
        include_passwords=bool(getattr(args, "include_passwords", False)),
    )
    results = agent.run(only_sites=args.site or None, limit=args.limit)
    return _summarise(results, agent, store, live=False)


def _summarise(
    results: list[AccountResult], agent: Agent, store: CsvStore, live: bool
) -> int:
    updated = sum(1 for result in results if result.status == Status.UPDATED)
    needs_human = sum(1 for result in results if result.status == Status.NEEDS_HUMAN)
    failed = sum(1 for result in results if result.status == Status.FAILED)
    skipped = sum(1 for result in results if result.status == Status.SKIPPED)
    dry_run = sum(1 for result in results if result.status == Status.DRY_RUN)

    print(
        f"\nUpdated: {updated} | Needs human: {needs_human} | Failed: {failed} | "
        f"Skipped: {skipped}"
    )
    if dry_run:
        print(f"Dry run rows: {dry_run}")
    print(f"Report: {agent.report_path}")
    if live and updated:
        print(f"Updated CSV: {store.output_path}")

    blocked = [
        result
        for result in results
        if result.status in (Status.NEEDS_HUMAN, Status.FAILED)
    ]
    if blocked:
        print("\nNEEDS HUMAN")
        for result in blocked:
            screenshot = f" (screenshot: {result.screenshot})" if result.screenshot else ""
            print(f"  {result.site:32} {result.reason}{screenshot}")
        return 2
    return 0


def _doctor(config: Config) -> int:
    print("pwrot doctor\n")
    failures = 0

    def check(name: str, func) -> None:
        nonlocal failures
        try:
            detail = func()
            print(f"  OK    {name}" + (f" -- {detail}" if detail else ""))
        except Exception as exc:  # noqa: BLE001 - report every failure
            failures += 1
            print(f"  FAIL  {name} -- {exc}")

    def python_version() -> str:
        return sys.version.split()[0]

    def dependencies() -> str:
        import importlib.metadata as metadata

        found = []
        for package in ("PyYAML", "playwright", "cryptography"):
            try:
                found.append(f"{package} {metadata.version(package)}")
            except metadata.PackageNotFoundError:
                raise RuntimeError(f"{package} is not installed") from None
        return ", ".join(found)

    def csv_check() -> str:
        store = _make_store(argparse.Namespace(csv=None, out=None), config)
        credentials = store.list_credentials()
        return f"{len(credentials)} usable row(s); output: {store.output_path}"

    def llm_check() -> str:
        section = config.section("llm")
        if not bool(section.get("enabled", False)):
            return "disabled (deterministic only)"
        from .llm import LLMClient

        env_name = str(section.get("api_key_env") or "")
        client = LLMClient(
            base_url=str(section.get("base_url") or "http://localhost:11434/v1"),
            model=str(section.get("model") or ""),
            api_key=os.environ.get(env_name, "") if env_name else "",
            timeout=int(section.get("timeout_seconds", 120) or 120),
            include_page_text=bool(section.get("include_page_text", False)),
            allow_remote=bool(section.get("allow_remote", False)),
        )
        models = client.available_models()
        if not models:
            raise RuntimeError(f"cannot list models at {client.base_url}")
        if client.model and client.model not in models:
            raise RuntimeError(
                f"model {client.model!r} not installed (have: {', '.join(models[:8])})"
            )
        return f"{client.model} ready"

    def gmail_check() -> str:
        section = config.section("gmail")
        if not bool(section.get("enabled", False)):
            return "disabled (OTP/link sites will need a human)"
        from .gmail_imap import GmailClient

        env_name = str(section.get("app_password_env") or "GMAIL_APP_PASSWORD")
        app_password = os.environ.get(env_name, "")
        if not app_password:
            raise RuntimeError(f"{env_name} is not set")
        address = str(section.get("address") or "")
        if not address:
            raise RuntimeError("gmail.address is empty")
        client = GmailClient(
            address=address,
            app_password=app_password,
            folder=str(section.get("folder") or "INBOX"),
        )
        client.connect()
        client.close()
        return f"connected to {address} ({section.get('folder') or 'INBOX'})"

    def browser_check() -> str:
        from .browser import BrowserSession

        section = config.section("browser")
        executable = section.get("executable_path")
        session = BrowserSession(
            headless=bool(section.get("headless", False)),
            slow_mo_ms=0,
            timeout_ms=int(section.get("timeout_ms", 30000)),
            profile_dir=config.resolve(section.get("profile_dir") or ".browser-profile"),
            channel=section.get("channel") or None,
            attach_url=section.get("attach_url") or None,
            executable_path=config.resolve(executable) if executable else None,
        )
        try:
            session.__enter__()
            page = session.new_page()
            page.goto("about:blank")
        finally:
            session.close()
        return "browser launched and closed"

    def report_check() -> str:
        path = config.resolve(config.get("report.path", "output/run.json"))
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=True):
            pass
        return str(path)

    def password_store_check() -> str:
        from .browser_store import discover_profiles

        found = discover_profiles()
        if not found:
            return "no Chromium password store detected"
        return "; ".join(
            f"{item.browser.label} ({', '.join(item.profiles)})" for item in found
        )

    check("Python", python_version)
    check("Dependencies", dependencies)
    check("CSV", csv_check)
    check("Browser", browser_check)
    check("Password store", password_store_check)
    check("LLM", llm_check)
    check("Gmail", gmail_check)
    check("Report directory", report_check)

    print("\nResult:", "ready" if failures == 0 else f"{failures} check(s) failed")
    return 0 if failures == 0 else 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
