#!/usr/bin/env python3

import argparse
import sys
from urllib.parse import urljoin, urlparse

import requests
from requests.auth import HTTPBasicAuth
from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table


def _normalize_target(target: str) -> str:
    t = target.strip()
    if not t:
        raise ValueError("Empty target")

    parsed = urlparse(t)
    if not parsed.scheme:
        t = "http://" + t
        parsed = urlparse(t)

    if not parsed.netloc:
        raise ValueError(f"Invalid target URL: {target}")

    return t.rstrip("/") + "/"


def _req(session: requests.Session, method: str, url: str, *, auth=None, verify: bool = True, timeout: float = 10.0):
    return session.request(
        method=method,
        url=url,
        auth=auth,
        verify=verify,
        timeout=timeout,
        allow_redirects=True,
        headers={
            "User-Agent": "Tomcat-Trench/1.0 (Audit)",
            "Accept": "*/*",
        },
    )


def audit_target(target: str, username: str | None, password: str | None, *, verify_tls: bool, timeout: float, console: Console) -> int:
    base = _normalize_target(target)

    manager_html = urljoin(base, "manager/html")
    manager_text_list = urljoin(base, "manager/text/list")
    manager_text_serverinfo = urljoin(base, "manager/text/serverinfo")

    auth = None
    if username is not None or password is not None:
        if not username or password is None:
            console.print("[bold red]ERROR:[/bold red] Provide both --user and --pass to test credentials.")
            return 2
        auth = HTTPBasicAuth(username, password)

    console.print(Panel.fit(f"[bold red]TOMCAT-TRENCH[/bold red]\nTarget: [white]{base}[/white]", border_style="red"))

    findings = []

    with requests.Session() as session:
        with Progress(
            SpinnerColumn(style="red"),
            TextColumn("[bold red]{task.description}[/bold red]"),
            console=console,
            transient=True,
        ) as progress:
            t1 = progress.add_task("Probing /manager/html (no auth)", total=None)
            try:
                r = _req(session, "GET", manager_html, verify=verify_tls, timeout=timeout)
                progress.update(t1, completed=1)
            except requests.RequestException as e:
                progress.update(t1, completed=1)
                console.print(f"[bold red]ERROR:[/bold red] Request failed: {e}")
                return 1

        findings.append(("/manager/html (no auth)", str(r.status_code), r.headers.get("WWW-Authenticate", "")))

        auth_result = None
        if auth is not None:
            with Progress(
                SpinnerColumn(style="red"),
                TextColumn("[bold red]{task.description}[/bold red]"),
                console=console,
                transient=True,
            ) as progress:
                t2 = progress.add_task("Probing /manager/html (with provided auth)", total=None)
                try:
                    r2 = _req(session, "GET", manager_html, auth=auth, verify=verify_tls, timeout=timeout)
                    progress.update(t2, completed=1)
                except requests.RequestException as e:
                    progress.update(t2, completed=1)
                    console.print(f"[bold red]ERROR:[/bold red] Auth test request failed: {e}")
                    return 1

            findings.append(("/manager/html (auth)", str(r2.status_code), ""))

            if r2.status_code == 200 and ("Tomcat Manager Application" in r2.text or "/manager/" in r2.text):
                auth_result = "VALID"
            elif r2.status_code in (401, 403):
                auth_result = "INVALID_OR_UNAUTHORIZED"
            else:
                auth_result = f"UNEXPECTED_{r2.status_code}"

            # If creds look valid, probe text endpoints for extra visibility
            if auth_result == "VALID":
                for label, url in (
                    ("/manager/text/serverinfo", manager_text_serverinfo),
                    ("/manager/text/list", manager_text_list),
                ):
                    with Progress(
                        SpinnerColumn(style="red"),
                        TextColumn("[bold red]{task.description}[/bold red]"),
                        console=console,
                        transient=True,
                    ) as progress:
                        task = progress.add_task(f"Checking {label}", total=None)
                        try:
                            rt = _req(session, "GET", url, auth=auth, verify=verify_tls, timeout=timeout)
                            progress.update(task, completed=1)
                        except requests.RequestException as e:
                            progress.update(task, completed=1)
                            findings.append((label, "ERROR", str(e)))
                            continue

                    extra = ""
                    if rt.status_code == 200:
                        # Keep output short; show a hint rather than full body.
                        first_line = (rt.text.splitlines()[:1] or [""])[0]
                        extra = first_line[:120]
                    findings.append((label, str(rt.status_code), extra))

    table = Table(title="Findings", title_style="bold red")
    table.add_column("Endpoint", style="white", no_wrap=True)
    table.add_column("Status", style="bold")
    table.add_column("Details", style="dim")

    for ep, status, details in findings:
        table.add_row(ep, status, details or "")

    console.print(table)

    if auth is None:
        console.print(
            Panel.fit(
                "[bold red]NEXT STEP[/bold red]\nProvide a single credential to validate access:\n"
                "  python tomcat_trench.py -t <target> --user <username> --pass <password>",
                border_style="red",
            )
        )
        return 0

    if auth_result == "VALID":
        console.print(Panel.fit("[bold red]ACCESS CONFIRMED[/bold red]\nProvided credentials can access Tomcat Manager.", border_style="red"))
        return 0

    console.print(
        Panel.fit(
            "[bold red]ACCESS NOT CONFIRMED[/bold red]\nProvided credentials were rejected or lack sufficient role permissions.",
            border_style="red",
        )
    )
    return 3


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="tomcat_trench",
        description="Tomcat-Trench: a safe Tomcat Manager exposure and access auditor (no exploitation).",
    )

    p.add_argument("-t", "--target", required=True, help="Target base URL (e.g., http://10.10.10.10:8080)")
    p.add_argument("--user", dest="username", help="Single username to validate (no bruteforce)")
    p.add_argument("--pass", dest="password", help="Single password to validate (no bruteforce)")
    p.add_argument("--timeout", type=float, default=10.0, help="HTTP timeout seconds (default: 10)")
    p.add_argument("--insecure", action="store_true", help="Disable TLS verification")

    # Intentionally not supporting credential-list brute forcing.
    p.add_argument("-U", "--users", help=argparse.SUPPRESS)
    p.add_argument("-P", "--passwords", help=argparse.SUPPRESS)
    p.add_argument("--lhost", help=argparse.SUPPRESS)
    p.add_argument("--lport", help=argparse.SUPPRESS)

    return p


def main(argv: list[str]) -> int:
    console = Console()
    parser = build_parser()
    args = parser.parse_args(argv)

    # If someone tries to pass the original exploit-ish flags, hard-stop with a clear message.
    if any(getattr(args, k, None) for k in ("users", "passwords", "lhost", "lport")):
        console.print(
            "[bold red]ERROR:[/bold red] This build of Tomcat-Trench is an auditor. "
            "It does not support bruteforce or payload deployment flags (-U/-P/--lhost/--lport)."
        )
        return 2

    try:
        return audit_target(
            args.target,
            args.username,
            args.password,
            verify_tls=not args.insecure,
            timeout=args.timeout,
            console=console,
        )
    except ValueError as e:
        console.print(f"[bold red]ERROR:[/bold red] {e}")
        return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
