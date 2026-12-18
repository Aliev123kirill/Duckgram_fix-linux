#!/usr/bin/env python3
"""
Duckgram fix -- Linux port.

Restores access to web.telegram.org when the ISP/network blocks Telegram IPs.

Idea: find a Telegram DC IPv4 address that is reachable on TCP :443 and
presents a valid TLS certificate for web.telegram.org / kws2.web.telegram.org,
then pin that address for the Telegram web hostnames in /etc/hosts.

This program only edits the hosts file. It does not touch proxies, firewalls,
browsers or VPN settings.

Requires root only for hosts operations (enable/disable/auto).
The scanner and the candidate list work as a normal user.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import http.client
import ipaddress
import json
import os
import random
import re
import shutil
import signal
import socket
import ssl
import stat
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

APP = "duckgram-fix"
MARKER = "# duckgram"
MARKER_LEGACY = "# telegram-web-fix"
DEFAULT_HOSTS = "/etc/hosts"
TLS_HOSTS = ("web.telegram.org", "kws2.web.telegram.org")
FAILED_MAX = 512

SEED_IPS = (
    "149.154.175.50", "149.154.175.100", "149.154.175.209", "149.154.170.96",
    "149.154.167.40", "149.154.167.50", "149.154.167.51", "149.154.167.91",
    "149.154.167.99", "149.154.167.220", "149.154.168.98", "149.154.172.98",
    "91.108.56.100", "91.108.56.130", "91.108.56.181", "185.76.151.43",
)

SPECIAL_OFFSETS = (
    1, 2, 5, 10, 15, 20, 30, 40, 50, 60, 70, 80, 90, 100,
    120, 150, 200, 250, 300, 400, 500, 600, 700, 800, 900,
    1000, 1500, 2000, 2500, 3000,
)

DOH_PROVIDERS = (
    ("cf", "https://cloudflare-dns.com/dns-query"),
    ("gg", "https://dns.google/resolve"),
)

DNS_SERVERS = ("1.1.1.1", "1.0.0.1", "8.8.8.8", "9.9.9.9")

# Firefox reads user.js at every start.  Only the Telegram hostnames are
# excluded from DNS-over-HTTPS, so the browser keeps DoH for all other sites
# while /etc/hosts wins for Telegram.
FIREFOX_DOH_BEGIN = "// BEGIN duckgram-fix DoH"
FIREFOX_DOH_END = "// END duckgram-fix DoH"
DOH_EXTRA_DOMAINS = ("t.me", "telegram.me", "telegram.org")
FIREFOX_PROFILE_SUFFIXES = (
    (".mozilla", "firefox"),
    ("snap", "firefox", "common", ".mozilla", "firefox"),
    (".var", "app", "org.mozilla.firefox", ".mozilla", "firefox"),
)

CIDR_SOURCES = (
    ("official", "https://core.telegram.org/resources/cidr.txt"),
    ("fernvenue-gh", "https://raw.githubusercontent.com/fernvenue/telegram-cidr-list/master/CIDR.txt"),
    ("fernvenue-gl", "https://gitlab.com/fernvenue/telegram-cidr-list/-/raw/master/CIDR.txt"),
    ("fernvenue-cdn", "https://cdn.jsdelivr.net/gh/fernvenue/telegram-cidr-list@master/CIDR.txt"),
    ("cloudranges-gh", "https://raw.githubusercontent.com/disposable/cloud-ip-ranges/master/txt/telegram.txt"),
    ("cloudranges-cdn", "https://cdn.jsdelivr.net/gh/disposable/cloud-ip-ranges@master/txt/telegram.txt"),
)

USER_AGENT = "duckgram-fix/1.0 (Linux)"
MAX_FETCH_BYTES = 5 * 1024 * 1024

IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
CIDR_RE = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3})/(\d{1,2})$")


# --------------------------------------------------------------------------
# small helpers
# --------------------------------------------------------------------------

def is_root() -> bool:
    try:
        return os.geteuid() == 0
    except AttributeError:
        return False


def is_ipv4(value: str) -> bool:
    if not value or not IP_RE.match(value.strip()):
        return False
    try:
        ipaddress.IPv4Address(value.strip())
        return True
    except ValueError:
        return False


_color_enabled = (
    sys.stdout.isatty()
    and os.environ.get("NO_COLOR") is None
    and os.environ.get("TERM") != "dumb"
)


def c(code: str, text: str) -> str:
    if not _color_enabled:
        return text
    return "\033[%sm%s\033[0m" % (code, text)


def ok(text: str) -> str:
    return c("92", text)


def warn(text: str) -> str:
    return c("93", text)


def err(text: str) -> str:
    return c("91", text)


def dim(text: str) -> str:
    return c("90", text)


def info(text: str) -> str:
    return c("96", text)


def eprint(*args) -> None:
    print(*args, file=sys.stderr)


class DuckgramError(Exception):
    pass


class HostsError(DuckgramError):
    pass


class ConfigError(DuckgramError):
    pass


# --------------------------------------------------------------------------
# paths
# --------------------------------------------------------------------------

def script_dir() -> Path:
    return Path(__file__).resolve().parent


def lists_dir() -> Path:
    env = os.environ.get("DUCKGRAM_LISTS_DIR")
    if env:
        return Path(env).expanduser()
    snap = os.environ.get("SNAP")
    if snap:
        candidate = Path(snap) / "share" / "duckgram" / "lists"
        if candidate.is_dir():
            return candidate
    for candidate in (script_dir() / "lists", script_dir().parent / "lists"):
        if candidate.is_dir():
            return candidate
    return script_dir() / "lists"


def data_dir() -> Path:
    env = os.environ.get("DUCKGRAM_DATA_DIR")
    if env:
        path = Path(env).expanduser()
    elif is_root():
        snap_data = os.environ.get("SNAP_DATA")
        path = Path(snap_data) if snap_data else Path("/var/lib") / APP
    else:
        snap_user_data = os.environ.get("SNAP_USER_DATA")
        if snap_user_data:
            path = Path(snap_user_data)
        else:
            state = os.environ.get("XDG_STATE_HOME")
            base = Path(state).expanduser() if state else Path.home() / ".local" / "state"
            path = base / APP
    try:
        path.mkdir(parents=True, exist_ok=True)
    except OSError:
        path = Path(tempfile.gettempdir()) / APP
        path.mkdir(parents=True, exist_ok=True)
    return path


def hosts_path() -> Path:
    return Path(os.environ.get("DUCKGRAM_HOSTS", DEFAULT_HOSTS)).expanduser()


def cfg_path() -> Path:
    return data_dir() / "duckgram-ip.cfg"


def candidates_path() -> Path:
    return data_dir() / "lists" / "telegram-ip-candidates.txt"


def failed_path() -> Path:
    return data_dir() / "lists" / "telegram-ip-failed.txt"


def cidr_snapshot_path() -> Path:
    return data_dir() / "lists" / "telegram-cidr-official.txt"


def backup_path() -> Path:
    return data_dir() / "hosts.backup"


def domains_path() -> Path:
    local = data_dir() / "lists" / "telegram-hosts-domains.txt"
    if local.is_file():
        return local
    return lists_dir() / "telegram-hosts-domains.txt"


def ensure_data_layout() -> None:
    d = data_dir()
    (d / "lists").mkdir(parents=True, exist_ok=True)
    for name in (
        "telegram-ip-candidates.txt",
        "telegram-ip-failed.txt",
        "telegram-cidr-official.txt",
        "telegram-hosts-domains.txt",
    ):
        src = lists_dir() / name
        dst = d / "lists" / name
        if src.is_file() and not dst.exists():
            try:
                shutil.copy2(src, dst)
            except OSError:
                pass
    # Seed duckgram-ip.cfg with the address shipped next to the lists, so the
    # first "enable" works even before a scan (parity with the Windows build).
    bundled_cfg = lists_dir().parent / "duckgram-ip.cfg"
    if bundled_cfg.is_file() and not cfg_path().exists():
        try:
            value = bundled_cfg.read_text(encoding="utf-8", errors="replace").strip()
            if is_ipv4(value):
                cfg_path().write_text(value + "\n", encoding="utf-8")
        except OSError:
            pass


def _sudo_user_cfg_paths() -> list[Path]:
    if not is_root():
        return []
    user = os.environ.get("SUDO_USER")
    if not user:
        return []
    homes = [Path("/home") / user, Path.home()]
    try:
        import pwd
        homes.insert(0, Path(pwd.getpwnam(user).pw_dir))
    except (ImportError, KeyError):
        pass
    out: list[Path] = []
    for home in homes:
        out.append(home / "snap" / APP / "current" / "duckgram-ip.cfg")
        out.append(home / ".local" / "state" / APP / "duckgram-ip.cfg")
    return out


def cfg_search_paths() -> list[Path]:
    paths = [cfg_path()]
    paths.extend(_sudo_user_cfg_paths())
    paths.append(Path("/var/snap") / APP / "current" / "duckgram-ip.cfg")
    paths.append(Path("/var/lib") / APP / "duckgram-ip.cfg")
    seen: set[str] = set()
    out: list[Path] = []
    for p in paths:
        key = str(p)
        if key not in seen:
            seen.add(key)
            out.append(p)
    return out


def read_cfg() -> str | None:
    for path in cfg_search_paths():
        try:
            if not path.is_file():
                continue
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                value = line.strip()
                if is_ipv4(value):
                    return value
        except OSError:
            continue
    return None


def write_cfg(ip: str) -> None:
    path = cfg_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(ip.strip() + "\n", encoding="utf-8")


# --------------------------------------------------------------------------
# domains and hosts file
# --------------------------------------------------------------------------

def load_domains() -> list[str]:
    path = domains_path()
    if not path.is_file():
        raise ConfigError("не найден список доменов: %s" % path)
    out: list[str] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        value = line.strip()
        if value and not value.startswith("#") and "." in value:
            out.append(value)
    if not out:
        raise ConfigError("список доменов пуст: %s" % path)
    return out


def _domain_line_re(domains: list[str]) -> re.Pattern[str]:
    alt = "|".join(re.escape(d) for d in domains)
    return re.compile(
        r"^\s*\d{1,3}(?:\.\d{1,3}){3}\s+(?:%s)\s*$" % alt,
        re.IGNORECASE,
    )


def _normalize_line(line: str) -> str:
    return line.replace("\ufeff", "").strip()


def read_hosts_lines(path: Path | None = None) -> list[str]:
    path = path or hosts_path()
    if not path.is_file():
        raise HostsError("файл hosts не найден: %s" % path)
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise HostsError("не удалось прочитать %s: %s" % (path, exc)) from exc
    for encoding in ("utf-8-sig", "utf-8", "cp1251", "latin-1"):
        try:
            text = raw.decode(encoding)
            break
        except UnicodeDecodeError:
            continue
    else:  # pragma: no cover - latin-1 always decodes
        text = raw.decode("latin-1", errors="replace")
    return text.splitlines()


def remove_our_lines(lines: list[str], domains: list[str]) -> tuple[list[str], int]:
    line_re = _domain_line_re(domains)
    keep: list[str] = []
    removed = 0
    for line in lines:
        value = _normalize_line(line)
        if value == MARKER or value == MARKER_LEGACY:
            removed += 1
            continue
        if line_re.match(value):
            removed += 1
            continue
        keep.append(line)
    return keep, removed


def our_lines_left(lines: list[str], domains: list[str]) -> int:
    line_re = _domain_line_re(domains)
    left = 0
    for line in lines:
        value = _normalize_line(line)
        if value == MARKER or value == MARKER_LEGACY or line_re.match(value):
            left += 1
    return left


def hosts_has_fix(domains: list[str] | None = None) -> bool:
    path = hosts_path()
    if not path.is_file():
        return False
    try:
        lines = read_hosts_lines(path)
    except HostsError:
        return False
    domains = domains or load_domains()
    return our_lines_left(lines, domains) > 0


def _ensure_writable(path: Path) -> None:
    try:
        st = path.stat()
        if not (st.st_mode & stat.S_IWUSR):
            os.chmod(path, st.st_mode | stat.S_IWUSR)
    except OSError:
        pass


def backup_hosts_once(path: Path) -> Path | None:
    dest = backup_path()
    if dest.exists():
        return None
    try:
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, dest)
        return dest
    except OSError as exc:
        eprint(warn("  не удалось создать резервную копию hosts: %s" % exc))
        return None


def _write_hosts(path: Path, lines: list[str]) -> None:
    text = "\n".join(lines).rstrip("\n") + "\n"
    target = path.resolve() if path.is_symlink() else path
    _ensure_writable(target)
    # Write in place: keeps inode, owner, mode and the SELinux label of
    # /etc/hosts intact (a temp file + rename could change net_conf_t).
    try:
        with target.open("w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
    except OSError as exc:
        raise HostsError(
            "не удалось записать %s: %s\n"
            "  нужны права root (sudo); файл не должен быть read-only\n"
            "  если он immutable: sudo chattr -i %s" % (target, exc, target)
        ) from exc


def apply_hosts(ip: str, domains: list[str] | None = None) -> None:
    ip = ip.strip()
    if not is_ipv4(ip):
        raise HostsError("некорректный IPv4: %r" % ip)
    domains = domains or load_domains()
    path = hosts_path()
    if not path.is_file():
        raise HostsError("файл hosts не найден: %s" % path)
    backup_hosts_once(path)
    lines = read_hosts_lines(path)
    keep, _ = remove_our_lines(lines, domains)
    keep.append("")
    keep.append(MARKER)
    keep.extend("%s %s" % (ip, d) for d in domains)
    _write_hosts(path, keep)


def remove_hosts(domains: list[str] | None = None) -> int:
    domains = domains or load_domains()
    path = hosts_path()
    if not path.is_file():
        raise HostsError("файл hosts не найден: %s" % path)
    lines = read_hosts_lines(path)
    keep, removed = remove_our_lines(lines, domains)
    if removed:
        _write_hosts(path, keep)
    return removed


def verify_hosts(ip: str | None = None) -> tuple[bool, list[str]]:
    """Check that the Duckgram block is present. Returns (ok, problems)."""
    domains = load_domains()
    path = hosts_path()
    problems: list[str] = []
    if not path.is_file():
        return False, ["файл hosts не найден"]
    lines = read_hosts_lines(path)
    normalized = [_normalize_line(x) for x in lines]
    if MARKER not in normalized and MARKER_LEGACY not in normalized:
        return False, ["нет маркера %s" % MARKER]
    present: dict[str, set[str]] = {}
    line_re = _domain_line_re(domains)
    for line in normalized:
        if not line_re.match(line):
            continue
        parts = line.split()
        if len(parts) >= 2:
            present.setdefault(parts[1].lower(), set()).add(parts[0])
    for domain in domains:
        if domain.lower() not in present:
            problems.append("нет строки для %s" % domain)
    if ip:
        for domain in domains:
            if domain.lower() in present and ip not in present[domain.lower()]:
                problems.append("%s указывает не на %s" % (domain, ip))
    return not problems, problems


def flush_dns() -> str | None:
    commands = (
        ("resolvectl", ["resolvectl", "flush-caches"]),
        ("systemd-resolve", ["systemd-resolve", "--flush-caches"]),
        ("nscd", ["nscd", "-i", "hosts"]),
        ("dscacheutil", ["dscacheutil", "-flushcache"]),
        ("ipconfig", ["ipconfig", "/flushdns"]),
    )
    for name, cmd in commands:
        if shutil.which(cmd[0]):
            try:
                subprocess.run(cmd, check=False, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, timeout=10)
                return name
            except (OSError, subprocess.SubprocessError):
                continue
    return None


# --------------------------------------------------------------------------
# browser DNS: keep Firefox DoH from bypassing /etc/hosts
# --------------------------------------------------------------------------

def _home_from_name(name: str) -> Path | None:
    try:
        import pwd
        return Path(pwd.getpwnam(name).pw_dir)
    except (ImportError, KeyError):
        return None


def _home_from_uid(uid: int) -> Path | None:
    try:
        import pwd
        return Path(pwd.getpwuid(uid).pw_dir)
    except (ImportError, KeyError):
        return None


def browser_target_homes() -> list[Path]:
    """Homes whose Firefox profiles should be configured.

    The GUI runs as the desktop user, so the normal case is simply $HOME.
    When ``enable``/``auto`` is started through sudo or pkexec, the desktop
    user is recovered from SUDO_UID / PKEXEC_UID instead of writing into
    /root.
    """
    if not is_root():
        return [Path.home()]

    homes: list[Path] = []
    for key in ("PKEXEC_UID", "SUDO_UID"):
        value = os.environ.get(key, "").strip()
        if value.isdigit():
            home = _home_from_uid(int(value))
            if home is not None:
                homes.append(home)
    for key in ("SUDO_USER", "PKEXEC_USER", "LOGNAME", "USER"):
        value = os.environ.get(key, "").strip()
        if value and value != "root":
            home = _home_from_name(value)
            if home is not None:
                homes.append(home)
    if not homes:
        try:
            for entry in Path("/home").iterdir():
                if entry.is_dir() and firefox_profile_roots(entry):
                    homes.append(entry)
        except OSError:
            pass

    out: list[Path] = []
    seen: set[str] = set()
    for home in homes:
        try:
            key = str(home.resolve())
        except OSError:
            key = str(home)
        if key not in seen and home.is_dir():
            seen.add(key)
            out.append(home)
    return out


def firefox_profile_roots(home: Path) -> list[Path]:
    out: list[Path] = []
    for suffix in FIREFOX_PROFILE_SUFFIXES:
        path = home.joinpath(*suffix)
        if path.is_dir():
            out.append(path)
    return out


def _profiles_from_ini(root: Path) -> list[Path]:
    ini = root / "profiles.ini"
    if not ini.is_file():
        return []
    try:
        lines = ini.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    sections: list[dict[str, str]] = []
    current: dict[str, str] = {}
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            if current:
                sections.append(current)
            current = {}
        elif "=" in line:
            key, value = line.split("=", 1)
            current[key.strip()] = value.strip()
    if current:
        sections.append(current)

    out: list[Path] = []
    for section in sections:
        value = section.get("Path", "").strip()
        if not value:
            continue
        relative = section.get("IsRelative", "1").strip().lower() not in ("0", "false", "no")
        path = root / value if relative else Path(value)
        if path.is_dir():
            out.append(path)
    return out


def firefox_profiles(home: Path) -> list[Path]:
    """Return all real Firefox profile directories for one home directory."""
    found: list[Path] = []
    for root in firefox_profile_roots(home):
        found.extend(_profiles_from_ini(root))
        try:
            for entry in root.iterdir():
                if not entry.is_dir():
                    continue
                if entry.name in ("Crash Reports", "Pending Pings", "Profiles"):
                    continue
                if any((entry / name).is_file() for name in
                       ("prefs.js", "times.json", "places.sqlite", "compatibility.ini")):
                    found.append(entry)
        except OSError:
            continue

    out: list[Path] = []
    seen: set[str] = set()
    for profile in found:
        try:
            key = str(profile.resolve())
        except OSError:
            key = str(profile)
        if key not in seen:
            seen.add(key)
            out.append(profile)
    return out


def _strip_firefox_doh_block(text: str) -> str:
    kept: list[str] = []
    skipping = False
    for line in text.splitlines():
        value = line.strip()
        if value == FIREFOX_DOH_BEGIN:
            skipping = True
            continue
        if value == FIREFOX_DOH_END:
            skipping = False
            continue
        if not skipping:
            kept.append(line)
    return "\n".join(kept).strip()


def _firefox_doh_block(domains: list[str]) -> str:
    values: list[str] = []
    for domain in list(domains) + list(DOH_EXTRA_DOMAINS):
        value = domain.strip().lower()
        if value and value not in values:
            values.append(value)
    excluded = ",".join(values)
    return "\n".join((
        FIREFOX_DOH_BEGIN,
        'user_pref("network.trr.excluded-domains", "%s");' % excluded,
        FIREFOX_DOH_END,
    ))


def _home_owner(home: Path) -> tuple[int, int] | None:
    try:
        st = home.stat()
        return st.st_uid, st.st_gid
    except OSError:
        return None


def _write_firefox_user_js(profile: Path, block: str,
                           owner: tuple[int, int] | None) -> bool:
    path = profile / "user.js"
    try:
        old = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        old = ""
    cleaned = _strip_firefox_doh_block(old)
    new = cleaned + ("\n\n" if cleaned else "") + block + "\n"
    if new == old:
        return False
    path.write_text(new, encoding="utf-8", newline="\n")
    try:
        os.chmod(path, 0o644)
    except OSError:
        pass
    if is_root() and owner is not None:
        try:
            os.chown(path, owner[0], owner[1])
        except OSError:
            pass
    return True


def configure_firefox_doh(verbose: bool = True) -> dict:
    """Exclude the Telegram hostnames from Firefox DoH.

    Firefox otherwise resolves web.telegram.org through Cloudflare/Google and
    never consults /etc/hosts, which is exactly why the page stayed blank.
    DoH stays enabled for every other site.
    """
    try:
        domains = load_domains()
    except ConfigError:
        domains = []
    block = _firefox_doh_block(domains)
    homes = browser_target_homes()
    total = 0
    changed = 0
    failures: list[str] = []
    changed_paths: list[str] = []

    for home in homes:
        owner = _home_owner(home)
        for profile in firefox_profiles(home):
            total += 1
            try:
                if _write_firefox_user_js(profile, block, owner):
                    changed += 1
                    changed_paths.append(str(profile))
            except OSError as exc:
                failures.append("%s: %s" % (profile, exc))

    if verbose:
        if total:
            print(ok("  Firefox: DoH-исключения для Telegram настроены (профилей: %d)" % total))
            if changed:
                print(dim("    изменено профилей: %d" % changed))
            for path in changed_paths[:5]:
                print(dim("    " + path))
            print(dim("    если Firefox уже открыт, перезапустите его."))
        else:
            print(warn("  Firefox: профиль не найден — настройка DoH пропущена."))
            print(dim("    запустите Firefox один раз и повторите «Исправить Telegram»."))
        for failure in failures:
            print(warn("    не удалось: %s" % failure))

    return {
        "ok": not failures,
        "found": bool(total),
        "profiles": total,
        "changed": changed,
        "failures": failures,
    }


def remove_firefox_doh(verbose: bool = True) -> int:
    removed = 0
    for home in browser_target_homes():
        owner = _home_owner(home)
        for profile in firefox_profiles(home):
            path = profile / "user.js"
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if FIREFOX_DOH_BEGIN not in text:
                continue
            cleaned = _strip_firefox_doh_block(text)
            try:
                if cleaned:
                    path.write_text(cleaned + "\n", encoding="utf-8", newline="\n")
                else:
                    path.unlink()
                removed += 1
                try:
                    if path.exists():
                        os.chmod(path, 0o644)
                        if is_root() and owner is not None:
                            os.chown(path, owner[0], owner[1])
                except OSError:
                    pass
            except OSError as exc:
                if verbose:
                    print(warn("  не удалось убрать DoH-настройку %s: %s" % (path, exc)))
    if verbose:
        if removed:
            print(ok("  Firefox: DoH-исключения убраны (профилей: %d)" % removed))
        else:
            print(dim("  Firefox: наших настроек DoH нет"))
    return removed


def firefox_doh_configured(home: Path | None = None) -> bool | None:
    homes = [home] if home is not None else browser_target_homes()
    profiles: list[Path] = []
    for item in homes:
        profiles.extend(firefox_profiles(item))
    if not profiles:
        return None
    required = ("web.telegram.org", "kws2.web.telegram.org")
    for profile in profiles:
        try:
            text = (profile / "user.js").read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if FIREFOX_DOH_BEGIN in text and all(name in text for name in required):
            return True
    return False


def browser_doh_status() -> tuple[bool | None, str]:
    state = firefox_doh_configured()
    if state is True:
        return True, "Firefox DoH: Telegram-домены исключены"
    if state is False:
        return False, "Firefox DoH: не настроен — нажмите «Исправить Telegram»"
    return None, "Firefox DoH: профиль браузера не найден"


def firefox_pids() -> list[int]:
    result: list[int] = []
    proc = Path("/proc")
    if not proc.is_dir():
        return result
    try:
        entries = list(proc.iterdir())
    except OSError:
        return result
    for entry in entries:
        if not entry.name.isdigit():
            continue
        try:
            comm = (entry / "comm").read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            continue
        if comm != "firefox":
            continue
        try:
            stat_line = (entry / "stat").read_text(encoding="utf-8", errors="replace")
            state = stat_line.rsplit(")", 1)[1].strip().split()[0]
            if state == "Z":
                continue
        except (OSError, IndexError):
            pass
        result.append(int(entry.name))
    return sorted(result)


def firefox_running() -> bool:
    return bool(firefox_pids())


def stop_firefox(timeout: float = 8.0) -> bool:
    """Close Firefox so that the new DoH settings are read at next start."""
    pids = firefox_pids()
    if not pids:
        return True
    for pid in pids:
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not firefox_pids():
            return True
        time.sleep(0.2)
    for pid in firefox_pids():
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
    time.sleep(0.5)
    return not firefox_pids()


# --------------------------------------------------------------------------
# candidate list / CIDR processing
# --------------------------------------------------------------------------

def read_ip_list(path: Path) -> list[str]:
    if not path.is_file():
        return []
    out: list[str] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        value = line.strip()
        if value and not value.startswith("#") and is_ipv4(value):
            out.append(value)
    return out


def _sort_ipv4(ips) -> list[str]:
    return sorted(set(ips), key=lambda x: int(ipaddress.IPv4Address(x)))


def read_failed() -> set[str]:
    return set(read_ip_list(failed_path()))


def write_failed(ips) -> None:
    ordered = _sort_ipv4(ips)[:FAILED_MAX]
    path = failed_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y-%m-%d %H:%M")
    header = (
        "# Duckgram -- IP, у которых не открылся TCP :443 в прошлых сканах\n"
        "# updated %s | entries %d max %d\n\n" % (stamp, len(ordered), FAILED_MAX)
    )
    path.write_text(header + "\n".join(ordered) + ("\n" if ordered else ""),
                    encoding="utf-8")


def remove_failed(ip: str) -> None:
    values = read_failed()
    if ip not in values:
        return
    values.discard(ip)
    if values:
        write_failed(values)
    else:
        try:
            failed_path().unlink()
        except OSError:
            pass


def prepend_candidates(ips) -> int:
    path = candidates_path()
    if not path.is_file():
        return 0
    header: list[str] = []
    existing: list[str] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        value = line.strip()
        if is_ipv4(value):
            existing.append(value)
        elif value:
            header.append(line)
    seen = set(existing)
    added: list[str] = []
    for ip in ips:
        value = str(ip).strip()
        if is_ipv4(value) and value not in seen:
            seen.add(value)
            added.append(value)
    if not added:
        return 0
    path.write_text("\n".join(header + added + existing) + "\n", encoding="utf-8")
    return len(added)


def build_queue(file_ips: list[str], dns_ips: set[str]) -> list[str]:
    queue: list[str] = []
    for ip in file_ips:
        if ip not in dns_ips:
            queue.append(ip)
    for ip in file_ips:
        if ip in dns_ips:
            queue.append(ip)
    file_set = set(file_ips)
    for ip in sorted(dns_ips, key=lambda x: int(ipaddress.IPv4Address(x))):
        if ip not in file_set:
            queue.append(ip)
    seen: set[str] = set()
    out: list[str] = []
    for ip in queue:
        if ip not in seen:
            seen.add(ip)
            out.append(ip)
    return out


def sample_network(net: ipaddress.IPv4Network) -> set[str]:
    size = net.num_addresses
    offsets: set[int] = set()
    for off in SPECIAL_OFFSETS:
        if off < size:
            offsets.add(off)
    if size > 2:
        offsets.add(size - 2)
    step = max(1, size // 40)
    off = 0
    while off < size:
        if 0 < off < size - 1:
            offsets.add(off)
        off += step
    result = {str(net.network_address + off) for off in offsets if off < size}
    if not result:
        result.add(str(net.network_address))
    return result


def cidr_rows(text: str) -> list[str]:
    rows: list[str] = []
    seen: set[str] = set()
    for line in text.splitlines():
        value = line.strip()
        if not value or value.startswith("#") or "::" in value:
            continue
        match = CIDR_RE.match(value)
        if not match:
            continue
        prefix = int(match.group(2))
        if prefix < 8 or prefix > 32:
            continue
        if value not in seen:
            seen.add(value)
            rows.append(value)
    return rows


def expand_cidrs(rows: list[str]) -> set[str]:
    out: set[str] = set()
    for row in rows:
        try:
            net = ipaddress.IPv4Network(row, strict=False)
        except ValueError:
            continue
        out.update(sample_network(net))
    return out


def _cidr_source_note(source_id: str, url: str) -> str:
    notes = {
        "official": "https://core.telegram.org/resources/cidr.txt",
        "official-doh": "https://core.telegram.org/resources/cidr.txt (DoH + direct IP)",
        "fernvenue-gh": "mirror: github.com/fernvenue/telegram-cidr-list (daily)",
        "fernvenue-gl": "mirror: gitlab.com/fernvenue/telegram-cidr-list (daily)",
        "fernvenue-cdn": "mirror: cdn.jsdelivr.net/gh/fernvenue/telegram-cidr-list",
        "cloudranges-gh": "mirror: github.com/disposable/cloud-ip-ranges",
        "cloudranges-cdn": "mirror: cdn.jsdelivr.net/gh/disposable/cloud-ip-ranges",
        "snapshot": "local snapshot: lists/telegram-cidr-official.txt",
        "bundled": "bundled: lists/telegram-cidr-official.txt",
    }
    return notes.get(source_id, url)


def write_candidates(ips, source_id: str, source_url: str, block_count: int) -> Path:
    ordered = _sort_ipv4(ips)
    path = candidates_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y-%m-%d %H:%M")
    header = (
        "# Duckgram -- IPv4 candidates for scan\n"
        "# Source: %s\n"
        "# Refresh: duckgram-fix update\n"
        "# build %s | CIDR blocks: %d | unique IPv4: %d (seed + CIDR only)\n\n"
        % (_cidr_source_note(source_id, source_url), stamp, block_count, len(ordered))
    )
    path.write_text(header + "\n".join(ordered) + "\n", encoding="utf-8")
    return path


def rebuild_from_cidr_text(text: str, source_id: str, source_url: str,
                           snapshot: bool = True) -> tuple[Path, int, int]:
    rows = cidr_rows(text)
    if not rows:
        raise ConfigError("в источнике нет IPv4 CIDR-строк")
    ips = set(SEED_IPS)
    ips.update(expand_cidrs(rows))
    path = write_candidates(ips, source_id, source_url, len(rows))
    if snapshot:
        try:
            cidr_snapshot_path().write_text(
                text.replace("\r\n", "\n").strip() + "\n", encoding="utf-8")
        except OSError:
            pass
    try:
        failed_path().unlink()
    except OSError:
        pass
    return path, len(rows), len(ips)


# --------------------------------------------------------------------------
# network: DoH / fetch / TLS / scan
# --------------------------------------------------------------------------

def _http_get(url: str, timeout: float) -> bytes:
    req = urllib.request.Request(url, headers={
        "User-Agent": USER_AGENT,
        "Accept": "*/*",
    })
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        if resp.status < 200 or resp.status >= 300:
            raise urllib.error.HTTPError(url, resp.status, resp.reason, resp.headers, None)
        return resp.read(MAX_FETCH_BYTES)


def fetch_text(url: str, timeout: float = 8.0) -> str:
    data = _http_get(url, timeout)
    return data.decode("utf-8", errors="replace")


def doh_lookup(domain: str, base: str, timeout: float = 3.0) -> set[str]:
    sep = "&" if "?" in base else "?"
    url = base + sep + urllib.parse.urlencode({"name": domain, "type": "A"})
    req = urllib.request.Request(url, headers={
        "Accept": "application/dns-json",
        "User-Agent": USER_AGENT,
    })
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read(MAX_FETCH_BYTES).decode("utf-8", "replace"))
    except (OSError, ValueError, urllib.error.URLError):
        return set()
    if not isinstance(payload, dict) or payload.get("Status") != 0:
        return set()
    out: set[str] = set()
    answers = payload.get("Answer") or []
    if not isinstance(answers, list):
        return set()
    for answer in answers:
        if not isinstance(answer, dict):
            continue
        try:
            if int(answer.get("type", 0)) != 1:
                continue
        except (TypeError, ValueError):
            continue
        value = str(answer.get("data", "")).strip()
        if is_ipv4(value):
            out.add(value)
    return out


def _getaddrinfo(name: str) -> set[str]:
    try:
        infos = socket.getaddrinfo(name, None, socket.AF_INET, socket.SOCK_STREAM)
    except OSError:
        return set()
    return {item[4][0] for item in infos if is_ipv4(item[4][0])}


def resolve_system(name: str, timeout: float = 3.0) -> set[str]:
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(_getaddrinfo, name)
        try:
            return future.result(timeout=timeout)
        except (concurrent.futures.TimeoutError, OSError):
            return set()


def resolve_names(names: list[str], timeout: float = 4.0) -> set[str]:
    if not names:
        return set()
    out: set[str] = set()
    workers = min(16, len(names))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(_getaddrinfo, name): name for name in names}
        done, _ = concurrent.futures.wait(futures, timeout=timeout)
        for future in done:
            try:
                out.update(future.result() or set())
            except Exception:
                pass
        for future in futures:
            if future not in done:
                future.cancel()
    return out


def _dns_skip_name(data: bytes, offset: int) -> int:
    while offset < len(data):
        length = data[offset]
        if length == 0:
            return offset + 1
        if length & 0xC0 == 0xC0:
            return offset + 2
        offset += 1 + length
    raise ValueError("bad dns name")


def _dns_parse_a(data: bytes, txid: int) -> set[str]:
    if len(data) < 12:
        return set()
    rid, flags, qdcount, ancount, _, _ = struct.unpack(">HHHHHH", data[:12])
    if rid != txid or (flags & 0x000F) != 0:
        return set()
    offset = 12
    try:
        for _ in range(qdcount):
            offset = _dns_skip_name(data, offset) + 4
        out: set[str] = set()
        for _ in range(ancount):
            offset = _dns_skip_name(data, offset)
            if offset + 10 > len(data):
                break
            rtype, rclass, _ttl, rdlen = struct.unpack(">HHIH", data[offset:offset + 10])
            offset += 10
            rdata = data[offset:offset + rdlen]
            offset += rdlen
            if rtype == 1 and rclass == 1 and rdlen == 4:
                out.add(socket.inet_ntoa(rdata))
        return out
    except (IndexError, ValueError, struct.error):
        return set()


def dns_udp_query(name: str, server: str, timeout: float = 2.0) -> set[str]:
    """Minimal A-record query over UDP; does not use the libc resolver."""
    txid = random.randint(0, 0xFFFF)
    labels = [label for label in name.rstrip(".").split(".") if label]
    try:
        qname = b"".join(bytes([len(label)]) + label.encode("ascii") for label in labels) + b"\x00"
    except UnicodeEncodeError:
        return set()
    packet = struct.pack(">HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    packet += qname + struct.pack(">HH", 1, 1)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(timeout)
        sock.sendto(packet, (server, 53))
        data, _ = sock.recvfrom(4096)
        return _dns_parse_a(data, txid)
    except (OSError, ValueError, struct.error):
        return set()
    finally:
        sock.close()


def gather_dns(names: list[str], use_doh: bool = True) -> tuple[set[str], int, int, int]:
    """Returns (ips, names_resolved_by_system, names_resolved_by_udp, names_resolved_by_doh)."""
    dns: set[str] = set()
    system = resolve_names(names)
    dns.update(system)

    udp_names: set[str] = set()
    udp_tasks = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(24, max(2, len(names) * 2))) as pool:
        for name in names:
            for server in DNS_SERVERS:
                udp_tasks.append((name, pool.submit(dns_udp_query, name, server, 2.0)))
        done, _ = concurrent.futures.wait(
            [f for _, f in udp_tasks], timeout=max(3.0, 2.0 + len(names) * 0.05))
        for name, future in udp_tasks:
            if future not in done:
                future.cancel()
                continue
            try:
                got = future.result() or set()
            except Exception:
                got = set()
            if got:
                udp_names.add(name)
                dns.update(got)

    doh_names: set[str] = set()
    if use_doh:
        tasks = []
        workers = min(12, max(2, len(names) * len(DOH_PROVIDERS)))
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            for name in names:
                for _, base in DOH_PROVIDERS:
                    tasks.append((name, pool.submit(doh_lookup, name, base, 2.5)))
            done, _ = concurrent.futures.wait(
                [f for _, f in tasks], timeout=max(4.0, 3.0 + len(names) * 0.15))
            for name, future in tasks:
                if future not in done:
                    future.cancel()
                    continue
                try:
                    got = future.result() or set()
                except Exception:
                    got = set()
                if got:
                    doh_names.add(name)
                    dns.update(got)
    return dns, len(system), len(udp_names), len(doh_names)


def fetch_via_doh(url: str, timeout: float = 8.0) -> str:
    """Fetch an HTTPS URL by resolving its host through DoH (bypasses bad DNS)."""
    parsed = urllib.parse.urlsplit(url)
    host = parsed.hostname
    if not host:
        return ""
    port = parsed.port or 443
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    lookup_names = [host]
    if host != "telegram.org":
        lookup_names.append("telegram.org")
    ips: set[str] = set()
    for name in lookup_names:
        for _, base in DOH_PROVIDERS:
            ips.update(doh_lookup(name, base, 2.5))
        if ips:
            break
    if not ips:
        return ""
    context = _ssl_context(False)
    for ip in list(ips)[:6]:
        raw = None
        tls = None
        try:
            raw = socket.create_connection((ip, port), timeout=timeout)
            raw.settimeout(timeout)
            tls = context.wrap_socket(raw, server_hostname=host)
            request = (
                "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\n"
                "Accept: */*\r\nConnection: close\r\n\r\n" % (path, host, USER_AGENT)
            )
            tls.sendall(request.encode("ascii"))
            response = http.client.HTTPResponse(tls, method="GET")
            response.begin()
            if not (200 <= response.status < 300):
                return ""
            body = response.read(MAX_FETCH_BYTES)
            return body.decode("utf-8", errors="replace")
        except (OSError, ssl.SSLError, http.client.HTTPException):
            continue
        finally:
            for sock in (tls, raw):
                try:
                    if sock is not None:
                        sock.close()
                except OSError:
                    pass
    return ""


_SSL_CTX: dict[bool, ssl.SSLContext] = {}


def _ssl_context(insecure: bool) -> ssl.SSLContext:
    ctx = _SSL_CTX.get(insecure)
    if ctx is not None:
        return ctx
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    _SSL_CTX[insecure] = ctx
    return ctx


def tls_probe(ip: str, host: str, tcp_timeout_ms: int, tls_timeout_ms: int,
              insecure: bool = False) -> tuple[bool, str]:
    raw = None
    tls = None
    try:
        raw = socket.create_connection((ip, 443), timeout=tcp_timeout_ms / 1000.0)
        raw.settimeout(tls_timeout_ms / 1000.0)
        tls = _ssl_context(insecure).wrap_socket(raw, server_hostname=host)
        return True, "ok"
    except socket.timeout:
        return False, "tcp_timeout"
    except ssl.SSLCertVerificationError as exc:
        verify = getattr(exc, "verify_message", "") or str(exc)
        return False, "tls_cert:%s" % verify.replace("|", "_")[:120]
    except ssl.SSLError as exc:
        return False, "tls_%s" % (exc.reason or "error")
    except ConnectionRefusedError:
        return False, "tcp_refused"
    except ConnectionResetError:
        return False, "tcp_reset"
    except OSError as exc:
        code = getattr(exc, "errno", None)
        return False, "tcp_errno_%s" % code if code else "tcp_error"
    finally:
        for sock in (tls, raw):
            try:
                if sock is not None:
                    sock.close()
            except OSError:
                pass


def http_probe(ip: str, host: str, path: str = "/k/", timeout: float = 8.0,
               insecure: bool = False) -> tuple[bool, str, int]:
    """Fetch one real page through a pinned IP and verify its content."""
    raw = None
    tls = None
    try:
        raw = socket.create_connection((ip, 443), timeout=timeout)
        raw.settimeout(timeout)
        tls = _ssl_context(insecure).wrap_socket(raw, server_hostname=host)
        request = (
            "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\n"
            "Accept: text/html,application/xhtml+xml\r\nConnection: close\r\n\r\n"
            % (path, host, USER_AGENT)
        )
        tls.sendall(request.encode("ascii"))
        response = http.client.HTTPResponse(tls, method="GET")
        response.begin()
        body = response.read(MAX_FETCH_BYTES)
        text = body.decode("utf-8", errors="replace")
        looks_right = ("Telegram Web" in text or "index-" in text
                       or "tgme" in text or "web.telegram.org" in text)
        good = 200 <= response.status < 300 and looks_right and len(body) > 1000
        return good, "http_%d" % response.status, len(body)
    except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
        return False, type(exc).__name__, 0
    finally:
        for sock in (tls, raw):
            try:
                if sock is not None:
                    sock.close()
            except OSError:
                pass


def telegram_page_probe(ip: str, timeout: float = 8.0,
                        insecure: bool = False) -> tuple[bool, str, int]:
    return http_probe(ip, "web.telegram.org", "/k/", timeout, insecure)


def probe_ip(ip: str, tcp_timeout_ms: int, insecure: bool = False,
             check_web: bool = True) -> tuple[bool, str]:
    for host in TLS_HOSTS:
        good, reason = tls_probe(ip, host, tcp_timeout_ms, 8000, insecure)
        if not good:
            return False, "%s (%s)" % (reason, host)
    if check_web:
        good, reason, _ = telegram_page_probe(
            ip, timeout=max(6.0, tcp_timeout_ms / 1000.0 + 4.0), insecure=insecure)
        if not good:
            return False, "web_page_%s" % reason
    return True, "ok"


def check_hosts_tls(ip: str, insecure: bool = False) -> dict[str, tuple[bool, str]]:
    result: dict[str, tuple[bool, str]] = {}
    for host in TLS_HOSTS:
        result[host] = tls_probe(ip, host, 3000, 8000, insecure)
    return result


def scan_candidates(ips: list[str], parallel: int = 28, tcp_timeout_ms: int = 0,
                    insecure: bool = False, progress: bool = True,
                    check_web: bool = True) -> tuple[str | None, list[str]]:
    total = len(ips)
    if total == 0:
        return None, []
    if tcp_timeout_ms <= 0:
        if total > 400:
            tcp_timeout_ms = 1700
        elif total > 250:
            tcp_timeout_ms = 2000
        elif total > 120:
            tcp_timeout_ms = 2400
        else:
            tcp_timeout_ms = 3000
    parallel = max(1, min(32, parallel))
    done = 0
    found: str | None = None
    failed: list[str] = []
    last_report = 0.0
    tty = sys.stdout.isatty() and progress
    started = time.monotonic()

    def probe(ip: str) -> tuple[bool, str]:
        return probe_ip(ip, tcp_timeout_ms, insecure, check_web=check_web)

    pool = concurrent.futures.ThreadPoolExecutor(max_workers=parallel)
    try:
        futures = {pool.submit(probe, ip): ip for ip in ips}
        for future in concurrent.futures.as_completed(futures):
            ip = futures[future]
            done += 1
            try:
                good, reason = future.result()
            except Exception:
                good, reason = False, "probe_error"
            if good:
                found = ip
                break
            failed.append(ip)
            now = time.monotonic()
            if progress and (tty or done == total or now - last_report >= 2.0):
                last_report = now
                label = "  TCP :443 ... [%d/%d] %-15s" % (done, total, ip)
                if tty:
                    sys.stdout.write("\r" + label[:78].ljust(79))
                    sys.stdout.flush()
                else:
                    print(label)
                if reason.startswith("tls_cert"):
                    if tty:
                        sys.stdout.write("\n")
                    print("    %s: порт открыт, но TLS не прошёл (%s)" % (ip, reason), flush=True)
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
        if progress and tty:
            sys.stdout.write("\r" + " " * 79 + "\r")
            sys.stdout.flush()
    if progress:
        elapsed = time.monotonic() - started
        if found:
            print(ok("  открыт: %s (%.1f с, проверено %d из %d)" % (found, elapsed, done, total)))
        else:
            print(err("  ни один IP не ответил на TCP 443 (проверено %d, %.1f с)" % (done, elapsed)))
    return found, failed


# --------------------------------------------------------------------------
# high-level actions
# --------------------------------------------------------------------------

def action_status() -> int:
    ensure_data_layout()
    domains = load_domains()
    ip = read_cfg()
    active = hosts_has_fix(domains)
    candidates = read_ip_list(candidates_path())
    failed = read_failed()
    print("  Состояние")
    print("    Fix .................. %s" % (ok("вкл") if active else warn("выкл")))
    print("    IP ................... %s" % (ip or dim("не задан")))
    print("    hosts ................ %s" % hosts_path())
    print("    кандидатов ........... %d" % len(candidates))
    print("    в кэше неудач ........ %d" % len(failed))
    browser_ok, browser_text = browser_doh_status()
    print("    Firefox DoH .......... %s" % (
        ok("настроен") if browser_ok is True
        else warn("не настроен") if browser_ok is False
        else dim("профиль не найден")))
    print(dim("    " + browser_text))
    print("    данные ............... %s" % data_dir())
    if not active and ip:
        print(dim("    подсказка: sudo %s enable" % APP))
    elif not ip:
        print(dim("    подсказка: sudo %s auto" % APP))
    return 0


def action_show() -> int:
    path = hosts_path()
    if not path.is_file():
        print(err("  файл hosts не найден: %s" % path))
        return 1
    rows = [ln for ln in read_hosts_lines(path)
            if "telegram" in ln.lower()]
    if not rows:
        print(dim("  записей про Telegram в hosts нет"))
        return 0
    for row in rows:
        print("   " + row)
    return 0


def action_enable(ip_arg: str | None) -> int:
    ensure_data_layout()
    if not is_root():
        print(err("  нужны права root: sudo %s enable" % APP), file=sys.stderr)
        return 4
    domains = load_domains()
    ip = ip_arg.strip() if ip_arg else read_cfg()
    if not ip or not is_ipv4(ip):
        print(err("  нет рабочего IP в duckgram-ip.cfg -- сначала выполните: sudo %s auto" % APP),
              file=sys.stderr)
        return 2
    try:
        apply_hosts(ip, domains)
    except HostsError as exc:
        print(err("  не удалось записать hosts: %s" % exc), file=sys.stderr)
        return 3
    flush_dns()
    print(ok("  hosts обновлён: %s -> Telegram-домены" % ip))
    print(dim("  резервная копия: %s" % backup_path()))
    configure_firefox_doh()
    if firefox_running():
        print(warn("  Firefox уже запущен — перезапустите его, чтобы применить DoH-настройки."))
    print(dim("  откройте https://web.telegram.org/k/"))
    return 0


def action_disable() -> int:
    ensure_data_layout()
    if not is_root():
        print(err("  нужны права root: sudo %s disable" % APP), file=sys.stderr)
        return 4
    domains = load_domains()
    if not hosts_has_fix(domains):
        print(dim("  в hosts нет строк Duckgram -- нечего выключать"))
        remove_firefox_doh()
        return 0
    try:
        removed = remove_hosts(domains)
    except HostsError as exc:
        print(err("  не удалось изменить hosts: %s" % exc), file=sys.stderr)
        return 3
    flush_dns()
    print(ok("  удалено строк: %d" % removed))
    remove_firefox_doh()
    if firefox_running():
        print(warn("  Firefox уже запущен — перезапустите его, чтобы вернуть обычный DoH."))
    left = 0
    try:
        left = our_lines_left(read_hosts_lines(), domains)
    except HostsError:
        pass
    if left:
        print(warn("  осталось строк с маркером/доменами: %d (проверьте hosts вручную)" % left))
    else:
        print(ok("  hosts очищен, DNS-кэш сброшен"))
    return 0


def _print_scan_header(parallel: int) -> None:
    print(info("  Поиск рабочего IP для web.telegram.org"))
    print(dim("  DNS (системный + внешний UDP + DoH) -> TCP :443 -> TLS -> страница /k/"))
    print(dim("  параллельно: %d" % parallel))


def _collect_scan_queue(use_doh: bool) -> tuple[list[str], set[str], int, int, int]:
    extras = ["web.telegram.org", "pluto.web.telegram.org", "kws2.web.telegram.org",
              "zws2.web.telegram.org", "venus.web.telegram.org"]
    try:
        for domain in load_domains():
            if domain not in extras:
                extras.append(domain)
    except ConfigError:
        pass
    print("  DNS: опрашиваю %d имён..." % len(extras), flush=True)
    dns_ips, system_count, udp_count, doh_count = gather_dns(extras, use_doh=use_doh)
    print(dim("    системный DNS: адресов %d, внешний UDP: имён %d, DoH: имён %d, всего адресов: %d"
              % (system_count, udp_count, doh_count, len(dns_ips))))
    file_ips = read_ip_list(candidates_path())
    queue = build_queue(file_ips, dns_ips)
    failed = read_failed()
    skipped = 0
    if failed and queue:
        before = len(queue)
        queue = [ip for ip in queue if ip not in failed]
        skipped = before - len(queue)
        if skipped:
            print(dim("    пропуск по кэшу неудач: %d IP" % skipped))
        if not queue:
            print(warn("    кэш неудач исключил всю очередь -- сбрасываю его"))
            try:
                failed_path().unlink()
            except OSError:
                pass
            queue = build_queue(file_ips, dns_ips)
            skipped = 0
    return queue, dns_ips, len(file_ips), skipped, len(failed)


def action_scan(parallel: int, insecure: bool, use_doh: bool, quiet: bool = False) -> int:
    ensure_data_layout()
    _print_scan_header(parallel)
    queue, dns_ips, file_count, skipped, _ = _collect_scan_queue(use_doh)
    print("  очередь: %d IP (из файла %d)" % (len(queue), file_count))
    if not queue:
        print(err("  список кандидатов пуст -- выполните: %s update" % APP), file=sys.stderr)
        return 1
    found, failed = scan_candidates(queue, parallel=parallel,
                                    insecure=insecure, progress=not quiet)
    if not found:
        if failed:
            write_failed(read_failed() | set(failed))
        print(err("  подходящий адрес не найден"), file=sys.stderr)
        print(dim("  попробуйте: %s update, другую сеть или VPN" % APP), file=sys.stderr)
        return 1
    write_cfg(found)
    remove_failed(found)
    dns_sorted = sorted(dns_ips, key=lambda x: int(ipaddress.IPv4Address(x)))
    added = prepend_candidates([found] + dns_sorted)
    print(ok("  TLS OK для %s" % ", ".join(TLS_HOSTS)))
    print(ok("  страница /k/ отвечает и содержит Telegram Web"))
    print(ok("  рабочий IP: %s" % found))
    print("  записан в %s" % cfg_path())
    if added:
        print(dim("  в список кандидатов добавлено: %d" % added))
    return 0


def _load_cidr_text(url_override: str | None) -> tuple[str, str, str]:
    attempts: list[tuple[str, str]] = []
    if url_override:
        attempts.append(("custom", url_override))
    else:
        attempts.append(CIDR_SOURCES[0])
        attempts.append(("official-doh", CIDR_SOURCES[0][1]))
        attempts.extend(CIDR_SOURCES[1:])
    attempts.append(("snapshot", str(cidr_snapshot_path())))
    attempts.append(("bundled", str(lists_dir() / "telegram-cidr-official.txt")))

    seen: set[tuple[str, str]] = set()
    for source_id, source in attempts:
        if (source_id, source) in seen:
            continue
        seen.add((source_id, source))
        local = source_id in ("snapshot", "bundled")
        if local:
            path = Path(source)
            if not path.is_file():
                continue
            print(dim("  [update] локальный источник: %s" % path))
            text = path.read_text(encoding="utf-8", errors="replace")
        else:
            print(dim("  [update] источник: %s" % source))
            text = ""
            if source_id == "official-doh":
                text = fetch_via_doh(source)
            else:
                try:
                    text = fetch_text(source)
                except (OSError, urllib.error.URLError):
                    text = ""
        if text and cidr_rows(text):
            return text, source_id, source
        print(dim("    пропуск: нет IPv4 CIDR или таймаут"))
    raise ConfigError("не удалось получить cidr.txt (сайт, зеркала, локальная копия)")


def action_update(url_override: str | None = None) -> int:
    ensure_data_layout()
    print(info("  Обновление списка IP-кандидатов"))
    try:
        text, source_id, source_url = _load_cidr_text(url_override)
        path, blocks, count = rebuild_from_cidr_text(
            text, source_id, source_url, snapshot=source_id not in ("snapshot", "bundled"))
    except ConfigError as exc:
        print(err("  %s" % exc), file=sys.stderr)
        return 1
    print(ok("  источник: %s" % _cidr_source_note(source_id, source_url)))
    print(ok("  CIDR-блоков: %d, IP записано: %d" % (blocks, count)))
    print("  файл: %s" % path)
    print(dim("  кэш неудач сброшен"))
    return 0


def action_verify() -> int:
    ensure_data_layout()
    ip = read_cfg()
    good, problems = verify_hosts(ip)
    browser_ok, browser_text = browser_doh_status()
    if good:
        print(ok("  hosts в порядке: маркер и строки для всех доменов на месте"))
    else:
        print(err("  проверка hosts не прошла:"))
        for problem in problems:
            print("    - %s" % problem)
    print("  %s" % browser_text)
    if browser_ok is False:
        print(warn("  Firefox может игнорировать hosts через DoH — "
                   "выполните enable/auto или нажмите «Исправить Telegram»."))
    return 0 if good and browser_ok is not False else 1


def action_browser() -> int:
    """Configure only the Firefox DoH exclusions (no root needed)."""
    ensure_data_layout()
    result = configure_firefox_doh()
    if firefox_running():
        print(warn("  Firefox уже запущен — перезапустите его, чтобы применить настройки."))
    return 0 if result.get("found") and result.get("ok") else 1


def action_auto(parallel: int, insecure: bool, use_doh: bool) -> int:
    ensure_data_layout()
    if not is_root():
        print(warn("  без root можно только найти IP; запись в hosts требует sudo"))
        rc = action_scan(parallel, insecure, use_doh)
        if rc == 0:
            print(dim("  дальше: sudo %s enable" % APP))
        return rc
    print(info("  Авто-настройка Duckgram"))
    candidates = read_ip_list(candidates_path())
    updated = False
    if not candidates:
        print("  список пуст -- обновляю")
        if action_update() != 0:
            print(warn("  не удалось обновить список, попробую только DNS"))
        else:
            updated = True
    rc = action_scan(parallel, insecure, use_doh)
    if rc != 0 and not updated:
        print(warn("  IP не найден -- обновляю список и повторяю один раз"))
        if action_update() == 0:
            rc = action_scan(parallel, insecure, use_doh)
    if rc != 0:
        print(err("  IP не найден: сеть/VPN/фаервол блокируют DC Telegram"), file=sys.stderr)
        return 1
    ip = read_cfg()
    if not ip:
        print(err("  не удалось прочитать duckgram-ip.cfg"), file=sys.stderr)
        return 2
    print("  записываю hosts...")
    try:
        apply_hosts(ip)
    except HostsError as exc:
        print(err("  не удалось записать hosts: %s" % exc), file=sys.stderr)
        return 3
    flush_dns()
    print(ok("  hosts обновлён, DNS сброшен"))
    good, problems = verify_hosts(ip)
    if not good:
        print(err("  проверка hosts не прошла:"))
        for problem in problems:
            print("    - %s" % problem)
        return 3
    print(ok("  проверка hosts пройдена"))
    print("  финальная проверка TLS...")
    checks = check_hosts_tls(ip, insecure)
    failures = [(host, reason) for host, (okay, reason) in checks.items() if not okay]
    for host, (okay, reason) in checks.items():
        print("    %s %-28s %s" % (ok("OK  ") if okay else err("FAIL"), host,
                                   dim("" if okay else reason)))
    if failures:
        print(err("  финальная проверка не прошла"), file=sys.stderr)
        return 1
    page_ok, page_reason, page_size = telegram_page_probe(ip, insecure=insecure)
    print("    %s страница /k/ (%s, %d байт)" % (
        ok("OK  ") if page_ok else err("FAIL"), page_reason, page_size))
    if not page_ok:
        print(err("  финальная проверка страницы не прошла"), file=sys.stderr)
        return 1
    configure_firefox_doh()
    if firefox_running():
        print(warn("  Firefox уже запущен — перезапустите его, чтобы применить DoH-настройки."))
    print()
    print(ok("  АВТО-НАСТРОЙКА ЗАВЕРШЕНА"))
    print("  откройте https://web.telegram.org/k/")
    print(dim("  hosts сохранится до перезагрузки и после неё, пока не выполнить disable"))
    return 0


# --------------------------------------------------------------------------
# menu
# --------------------------------------------------------------------------

def _menu_state() -> str:
    try:
        domains = load_domains()
        active = hosts_has_fix(domains)
    except ConfigError:
        active = False
    ip = read_cfg()
    try:
        count = len(read_ip_list(candidates_path()))
    except OSError:
        count = 0
    return "fix: %s | IP: %s | кандидатов: %d" % (
        ok("вкл") if active else warn("выкл"), ip or dim("не задан"), count)


def action_menu() -> int:
    ensure_data_layout()
    while True:
        print()
        print(c("96", "  Duckgram fix") + dim("  — web.telegram.org через /etc/hosts"))
        print("  " + _menu_state())
        print()
        print("    [1] Включить        — записать fix в hosts")
        print("    [2] Выключить       — убрать наши строки из hosts")
        print("    [3] Состояние       — статус и строки hosts")
        print("    [4] Поиск IP        — DNS + TCP :443 + TLS")
        print("    [5] Обновить список — CIDR с Telegram и зеркал")
        print("    [6] Авто-настройка  — всё сам")
        print("    [7] DoH Firefox     — исключить Telegram из Secure DNS")
        print("    [0] Выход")
        try:
            choice = input("  Выбор: ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return 0
        if not choice:
            continue
        if choice == "0":
            print("  Пока.")
            return 0
        if choice == "1":
            action_enable(None)
        elif choice == "2":
            action_disable()
        elif choice == "3":
            action_status()
            action_show()
        elif choice == "4":
            action_scan(28, False, True)
        elif choice == "5":
            action_update()
        elif choice == "6":
            action_auto(28, False, True)
        elif choice == "7":
            action_browser()
        else:
            print(warn("  неизвестный пункт"))


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=APP,
        description="Duckgram fix: доступ к web.telegram.org через /etc/hosts "
                    "(Linux-порт).",
        epilog="Для записи в /etc/hosts нужен root: sudo %s <команда>" % APP,
    )
    parser.add_argument("--version", action="version", version=APP + " 1.1.0")
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("menu", help="интерактивное меню (по умолчанию)")
    sub.add_parser("status", help="показать состояние")

    show = sub.add_parser("show", help="показать строки Telegram в hosts")

    scan = sub.add_parser("scan", help="найти рабочий IP (без записи в hosts)")
    scan.add_argument("--parallel", type=int, default=28, help="проверок параллельно (1-32)")
    scan.add_argument("--insecure-tls", action="store_true",
                      help="не проверять сертификат (не рекомендуется)")
    scan.add_argument("--no-doh", action="store_true", help="не использовать DNS over HTTPS")

    update = sub.add_parser("update", help="обновить список IP-кандидатов")
    update.add_argument("--url", default=None, help="свой URL с CIDR-списком")

    enable = sub.add_parser("enable", aliases=["enable-silent"],
                            help="записать fix в hosts (root)")
    enable.add_argument("--ip", default=None, help="IP вручную вместо duckgram-ip.cfg")

    sub.add_parser("disable", aliases=["disable-silent"],
                   help="убрать fix из hosts (root)")
    sub.add_parser("verify", help="проверить активные строки hosts и DoH")
    sub.add_parser("browser", help="настроить исключения DoH в Firefox")
    sub.add_parser("auto", help="полный цикл: список + поиск + hosts + DoH + проверка (root)")

    return parser


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    argv = list(sys.argv[1:] if argv is None else argv)
    parser = build_parser()
    args = parser.parse_args(argv)

    # default: menu on a terminal, help otherwise
    if not args.command:
        if sys.stdin.isatty() and sys.stdout.isatty():
            return action_menu()
        parser.print_help()
        return 0

    try:
        if args.command in ("menu",):
            return action_menu()
        if args.command == "status":
            return action_status()
        if args.command == "show":
            return action_show()
        if args.command == "scan":
            parallel = max(1, min(32, args.parallel))
            return action_scan(parallel, args.insecure_tls, not args.no_doh)
        if args.command == "update":
            return action_update(args.url)
        if args.command in ("enable", "enable-silent"):
            return action_enable(args.ip)
        if args.command in ("disable", "disable-silent"):
            return action_disable()
        if args.command == "verify":
            return action_verify()
        if args.command == "browser":
            return action_browser()
        if args.command == "auto":
            return action_auto(28, False, True)
        parser.print_help()
        return 1
    except ConfigError as exc:
        print(err("  %s" % exc), file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print()
        return 130
    except HostsError as exc:
        print(err("  %s" % exc), file=sys.stderr)
        return 3
    except OSError as exc:
        print(err("  ошибка ввода-вывода: %s" % exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
