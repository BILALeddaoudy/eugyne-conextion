#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Eugyne-Conextion 1.0.0 — authorized reconnaissance and asset-intelligence tool.

For use ONLY against assets you own or are explicitly authorized to assess.
Default-deny scope enforcement, passive discovery before active discovery,
polite request pacing, no exploitation, no credential attacks, no root needed.
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import csv
import email.utils
import hashlib
import ipaddress
import json
import os
import random
import re
import shutil
import signal
import socket
import sqlite3
import ssl
import sys
import tempfile
import threading
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import urljoin, urlsplit

try:
    import requests
    import dns.exception
    import dns.resolver
    import dns.reversename
    from bs4 import BeautifulSoup
    from cryptography import x509
    import pyfiglet
    from rich import box
    from rich.console import Console, Group
    from rich.live import Live
    from rich.panel import Panel
    from rich.prompt import Confirm, Prompt
    from rich.table import Table
    from rich.text import Text
except ImportError as _exc:  # pragma: no cover
    sys.stderr.write(
        f"Missing dependency: {_exc}\n"
        "Install with: pip3 install --break-system-packages rich requests "
        "beautifulsoup4 dnspython cryptography pyfiglet\n"
    )
    sys.exit(1)

APP_NAME = "Eugyne-Conextion"
APP_SLUG = "eugyne-conextion"
VERSION = "1.0.5"
SECURITY_HEADERS = (
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
)
ALL_STAGES = ("discovery", "dns", "ip", "http", "fingerprint", "tls")
RESPONSIBLE_USE = (
    "Use only on assets you own or are explicitly authorized to test. "
    "Scope is default-deny: targets must be allowlisted."
)

# Pre-rendered from an attached poster: bird silhouette, converted to plain
# ASCII at build time. Colourised at runtime; no image file needed.
ANIME_ART = r"""
                                                                       .'
      .   'i.                                                           ":   .
     '+1l '[!;"                                                        l",,  +I
 '-!'^'>{}i`.'>l,''                                                    ;i."^^!'
 .^l!>` ;I]]~i" ':",'".                                                :_^.I~i'
  .`,~}]<;i>++>    .`":",^' .^.                                      `<(f}/)YQ}-'
 i_I,:^i}~"^I!i>;    .`;><+<,,l.                                   ,1/YjjZQzLj]tf
 ^i]+_>:,l;: ':I>i!II,!!;>!_i^:,^.                                .}?1|1-+?[/j/rCx'
."+_:,Ill>I^.'":I;^ '`^`^''`",l".'",,.                            <-:1/|-_><ffrr__,
."I{-><{}_-??|?~~i___]~;!~~?<il_,"!-(-!.                         Irzf|/?tr|](f/-<]].
 I-!!i;i_ill+>i>i>~>~+i<<?{?}1[1}}~t~[t?   .'`"!I`.             '?fc/[))11)nzj{|}_?;
 ^;I~I]}~>]I>>+-!<i!>>l___<>;lI!!+-?i//(}>inJ0mOLdC{:          .]rzn([|1]{_/cXLOQz1}
  `II>?}[-<<?-[)l!<?--_~?-~>~l!>?I!+]}rxYp0OO0QCCOnYcnI        !(n)}|(1||(t/|(1]}r(I
  "li--]}1|{1]_?+_>!!_>+~1-i><><~<>!!-juuncmpJZLYx~1]1I       ^~(nXx/1_|)1(||1+??v0i
    ';ii+?t/]r)?_><llI!li>_}~<_~+~++I+?+_[r-_1?<^`,l  `:"    !Yc]1f{[funzcuxXQOQCzY<
      ."::!:`^I-~~-+!I!>_<!ilI!!<!;!<<[/nOt. l     ^; '])^`>(unx{(r){ftnxncr/1rvvv-
            .;i!<{{}]~><ll;iI:"-)[~_-])(}?~``   ,`  .  `i{frt(?![){]][~!I~((++]1z!
            .`'^>>l?1_<~{)|)[)tt/rvnvjrzvnJrUX-:ll     :|jncnf/1rnjrrxuuuvULdXxx|
                   I}nnxrvjrcuzrfYvzcvuJw0mQ0mv1!    ..:><(xjxxjjzxvrxvvvXvvv0p;
                    `!/XcxUJYXzXUzuzujuLmc/jj!.     '>I_>I>;;,?XUzYUYUcuXXYcxC]
                      '++/JYJYJwZQwkOzLccn<',;],.  I_!l>II;``^i{{+UUcXULCQmZU?
                         ';tcOm0CJLqLJQUxx~.,xz<'~1I!`` '    . ^{[ncccvZUj}I`
                            ^}}fcxx/|/+l< .,/r|}(1~'."  `     ` -Cnzjx()Lxn^
                               I<<~[-!^"  ^/zcc/!^        "I.`;.!-rx[(]`_!,.
                                   ":i,^"?uUc-"'  "!!.    ,I>`'"](vz];".
                                    ijxzXJQ/;:,""^>][/~^"  '^"" ."``
                                  <}nUYcXcXJJCYur/1]-/UQz]>[{(/]+!.'
                               `_zXkkkpmkwbQcdkhMhWam|<uwpOLZmdwmp:
                            '-?Uzi'"l![Ypbpu(>>~[cUUY/ "uQq0ZOOd0{.
                         .Ii1Qi'       `}mQmqJCn,.'.`'''nmcXJX/{u]
   ?f/~                 ']<^}U_         ,1c0qZCzu^.   "_Y)tQ0dYtnct^
                        l{](,''           ,-rCx+`  l``uj:)0YX{xx<-;
                                           '-rU1 ,t}`,)[;tLji l?.
                                            .;?r}rc.l>',YCht.iI
                                          ^t- <J[l,^^>rfwor^ `.
  l](fx[}?}t11x,)|]-j)][]|11`            'jz^l+~..^;}nJdb1"  ..
  ;-?_/?}+!<]_)^?}-~/+i-}(_+             ~0~Il.'}I^(uuJUO{"   .
                                         -QJ~:l>"+?(x(rCu{;   .
  l[i>[]?}!!]I1?+][<                    `0C~!>;+j[+tt|vu-   .
  IIlI:^;,;^`^lI`:^;I!,";II,"l:l;;!:    :c)(^.1LI:v}?rzI  '. '^
  t{]fr//1(]}{jr|(()j1|ru/j}[j1/x};^    :Jx}?/v}'<j/fuUl.". 'l`
  ]j)1}{]?]/)1+}-//(]?f(()|-+t([)|.     trUnLti"[?1tuc|, '' '<^
  _{t(-?({!1[~t{+-1f|/1?-)?t)++~:?:     fUCU~'-|1czCC)..'. ._}.
  ]1/||j}?j~}[|)-}/|}}][})t|)>^";       ]Cz~,{)~tzvYz}'''  '(}
  [tfj}[/_|1t(]?{(|nj~))?|1[|-f()?      ta_!u)fuYOwt,..    iri
  ?)([}+{>1)+1{~[{?(f{()~[}}(?>-[t.     :z{I[!(/1JC+  ..   ~{'
                                       ')t^<_}1(n(>, ..   ,>:
                                     ']c/i I{_1i()~,...  ^^.
                                    ./|)f)I"^i+}>+_' .   '
                                    +/],:+|; <~^.Ii. .
                                  I)!'`I_!I` `.      `'.
                                 ^]>.`~;^`,^       .;; '
                                 _t<. I^^'.`'      .!'
                               !~:>l:"^"'`         .^
                              +x: .'I,..          '
                             <]I. .I;' ..
                           ^;I:"^""`
                          '!~. I`^.
                         .^". .  .
                         :'

                        `
"""

FALLBACK_ART = r"""
        .-~~~~~~~-.
     .-~  E U G Y N E  ~-.
   .'   ~  C O N E X T I O N  ~   '.
   |      /\      /\      /\        |
   |     /  \    /  \    /  \       |
   '.   /____\__/____\__/____\    .'
     '-.______________________.-'
"""


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------
def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


HOST_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def normalize_host(value: str) -> str:
    """Return a lowercase hostname or IP literal, or raise ValueError."""
    raw = (value or "").strip()
    if not raw:
        raise ValueError("empty host")
    if "://" in raw:
        host = urlsplit(raw).hostname or ""
    else:
        host = raw.split("/", 1)[0]
        if host.startswith("["):
            host = host[1:].split("]", 1)[0]
        elif host.count(":") == 1:
            host = host.split(":", 1)[0]
    host = host.strip().rstrip(".").lower()
    if not host:
        raise ValueError(f"invalid host: {value!r}")
    if is_ip(host):
        return str(ipaddress.ip_address(host))
    if len(host) > 253 or not HOST_RE.match(host):
        raise ValueError(f"invalid host: {value!r}")
    return host


def parse_retry_after(value: Optional[str], default: float = 30.0, cap: float = 120.0) -> float:
    """Parse a Retry-After header (seconds or HTTP-date) into a capped delay."""
    if not value:
        return default
    value = value.strip()
    try:
        seconds = float(value)
    except ValueError:
        try:
            when = email.utils.parsedate_to_datetime(value)
            seconds = (when - datetime.now(timezone.utc)).total_seconds()
        except (TypeError, ValueError, IndexError):
            return default
    return max(0.0, min(cap, seconds))


class ScanInterrupted(Exception):
    """Raised inside workers when the user requests a stop."""


class ScopeViolation(Exception):
    """Raised when an action targets something outside the allowlist."""


# ---------------------------------------------------------------------------
# Application paths and settings
# ---------------------------------------------------------------------------
class AppPaths:
    """Resolves storage locations. EUGYNE_HOME overrides them (used by self-test)."""

    def __init__(self) -> None:
        override = os.environ.get("EUGYNE_HOME")
        if override:
            base = Path(override)
            self.config_dir = base / "config"
            self.data_dir = base / "data"
            self.report_dir = base / "reports"
        else:
            self.config_dir = Path.home() / ".config" / APP_SLUG
            self.data_dir = Path.home() / ".local" / "share" / APP_SLUG
            self.report_dir = Path.home() / "Desktop" / "Eugyne-Conextion"
        self.config_file = self.config_dir / "config.json"
        self.scope_file = self.config_dir / "scope.json"
        self.db_file = self.data_dir / "eugyne.sqlite3"

    def ensure(self) -> None:
        for directory in (self.config_dir, self.data_dir):
            directory.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(directory, 0o700)
            except OSError:
                pass
        self.report_dir.mkdir(parents=True, exist_ok=True)


WORDLIST_DEFAULT = [
    "www", "mail", "webmail", "ftp", "api", "dev", "staging", "test", "admin",
    "portal", "vpn", "blog", "shop", "app", "static", "cdn", "assets", "beta",
    "m", "docs", "status", "support", "login", "auth", "sso", "git", "gitlab",
    "ci", "monitor", "grafana", "metrics", "db", "mx", "ns1", "ns2", "smtp",
    "imap", "autodiscover", "old", "new", "internal", "intranet", "backup",
    "files", "upload", "media", "img", "forum", "help", "store", "cloud",
    "remote", "proxy", "gateway", "api2", "v1", "v2", "sandbox", "qa",
    "uat", "preprod", "service", "services", "web", "secure", "partners",
]


class Settings:
    """User-tunable runtime settings, persisted to config.json."""

    FIELDS = {
        "delay": (2.0, 0.5, 30.0),
        "delay_max": (2.0, 0.5, 30.0),
        "concurrency": (2, 1, 5),
        "timeout": (12.0, 3.0, 60.0),
        "max_wordlist": (50, 1, 500),
        "max_hosts": (200, 1, 2000),
        "max_redirects": (5, 0, 10),
        "http_max_bytes": (1_000_000, 10_000, 5_000_000),
    }

    def __init__(self, **kwargs: Any) -> None:
        for name, (default, _lo, _hi) in self.FIELDS.items():
            setattr(self, name, default)
        self.active_wordlist: bool = True
        self.wordlist_path: str = ""
        self.user_agent: str = f"{APP_NAME}/{VERSION} (authorized-recon)"
        for key, value in kwargs.items():
            if hasattr(self, key):
                setattr(self, key, value)
        self.clamp()

    def clamp(self) -> None:
        for name, (_default, lo, hi) in self.FIELDS.items():
            value = getattr(self, name)
            value = type(_default)(value)
            setattr(self, name, max(lo, min(hi, value)))
        if self.delay_max < self.delay:
            self.delay_max = self.delay

    def as_dict(self) -> Dict[str, Any]:
        data = {name: getattr(self, name) for name in self.FIELDS}
        data.update(active_wordlist=self.active_wordlist,
                    wordlist_path=self.wordlist_path,
                    user_agent=self.user_agent)
        return data

    @classmethod
    def load(cls, path: Path) -> "Settings":
        if path.exists():
            try:
                return cls(**json.loads(path.read_text(encoding="utf-8")))
            except (OSError, ValueError, TypeError):
                pass
        return cls()

    def save(self, path: Path) -> None:
        path.write_text(json.dumps(self.as_dict(), indent=2), encoding="utf-8")


# ---------------------------------------------------------------------------
# Scope manager: allowlist / denylist, default deny, boundary + redirect checks
# ---------------------------------------------------------------------------
class ScopeManager:
    ALLOWED_PORTS = (80, 443)

    def __init__(self, path: Path) -> None:
        self.path = path
        self.allow: List[str] = []
        self.deny: List[str] = []
        self.load()

    def load(self) -> None:
        self.allow, self.deny = [], []
        if not self.path.exists():
            return
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        for key, target in (("allowlist", self.allow), ("denylist", self.deny)):
            for entry in data.get(key, []):
                try:
                    target.append(normalize_host(str(entry)))
                except ValueError:
                    continue
        self.allow = sorted(set(self.allow))
        self.deny = sorted(set(self.deny))

    def save(self) -> None:
        payload = {"allowlist": self.allow, "denylist": self.deny}
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        os.replace(tmp, self.path)

    @staticmethod
    def _matches(host: str, rule: str) -> bool:
        return host == rule or (not is_ip(host) and host.endswith("." + rule))

    def is_in_scope(self, host: str) -> bool:
        try:
            h = normalize_host(host)
        except ValueError:
            return False
        if any(self._matches(h, d) for d in self.deny):
            return False
        return any(self._matches(h, a) for a in self.allow)

    def assert_in_scope(self, host: str) -> str:
        try:
            h = normalize_host(host)
        except ValueError as exc:
            raise ScopeViolation(str(exc)) from exc
        if not self.is_in_scope(h):
            raise ScopeViolation(f"{h} is not in the allowlist (default-deny)")
        return h

    @staticmethod
    def is_strict_subdomain(host: str, root: str) -> bool:
        """True only for names strictly below root (no look-alike suffixes)."""
        try:
            h, r = normalize_host(host), normalize_host(root)
        except ValueError:
            return False
        return not is_ip(h) and h != r and h.endswith("." + r)

    def validate_url(self, url: str) -> Tuple[bool, str]:
        """Validate a URL before it is requested (used for every redirect hop)."""
        try:
            parts = urlsplit(url)
            port = parts.port
        except ValueError:
            return False, "malformed URL"
        if parts.scheme not in ("http", "https"):
            return False, f"scheme {parts.scheme!r} not allowed"
        if parts.username or parts.password:
            return False, "credentials in URL not allowed"
        if not parts.hostname:
            return False, "missing host"
        default_port = 443 if parts.scheme == "https" else 80
        if port not in (None, default_port) and port not in self.ALLOWED_PORTS:
            return False, f"port {port} not permitted"
        if not self.is_in_scope(parts.hostname):
            return False, f"{parts.hostname} is out of scope"
        return True, "ok"

    def add_allow(self, host: str) -> str:
        h = normalize_host(host)
        if h not in self.allow:
            self.allow.append(h)
            self.allow.sort()
            self.save()
        return h

    def remove_allow(self, host: str) -> None:
        self.allow = [x for x in self.allow if x != normalize_host(host)]
        self.save()

    def add_deny(self, host: str) -> str:
        h = normalize_host(host)
        if h not in self.deny:
            self.deny.append(h)
            self.deny.sort()
            self.save()
        return h

    def remove_deny(self, host: str) -> None:
        self.deny = [x for x in self.deny if x != normalize_host(host)]
        self.save()


# ---------------------------------------------------------------------------
# Pacing and network context
# ---------------------------------------------------------------------------
class RateLimiter:
    """Global spacing between outbound requests (default 2 seconds)."""

    def __init__(self, delay_min: float, delay_max: Optional[float] = None) -> None:
        self.delay_min = delay_min
        self.delay_max = delay_max if delay_max is not None else delay_min
        self._lock = threading.Lock()
        self._next_slot = 0.0

    def wait(self, stop: Optional[threading.Event] = None) -> None:
        interval = random.uniform(self.delay_min, self.delay_max) if self.delay_max > self.delay_min else self.delay_min
        with self._lock:
            now = time.monotonic()
            slot = max(now, self._next_slot)
            self._next_slot = slot + interval
        pause = slot - now
        if pause > 0:
            if stop is not None:
                stop.wait(pause)
            else:
                time.sleep(pause)


class ScanState:
    """Thread-safe live statistics and event feed shared with the dashboard."""

    KEYS = ("subdomains", "ips", "dns_records", "http", "tls",
            "technologies", "blocked", "rate_limited", "errors")

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.started = time.monotonic()
        self.stats: Dict[str, int] = {k: 0 for k in self.KEYS}
        self.events: deque = deque(maxlen=12)
        self.assets: deque = deque(maxlen=12)
        self.current = ""
        self.done = 0
        self.total = 0

    def log(self, level: str, message: str) -> None:
        with self._lock:
            self.events.append((time.strftime("%H:%M:%S"), level, message))

    def bump(self, key: str, n: int = 1) -> None:
        with self._lock:
            self.stats[key] = self.stats.get(key, 0) + n

    def asset(self, kind: str, value: str) -> None:
        with self._lock:
            self.assets.append((time.strftime("%H:%M:%S"), kind, value))

    def set_current(self, text: str) -> None:
        with self._lock:
            self.current = text

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "stats": dict(self.stats),
                "events": list(self.events),
                "assets": list(self.assets),
                "current": self.current,
                "done": self.done,
                "total": self.total,
                "elapsed": time.monotonic() - self.started,
            }


class NetContext:
    """Shared HTTP session factory and polite GET with Retry-After handling."""

    def __init__(self, settings: Settings, stop: threading.Event, state: ScanState) -> None:
        self.settings = settings
        self.stop = stop
        self.state = state
        self.limiter = RateLimiter(settings.delay, settings.delay_max)

    def new_session(self) -> requests.Session:
        session = requests.Session()
        session.headers.update({"User-Agent": self.settings.user_agent, "Accept": "*/*"})
        return session

    def wait_slot(self) -> None:
        if self.stop.is_set():
            raise ScanInterrupted("stop requested")
        self.limiter.wait(self.stop)

    def get(self, session: requests.Session, url: str, *, stream: bool = False,
            params: Optional[Dict[str, str]] = None) -> requests.Response:
        attempt = 0
        while True:
            self.wait_slot()
            resp = session.get(url, timeout=self.settings.timeout, stream=stream,
                               allow_redirects=False, params=params)
            if resp.status_code == 429 and attempt < 1:
                delay = parse_retry_after(resp.headers.get("Retry-After"))
                resp.close()
                host = urlsplit(url).hostname
                self.state.bump("rate_limited")
                self.state.log("warn", f"HTTP 429 from {host}; honouring Retry-After {delay:.0f}s")
                self.stop.wait(delay)
                attempt += 1
                continue
            return resp


# ---------------------------------------------------------------------------
# SQLite manager
# ---------------------------------------------------------------------------
SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    target        TEXT NOT NULL,
    module        TEXT NOT NULL,
    status        TEXT NOT NULL DEFAULT 'running'
                  CHECK (status IN ('running','completed','interrupted','failed')),
    started_at    TEXT NOT NULL,
    finished_at   TEXT,
    settings_json TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS assets (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id    INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    kind       TEXT NOT NULL CHECK (kind IN ('domain','subdomain','ip')),
    value      TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    UNIQUE (scan_id, kind, value)
);
CREATE TABLE IF NOT EXISTS subdomain_sources (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id       INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    host          TEXT NOT NULL,
    source        TEXT NOT NULL,
    discovered_at TEXT NOT NULL,
    UNIQUE (scan_id, host, source)
);
CREATE TABLE IF NOT EXISTS dns_records (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id    INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    host       TEXT NOT NULL,
    rtype      TEXT NOT NULL,
    value      TEXT NOT NULL,
    ttl        INTEGER,
    queried_at TEXT NOT NULL,
    UNIQUE (scan_id, host, rtype, value)
);
CREATE TABLE IF NOT EXISTS ip_intel (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id    INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    ip         TEXT NOT NULL,
    version    INTEGER,
    asn        TEXT,
    as_name    TEXT,
    prefix     TEXT,
    country    TEXT,
    registry   TEXT,
    hosting    INTEGER NOT NULL DEFAULT 0,
    cdn        TEXT,
    rdns       TEXT,
    non_public INTEGER NOT NULL DEFAULT 0,
    checked_at TEXT NOT NULL,
    UNIQUE (scan_id, ip)
);
CREATE TABLE IF NOT EXISTS http_results (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id         INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    host            TEXT NOT NULL,
    scheme          TEXT,
    url             TEXT NOT NULL,
    final_url       TEXT,
    status_code     INTEGER,
    redirect_chain  TEXT NOT NULL DEFAULT '[]',
    response_ms     REAL,
    size_bytes      INTEGER,
    server          TEXT,
    x_powered_by    TEXT,
    content_type    TEXT,
    title           TEXT,
    api_detected    INTEGER NOT NULL DEFAULT 0,
    security_headers TEXT NOT NULL DEFAULT '{}',
    error           TEXT,
    checked_at      TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS technologies (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id    INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    host       TEXT NOT NULL,
    name       TEXT NOT NULL,
    category   TEXT,
    version    TEXT,
    evidence   TEXT,
    confidence TEXT NOT NULL CHECK (confidence IN ('high','medium','low')),
    UNIQUE (scan_id, host, name)
);
CREATE TABLE IF NOT EXISTS tls_certs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id     INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    host        TEXT NOT NULL,
    port        INTEGER NOT NULL,
    tls_version TEXT,
    issuer      TEXT,
    subject     TEXT,
    sans        TEXT NOT NULL DEFAULT '[]',
    not_before  TEXT,
    not_after   TEXT,
    days_left   INTEGER,
    sha256      TEXT,
    error       TEXT,
    checked_at  TEXT NOT NULL,
    UNIQUE (scan_id, host, port)
);
CREATE TABLE IF NOT EXISTS relationships (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id   INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    src_kind  TEXT NOT NULL,
    src_value TEXT NOT NULL,
    relation  TEXT NOT NULL,
    dst_kind  TEXT NOT NULL,
    dst_value TEXT NOT NULL,
    UNIQUE (scan_id, src_kind, src_value, relation, dst_kind, dst_value)
);
CREATE TABLE IF NOT EXISTS events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id    INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    level      TEXT NOT NULL,
    message    TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_scans_target ON scans(target);
CREATE INDEX IF NOT EXISTS idx_assets_scan ON assets(scan_id);
CREATE INDEX IF NOT EXISTS idx_assets_value ON assets(value);
CREATE INDEX IF NOT EXISTS idx_subs_scan ON subdomain_sources(scan_id, host);
CREATE INDEX IF NOT EXISTS idx_dns_scan ON dns_records(scan_id, host);
CREATE INDEX IF NOT EXISTS idx_ip_scan ON ip_intel(scan_id, ip);
CREATE INDEX IF NOT EXISTS idx_http_scan ON http_results(scan_id, host);
CREATE INDEX IF NOT EXISTS idx_tech_scan ON technologies(scan_id, host);
CREATE INDEX IF NOT EXISTS idx_tls_scan ON tls_certs(scan_id, host);
CREATE INDEX IF NOT EXISTS idx_rel_scan ON relationships(scan_id);
CREATE INDEX IF NOT EXISTS idx_rel_dst ON relationships(dst_value);
CREATE INDEX IF NOT EXISTS idx_events_scan ON events(scan_id);
"""

TABLES_BY_SCAN = (
    "assets", "subdomain_sources", "dns_records", "ip_intel", "http_results",
    "technologies", "tls_certs", "relationships", "events",
)


class Store:
    """SQLite persistence with foreign keys, indexes and per-scan history."""

    def __init__(self, db_path: Path) -> None:
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self.conn = sqlite3.connect(str(db_path), check_same_thread=False,
                                    isolation_level=None, timeout=30)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.conn.execute("PRAGMA journal_mode = WAL")
        self.conn.executescript(SCHEMA)
        try:
            os.chmod(db_path, 0o600)
        except OSError:
            pass

    def close(self) -> None:
        with self._lock:
            self.conn.close()

    def _execute(self, sql: str, params: Iterable[Any] = ()) -> sqlite3.Cursor:
        with self._lock:
            return self.conn.execute(sql, tuple(params))

    def _rows(self, sql: str, params: Iterable[Any] = ()) -> List[Dict[str, Any]]:
        with self._lock:
            return [dict(r) for r in self.conn.execute(sql, tuple(params)).fetchall()]

    def _insert(self, table: str, data: Dict[str, Any], conflict: str = "IGNORE") -> None:
        cols = ", ".join(data.keys())
        marks = ", ".join("?" for _ in data)
        self._execute(f"INSERT OR {conflict} INTO {table} ({cols}) VALUES ({marks})",
                      list(data.values()))

    # -- writes ------------------------------------------------------------
    def start_scan(self, target: str, module: str, settings: Dict[str, Any]) -> int:
        cur = self._execute(
            "INSERT INTO scans (target, module, status, started_at, settings_json) "
            "VALUES (?, ?, 'running', ?, ?)",
            (target, module, utc_now(), json.dumps(settings)))
        return int(cur.lastrowid)

    def finish_scan(self, scan_id: int, status: str) -> None:
        self._execute("UPDATE scans SET status = ?, finished_at = ? WHERE id = ?",
                      (status, utc_now(), scan_id))

    def add_event(self, scan_id: int, level: str, message: str) -> None:
        self._execute("INSERT INTO events (scan_id, level, message, created_at) VALUES (?,?,?,?)",
                      (scan_id, level, message[:500], utc_now()))

    def add_asset(self, scan_id: int, kind: str, value: str) -> None:
        self._insert("assets", {"scan_id": scan_id, "kind": kind, "value": value,
                                "first_seen": utc_now()})

    def add_subdomain(self, scan_id: int, host: str, source: str) -> None:
        self._insert("subdomain_sources", {"scan_id": scan_id, "host": host,
                                           "source": source, "discovered_at": utc_now()})

    def add_dns(self, scan_id: int, rec: Dict[str, Any]) -> None:
        self._insert("dns_records", {"scan_id": scan_id, "host": rec["host"],
                                     "rtype": rec["rtype"], "value": rec["value"],
                                     "ttl": rec.get("ttl"), "queried_at": utc_now()})

    def add_ip(self, scan_id: int, info: Dict[str, Any]) -> None:
        row = {k: info.get(k) for k in ("ip", "version", "asn", "as_name", "prefix",
                                        "country", "registry", "hosting", "cdn",
                                        "rdns", "non_public")}
        row["scan_id"] = scan_id
        row["checked_at"] = utc_now()
        self._insert("ip_intel", row, conflict="REPLACE")

    def add_http(self, scan_id: int, res: Dict[str, Any]) -> None:
        self._insert("http_results", {
            "scan_id": scan_id, "host": res["host"], "scheme": res["scheme"],
            "url": res["url"], "final_url": res.get("final_url"),
            "status_code": res.get("status_code"),
            "redirect_chain": json.dumps(res.get("redirect_chain", [])),
            "response_ms": res.get("response_ms"), "size_bytes": res.get("size_bytes"),
            "server": res.get("server"), "x_powered_by": res.get("x_powered_by"),
            "content_type": res.get("content_type"), "title": res.get("title"),
            "api_detected": res.get("api_detected", 0),
            "security_headers": json.dumps(res.get("security_headers", {})),
            "error": res.get("error"), "checked_at": utc_now(),
        })

    def add_tech(self, scan_id: int, host: str, tech: Dict[str, Any]) -> None:
        self._insert("technologies", {"scan_id": scan_id, "host": host,
                                      "name": tech["name"], "category": tech["category"],
                                      "version": tech.get("version"),
                                      "evidence": tech["evidence"],
                                      "confidence": tech["confidence"]})

    def add_tls(self, scan_id: int, row: Dict[str, Any]) -> None:
        data = dict(row)
        data["sans"] = json.dumps(data.get("sans", []))
        data["scan_id"] = scan_id
        data["checked_at"] = utc_now()
        self._insert("tls_certs", data, conflict="REPLACE")

    def add_relation(self, scan_id: int, src: Tuple[str, str], relation: str,
                     dst: Tuple[str, str]) -> None:
        self._insert("relationships", {"scan_id": scan_id, "src_kind": src[0],
                                       "src_value": src[1], "relation": relation,
                                       "dst_kind": dst[0], "dst_value": dst[1]})

    # -- reads -------------------------------------------------------------
    def list_scans(self, limit: int = 50) -> List[Dict[str, Any]]:
        return self._rows("SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,))

    def get_scan(self, scan_id: int) -> Optional[Dict[str, Any]]:
        rows = self._rows("SELECT * FROM scans WHERE id = ?", (scan_id,))
        return rows[0] if rows else None

    def latest_scan_id(self) -> Optional[int]:
        rows = self._rows("SELECT id FROM scans ORDER BY id DESC LIMIT 1")
        return int(rows[0]["id"]) if rows else None

    def scan_rows(self, table: str, scan_id: int) -> List[Dict[str, Any]]:
        if table not in TABLES_BY_SCAN:
            raise ValueError(f"unknown table {table}")
        return self._rows(f"SELECT * FROM {table} WHERE scan_id = ? ORDER BY id", (scan_id,))

    def scan_counts(self, scan_id: int) -> Dict[str, int]:
        out = {}
        for table in TABLES_BY_SCAN:
            out[table] = self._rows(f"SELECT COUNT(*) AS n FROM {table} WHERE scan_id = ?",
                                    (scan_id,))[0]["n"]
        return out

    def search_assets(self, term: str = "", limit: int = 200) -> List[Dict[str, Any]]:
        like = f"%{term.lower()}%"
        return self._rows(
            "SELECT a.scan_id, a.kind, a.value, a.first_seen, s.target "
            "FROM assets a JOIN scans s ON s.id = a.scan_id "
            "WHERE lower(a.value) LIKE ? ORDER BY a.id DESC LIMIT ?", (like, limit))

    def relations_for(self, value: str, scan_id: Optional[int] = None) -> List[Dict[str, Any]]:
        sql = ("SELECT * FROM relationships WHERE (src_value = ? OR dst_value = ?)")
        params: List[Any] = [value, value]
        if scan_id is not None:
            sql += " AND scan_id = ?"
            params.append(scan_id)
        return self._rows(sql + " ORDER BY id", params)

    def shared_ips(self, scan_id: int) -> List[Dict[str, Any]]:
        return self._rows(
            "SELECT dst_value AS ip, COUNT(DISTINCT src_value) AS hosts "
            "FROM relationships WHERE scan_id = ? AND relation = 'resolves_to' "
            "GROUP BY dst_value HAVING COUNT(DISTINCT src_value) > 1 "
            "ORDER BY hosts DESC", (scan_id,))

    def scan_events(self, scan_id: int, limit: int = 20) -> List[Dict[str, Any]]:
        return self._rows("SELECT * FROM events WHERE scan_id = ? ORDER BY id DESC LIMIT ?",
                          (scan_id, limit))


# ---------------------------------------------------------------------------
# Discovery engine: passive providers first, then controlled wordlist
# ---------------------------------------------------------------------------
class DiscoveryEngine:
    def __init__(self, settings: Settings, net: NetContext, scope: ScopeManager,
                 store: Store, dns_engine: "DNSEngine") -> None:
        self.settings = settings
        self.net = net
        self.scope = scope
        self.store = store
        self.dns = dns_engine

    def load_words(self) -> List[str]:
        words: List[str] = []
        if self.settings.wordlist_path:
            path = Path(self.settings.wordlist_path).expanduser()
            try:
                for line in path.read_text(encoding="utf-8").splitlines():
                    token = line.strip().lower()
                    if token and not token.startswith("#") and HOST_RE.match(token + ".example.com"):
                        words.append(token)
            except OSError:
                pass
        return words or list(WORDLIST_DEFAULT)

    def run(self, root: str, scan_id: int, state: ScanState,
            stop: threading.Event) -> Dict[str, Set[str]]:
        found: Dict[str, Set[str]] = {}

        def accept(raw: str, source: str) -> None:
            candidate = raw.strip().lower()
            if candidate.startswith("*."):
                candidate = candidate[2:]
            try:
                host = normalize_host(candidate)
            except ValueError:
                return
            if not self.scope.is_strict_subdomain(host, root):
                return
            if not self.scope.is_in_scope(host):
                state.bump("blocked")
                state.log("blocked", f"{host} excluded by scope denylist")
                return
            if host not in found:
                state.bump("subdomains")
                state.asset("subdomain", host)
            found.setdefault(host, set()).add(source)
            self.store.add_subdomain(scan_id, host, source)

        # ---- passive providers -------------------------------------------
        state.log("info", "Passive: Certificate Transparency (crt.sh)")
        for name in self._crtsh(root, state):
            accept(name, "crt.sh")
        if stop.is_set():
            return found

        state.log("info", "Passive: HackerTarget host search")
        for name in self._hackertarget(root, state):
            accept(name, "hackertarget")
        if stop.is_set():
            return found

        # ---- controlled active wordlist (after passive) -------------------
        if self.settings.active_wordlist:
            words = self.load_words()[: self.settings.max_wordlist]
            state.log("info", f"Active: wordlist resolution ({len(words)} labels)")
            state.total = len(words)
            state.done = 0

            def probe(word: str) -> Optional[str]:
                candidate = f"{word}.{root}"
                if stop.is_set() or not self.scope.is_in_scope(candidate):
                    return None
                return candidate if self.dns.resolve_addresses(candidate) else None

            with cf.ThreadPoolExecutor(max_workers=self.settings.concurrency) as pool:
                for hit in pool.map(probe, words):
                    state.done += 1
                    if hit:
                        accept(hit, "wordlist")
        return found

    def _crtsh(self, root: str, state: ScanState) -> List[str]:
        session = self.net.new_session()
        try:
            resp = self.net.get(session, "https://crt.sh/",
                                params={"q": f"%.{root}", "output": "json"})
            if resp.status_code != 200:
                raise RuntimeError(f"HTTP {resp.status_code}")
            data = resp.json()
        except (requests.RequestException, ValueError, RuntimeError) as exc:
            state.log("warn", f"crt.sh unavailable ({type(exc).__name__})")
            return []
        names: List[str] = []
        for entry in data if isinstance(data, list) else []:
            for name in str(entry.get("name_value", "")).splitlines():
                names.append(name.strip())
        return names

    def _hackertarget(self, root: str, state: ScanState) -> List[str]:
        session = self.net.new_session()
        try:
            resp = self.net.get(session, "https://api.hackertarget.com/hostsearch/",
                                params={"q": root})
            text = resp.text
        except requests.RequestException as exc:
            state.log("warn", f"HackerTarget unavailable ({type(exc).__name__})")
            return []
        if resp.status_code != 200 or "api count exceeded" in text.lower() or "error" in text.lower()[:40]:
            state.log("warn", "HackerTarget returned no usable data")
            return []
        return [line.split(",", 1)[0] for line in text.splitlines() if "," in line]


# ---------------------------------------------------------------------------
# DNS engine
# ---------------------------------------------------------------------------
class DNSEngine:
    RECORD_TYPES = ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA")

    def __init__(self, settings: Settings, net: NetContext) -> None:
        self.net = net
        self.resolver = dns.resolver.Resolver(configure=True)
        self.resolver.lifetime = settings.timeout
        self.resolver.timeout = max(2.0, settings.timeout / 2)

    def _query(self, name: str, rtype: str) -> List[Dict[str, Any]]:
        self.net.wait_slot()
        try:
            answer = self.resolver.resolve(name, rtype, raise_on_no_answer=False)
        except dns.exception.DNSException:
            return []
        if answer.rrset is None:
            return []
        return [{"host": name, "rtype": rtype, "value": r.to_text(),
                 "ttl": answer.rrset.ttl} for r in answer.rrset]

    def resolve_all(self, host: str) -> List[Dict[str, Any]]:
        records: List[Dict[str, Any]] = []
        for rtype in self.RECORD_TYPES:
            records.extend(self._query(host, rtype))
        return records

    def resolve_addresses(self, host: str) -> List[str]:
        out = []
        for rtype in ("A", "AAAA"):
            out.extend(rec["value"] for rec in self._query(host, rtype))
        return out

    def reverse(self, ip: str) -> Optional[str]:
        try:
            name = dns.reversename.from_address(ip)
        except (ValueError, dns.exception.DNSException):
            return None
        rows = self._query(str(name), "PTR")
        return rows[0]["value"].rstrip(".") if rows else None

    def txt(self, name: str) -> Optional[str]:
        self.net.wait_slot()
        try:
            answer = self.resolver.resolve(name, "TXT")
        except dns.exception.DNSException:
            return None
        first = next(iter(answer), None)
        if first is None:
            return None
        return "".join(part.decode("utf-8", "replace") for part in first.strings)


# ---------------------------------------------------------------------------
# IP intelligence: ASN / AS name via Team Cymru DNS origin data, rDNS, CDN hints
# ---------------------------------------------------------------------------
class IPIntelligence:
    CDN_SIGNATURES = (
        ("cloudflare", "Cloudflare"), ("akamai", "Akamai"), ("fastly", "Fastly"),
        ("cloudfront", "Amazon CloudFront"), ("incapsula", "Imperva Incapsula"),
        ("stackpath", "StackPath"), ("edgecast", "Edgio/EdgeCast"),
        ("limelight", "Limelight"), ("sucuri", "Sucuri"),
    )
    HOSTING_KEYWORDS = (
        "amazon", "aws", "google", "microsoft", "azure", "digitalocean", "linode",
        "akamai", "ovh", "hetzner", "vultr", "contabo", "oracle", "alibaba",
        "rackspace", "godaddy", "hostinger", "ionos", "cloudflare", "fastly",
        "leaseweb", "scaleway", "m247",
    )

    def __init__(self, dns_engine: DNSEngine) -> None:
        self.dns = dns_engine

    @staticmethod
    def _origin_name(addr: ipaddress._BaseAddress) -> str:
        if addr.version == 4:
            return ".".join(reversed(str(addr).split("."))) + ".origin.asn.cymru.com"
        nibbles = addr.exploded.replace(":", "")
        return ".".join(reversed(nibbles)) + ".origin6.asn.cymru.com"

    def lookup(self, ip: str) -> Dict[str, Any]:
        addr = ipaddress.ip_address(ip)
        info: Dict[str, Any] = {"ip": str(addr), "version": addr.version, "asn": None,
                                "as_name": None, "prefix": None, "country": None,
                                "registry": None, "hosting": 0, "cdn": None,
                                "rdns": None, "non_public": 0 if addr.is_global else 1}
        if not addr.is_global:
            return info
        origin = self.dns.txt(self._origin_name(addr))
        if origin:
            fields = [f.strip() for f in origin.split("|")]
            info["asn"] = fields[0].split()[0] if fields and fields[0] else None
            info["prefix"] = fields[1] if len(fields) > 1 else None
            info["country"] = fields[2] if len(fields) > 2 else None
            info["registry"] = fields[3] if len(fields) > 3 else None
        if info["asn"]:
            as_txt = self.dns.txt(f"AS{info['asn']}.asn.cymru.com")
            if as_txt:
                fields = [f.strip() for f in as_txt.split("|")]
                info["as_name"] = fields[4] if len(fields) > 4 else fields[-1]
        name = (info["as_name"] or "").lower()
        for needle, label in self.CDN_SIGNATURES:
            if needle in name:
                info["cdn"] = label
                break
        info["hosting"] = 1 if info["cdn"] or any(k in name for k in self.HOSTING_KEYWORDS) else 0
        info["rdns"] = self.dns.reverse(str(addr))
        return info


# ---------------------------------------------------------------------------
# HTTP engine: manual redirect following, every hop validated before request
# ---------------------------------------------------------------------------
class HTTPEngine:
    REDIRECT_CODES = (301, 302, 303, 307, 308)

    def __init__(self, settings: Settings, net: NetContext, scope: ScopeManager) -> None:
        self.settings = settings
        self.net = net
        self.scope = scope

    def probe(self, host: str) -> List[Dict[str, Any]]:
        results = []
        for scheme in ("https", "http"):
            res = self._fetch(f"{scheme}://{host}/", host)
            results.append(res)
            if res["status_code"] is not None:
                break
        return results

    def _fetch(self, start_url: str, host: str) -> Dict[str, Any]:
        res: Dict[str, Any] = {
            "host": host, "scheme": urlsplit(start_url).scheme, "url": start_url,
            "final_url": None, "status_code": None, "redirect_chain": [],
            "response_ms": None, "size_bytes": None, "server": None,
            "x_powered_by": None, "content_type": None, "title": None,
            "api_detected": 0, "security_headers": {}, "error": None,
            "headers": {}, "body": "", "blocked": False,
        }
        session = self.net.new_session()
        current = start_url
        try:
            for _hop in range(self.settings.max_redirects + 1):
                ok, reason = self.scope.validate_url(current)
                if not ok:
                    res.update(error=f"blocked: {reason}", blocked=True)
                    break
                resp = self.net.get(session, current, stream=True)
                try:
                    location = resp.headers.get("Location")
                    if resp.status_code in self.REDIRECT_CODES and location:
                        nxt = urljoin(current, location)
                        res["redirect_chain"].append(
                            {"from": current, "to": nxt, "status": resp.status_code})
                        current = nxt
                        continue
                    self._read(resp, current, res)
                    break
                finally:
                    resp.close()
            else:
                res["error"] = "too many redirects"
        except requests.RequestException as exc:
            res["error"] = f"{type(exc).__name__}: {exc}"[:300]
        return res

    def _read(self, resp: requests.Response, url: str, res: Dict[str, Any]) -> None:
        headers = {k.lower(): v for k, v in resp.headers.items()}
        ctype_full = headers.get("content-type", "")
        ctype = ctype_full.split(";")[0].strip().lower()
        res.update(
            final_url=url,
            status_code=resp.status_code,
            headers=headers,
            response_ms=round(resp.elapsed.total_seconds() * 1000, 1),
            server=headers.get("server"),
            x_powered_by=headers.get("x-powered-by"),
            content_type=ctype or None,
            security_headers={h: headers.get(h) for h in SECURITY_HEADERS},
        )
        textual = ctype.startswith("text/") or any(
            k in ctype for k in ("json", "xml", "javascript", "html"))
        body_bytes = b""
        read_total = 0
        if textual:
            limit = self.settings.http_max_bytes
            for chunk in resp.iter_content(chunk_size=8192):
                if not chunk:
                    continue
                read_total += len(chunk)
                if len(body_bytes) < limit:
                    body_bytes += chunk[: limit - len(body_bytes)]
                if read_total >= limit:
                    break
            try:
                res["body"] = body_bytes.decode(resp.encoding or "utf-8", errors="replace")
            except LookupError:
                res["body"] = body_bytes.decode("utf-8", errors="replace")
        length = headers.get("content-length", "")
        res["size_bytes"] = int(length) if length.isdigit() else read_total
        if "html" in ctype:
            res["title"] = self._title(res["body"])
        path = urlsplit(url).path.lower()
        body_probe = res["body"][:50000].lower()
        api = ("json" in ctype or "xml" in ctype or "graphql" in ctype
               or path.startswith("/api") or "swagger" in body_probe
               or "openapi" in body_probe or "graphql" in body_probe)
        res["api_detected"] = 1 if api else 0

    @staticmethod
    def _title(body: str) -> Optional[str]:
        try:
            tag = BeautifulSoup(body, "html.parser").title
        except Exception:  # malformed markup must not abort the scan
            return None
        if tag is None:
            return None
        text = " ".join(tag.get_text(" ").split())
        return text[:200] or None


# ---------------------------------------------------------------------------
# Technology fingerprinting: evidence-backed, with confidence levels
# ---------------------------------------------------------------------------
class FingerprintEngine:
    # (name, category, location, pattern, confidence)
    # location: "header:<name>", "body", or "cookie"
    RULES = [
        ("Nginx", "Web server", "header:server", r"nginx(?:/([\d.]+))?", "high"),
        ("Apache HTTP Server", "Web server", "header:server", r"apache(?:/([\d.]+))?", "high"),
        ("Microsoft IIS", "Web server", "header:server", r"microsoft-iis(?:/([\d.]+))?", "high"),
        ("Apache Tomcat", "Application server", "header:server", r"apache-coyote(?:/([\d.]+))?", "high"),
        ("LiteSpeed", "Web server", "header:server", r"litespeed", "high"),
        ("Caddy", "Web server", "header:server", r"caddy", "high"),
        ("Cloudflare", "CDN / WAF", "header:server", r"cloudflare", "high"),
        ("Cloudflare", "CDN / WAF", "header:cf-ray", r"[0-9a-f]+-[A-Z]{3}", "high"),
        ("Varnish", "Cache", "header:via", r"varnish", "medium"),
        ("PHP", "Language", "header:x-powered-by", r"php(?:/([\d.]+))?", "high"),
        ("ASP.NET", "Framework", "header:x-powered-by", r"asp\.net", "high"),
        ("ASP.NET", "Framework", "header:x-aspnet-version", r"([\d.]+)", "high"),
        ("Next.js", "Framework", "header:x-powered-by", r"next\.js", "high"),
        ("Express", "Framework", "header:x-powered-by", r"express", "high"),
        ("Node.js", "Runtime", "header:x-powered-by", r"express|node", "medium"),
        ("Next.js", "Framework", "body", r"/_next/static/", "medium"),
        ("Laravel", "Framework", "cookie", r"laravel_session|xsrf-token=", "medium"),
        ("Django", "Framework", "cookie", r"csrftoken=", "low"),
        ("Django", "Framework", "body", r"csrfmiddlewaretoken", "medium"),
        ("WordPress", "CMS", "body", r"/wp-(?:content|includes)/", "high"),
        ("Drupal", "CMS", "header:x-generator", r"drupal(?: ([\d.]+))?", "high"),
        ("Joomla", "CMS", "body", r"/media/jui/|joomla!", "medium"),
        ("Shopify", "E-commerce", "body", r"cdn\.shopify\.com", "high"),
        ("React", "Frontend", "body", r"data-reactroot|__react|react-dom", "medium"),
        ("Vue.js", "Frontend", "body", r"data-v-[0-9a-f]{6,}|__vue__|vue(?:\.min)?\.js", "medium"),
        ("Angular", "Frontend", "body", r"ng-version=\"([\d.]+)\"|ng-app|angular(?:\.min)?\.js", "medium"),
        ("jQuery", "Library", "body", r"jquery(?:[.-]([\d.]+))?(?:\.min)?\.js", "low"),
        ("Bootstrap", "Library", "body", r"bootstrap(?:[.-]([\d.]+))?(?:\.min)?\.(?:css|js)", "low"),
    ]
    _COMPILED = [(n, c, loc, re.compile(p, re.I), conf) for n, c, loc, p, conf in RULES]
    CONF_RANK = {"high": 3, "medium": 2, "low": 1}

    def analyze(self, headers: Dict[str, str], body: str) -> List[Dict[str, Any]]:
        lowered = {k.lower(): v for k, v in headers.items()}
        cookies = lowered.get("set-cookie", "")
        text = body[:300_000]
        found: Dict[str, Dict[str, Any]] = {}
        for name, category, location, pattern, confidence in self._COMPILED:
            if location.startswith("header:"):
                subject = lowered.get(location.split(":", 1)[1], "")
            elif location == "cookie":
                subject = cookies
            else:
                subject = text
            match = pattern.search(subject)
            if not match:
                continue
            version = next((g for g in match.groups() if g), None)
            snippet = match.group(0)[:60]
            evidence = f"{location} matched '{snippet}'"
            current = found.get(name)
            if current is None:
                found[name] = {"name": name, "category": category, "version": version,
                               "evidence": evidence, "confidence": confidence}
                continue
            if self.CONF_RANK[confidence] > self.CONF_RANK[current["confidence"]]:
                current["confidence"] = confidence
            if version and not current["version"]:
                current["version"] = version
            current["evidence"] += f"; {evidence}"
        return sorted(found.values(), key=lambda t: (-self.CONF_RANK[t["confidence"]], t["name"]))


# ---------------------------------------------------------------------------
# TLS engine: standard verification always on; records certificate facts
# ---------------------------------------------------------------------------
class TLSEngine:
    def __init__(self, settings: Settings, net: NetContext) -> None:
        self.timeout = settings.timeout
        self.net = net

    def inspect(self, host: str, port: int = 443) -> Dict[str, Any]:
        row: Dict[str, Any] = {"host": host, "port": port, "tls_version": None,
                               "issuer": None, "subject": None, "sans": [],
                               "not_before": None, "not_after": None, "days_left": None,
                               "sha256": None, "error": None}
        ctx = ssl.create_default_context()
        self.net.wait_slot()
        try:
            with socket.create_connection((host, port), timeout=self.timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as tls:
                    der = tls.getpeercert(binary_form=True)
                    row["tls_version"] = tls.version()
        except ssl.SSLCertVerificationError as exc:
            row["error"] = f"certificate verification failed: {exc.verify_message}"[:300]
            return row
        except (OSError, ssl.SSLError) as exc:
            row["error"] = f"{type(exc).__name__}: {exc}"[:300]
            return row
        if not der:
            row["error"] = "no certificate presented"
            return row
        cert = x509.load_der_x509_certificate(der)
        row["issuer"] = cert.issuer.rfc4514_string()
        row["subject"] = cert.subject.rfc4514_string()
        try:
            san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            row["sans"] = sorted(set(san.get_values_for_type(x509.DNSName)))
        except x509.ExtensionNotFound:
            row["sans"] = []
        not_before = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before.replace(tzinfo=timezone.utc)
        not_after = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=timezone.utc)
        row["not_before"] = not_before.isoformat(timespec="seconds")
        row["not_after"] = not_after.isoformat(timespec="seconds")
        row["days_left"] = (not_after - datetime.now(timezone.utc)).days
        digest = hashlib.sha256(der).hexdigest().upper()
        row["sha256"] = ":".join(digest[i:i + 2] for i in range(0, len(digest), 2))
        return row


# ---------------------------------------------------------------------------
# Asset correlation: derives relationships from stored evidence (no network)
# ---------------------------------------------------------------------------
class AssetCorrelation:
    def __init__(self, store: Store) -> None:
        self.store = store

    def run(self, scan_id: int) -> int:
        count = 0
        seen: Set[Tuple] = set()

        def rel(src: Tuple[str, str], relation: str, dst: Tuple[str, str]) -> None:
            nonlocal count
            key = (src, relation, dst)
            if key in seen:
                return
            seen.add(key)
            self.store.add_relation(scan_id, src, relation, dst)
            count += 1

        scan = self.store.get_scan(scan_id)
        root = scan["target"] if scan else ""
        for row in self.store.scan_rows("subdomain_sources", scan_id):
            rel(("domain", root), "has_subdomain", ("subdomain", row["host"]))
        for row in self.store.scan_rows("dns_records", scan_id):
            if row["rtype"] in ("A", "AAAA"):
                rel(("subdomain", row["host"]), "resolves_to", ("ip", row["value"]))
            elif row["rtype"] == "CNAME":
                rel(("subdomain", row["host"]), "aliased_to", ("domain", row["value"].rstrip(".")))
        for row in self.store.scan_rows("ip_intel", scan_id):
            if row["asn"]:
                rel(("ip", row["ip"]), "in_asn", ("asn", f"AS{row['asn']}"))
            if row["rdns"]:
                rel(("ip", row["ip"]), "ptr", ("domain", row["rdns"]))
        for row in self.store.scan_rows("technologies", scan_id):
            rel(("subdomain", row["host"]), "runs", ("technology", row["name"]))
        for row in self.store.scan_rows("tls_certs", scan_id):
            if row["sha256"]:
                rel(("subdomain", row["host"]), "presents_certificate", ("certificate", row["sha256"]))
                for name in json.loads(row["sans"] or "[]"):
                    rel(("certificate", row["sha256"]), "covers", ("domain", name.lstrip("*.")))
        return count


# ---------------------------------------------------------------------------
# Live progress shared by the dashboard and CLI
# ---------------------------------------------------------------------------
def progress_bar(done: int, total: int, width: int = 36) -> str:
    if total <= 0:
        return "[" + "-" * width + "]  idle"
    filled = min(width, int(width * done / total))
    return f"[{'█' * filled}{'░' * (width - filled)}]  {done}/{total}"


def render_scan_view(state: ScanState, target: str, module: str) -> Group:
    snap = state.snapshot()
    elapsed = int(snap["elapsed"])
    header = Text.assemble(
        ("Target ", "bold"), (target, "bold cyan"),
        ("   Module ", "bold"), (module, "green"),
        ("   Elapsed ", "bold"), (f"{elapsed // 60:02d}:{elapsed % 60:02d}", "white"))
    stats = Table.grid(padding=(0, 3))
    for _ in range(4):
        stats.add_column(justify="left")
    keys = list(snap["stats"].keys())
    for i in range(0, len(keys), 4):
        cells = []
        for key in keys[i:i + 4]:
            cells.append(Text.assemble((f"{key.replace('_', ' ')}: ", "dim"),
                                       (str(snap["stats"][key]), "bold cyan")))
        while len(cells) < 4:
            cells.append(Text(""))
        stats.add_row(*cells)
    assets = Table(title="Discovered assets (latest)", box=box.SIMPLE_HEAVY,
                   header_style="bold green", expand=True)
    assets.add_column("Time", style="dim", width=9)
    assets.add_column("Type", style="cyan", width=10)
    assets.add_column("Value")
    for when, kind, value in reversed(snap["assets"]):
        assets.add_row(when, kind, value)
    style = {"info": "cyan", "warn": "yellow", "error": "red", "blocked": "magenta"}
    lines = [Text.assemble((f"{when} ", "dim"), (f"[{lvl}] ", style.get(lvl, "white")),
                           (msg, "white")) for when, lvl, msg in snap["events"]]
    events = Panel(Group(*lines) if lines else Text("waiting…", style="dim"),
                   title="Events", border_style="green")
    progress = Text(f"Progress {progress_bar(snap['done'], snap['total'])}   "
                    f"current: {snap['current'] or '-'}", style="bold")
    return Group(Panel(header, border_style="cyan"), Panel(stats, title="Live statistics",
                 border_style="cyan"), progress, assets, events)


# ---------------------------------------------------------------------------
# Recon orchestrator: runs stages with bounded concurrency and graceful stop
# ---------------------------------------------------------------------------
class Orchestrator:
    def __init__(self, settings: Settings, scope: ScopeManager, store: Store) -> None:
        self.settings = settings
        self.scope = scope
        self.store = store
        self.stop = threading.Event()
        self.state = ScanState()
        self.net = NetContext(settings, self.stop, self.state)
        self.dns = DNSEngine(settings, self.net)
        self.discovery = DiscoveryEngine(settings, self.net, scope, store, self.dns)
        self.ipintel = IPIntelligence(self.dns)
        self.http = HTTPEngine(settings, self.net, scope)
        self.fingerprint = FingerprintEngine()
        self.tls = TLSEngine(settings, self.net)
        self._ip_cache: Dict[str, Dict[str, Any]] = {}
        self._cache_lock = threading.Lock()
        self._scan_id: Optional[int] = None

    def request_stop(self) -> None:
        self.stop.set()

    def _event(self, level: str, message: str) -> None:
        self.state.log(level, message)
        if self._scan_id is not None:
            self.store.add_event(self._scan_id, level, message)

    def _ip_lookup(self, ip: str) -> Dict[str, Any]:
        with self._cache_lock:
            if ip in self._ip_cache:
                return self._ip_cache[ip]
        info = self.ipintel.lookup(ip)
        with self._cache_lock:
            self._ip_cache[ip] = info
        return info

    def _guard(self, host: str, label: str, fn) -> Any:
        try:
            return fn()
        except ScanInterrupted:
            raise
        except ScopeViolation as exc:
            self.state.bump("blocked")
            self._event("blocked", f"{host} {label}: {exc}")
        except Exception as exc:  # one failing engine must not stop the scan
            self.state.bump("errors")
            self._event("error", f"{host} {label}: {type(exc).__name__}: {exc}")
        return None

    def _process_host(self, host: str, stages: Set[str], scan_id: int) -> None:
        if self.stop.is_set():
            return
        self.state.set_current(host)
        addresses: List[str] = []
        if is_ip(host):
            addresses = [host]
        elif "dns" in stages or "ip" in stages:
            records = self._guard(host, "dns", lambda: self.dns.resolve_all(host)) or []
            for rec in records:
                self.store.add_dns(scan_id, rec)
                self.state.bump("dns_records")
                if rec["rtype"] in ("A", "AAAA"):
                    addresses.append(rec["value"])
                    self.store.add_relation(scan_id, ("subdomain", host), "resolves_to",
                                            ("ip", rec["value"]))
            addresses = sorted(set(addresses))
        for ip in addresses:
            self.store.add_asset(scan_id, "ip", ip)
            self.state.asset("ip", ip)
        if "ip" in stages:
            for ip in addresses:
                info = self._guard(host, f"ip {ip}", lambda ip=ip: self._ip_lookup(ip))
                if info:
                    self.store.add_ip(scan_id, info)
                    self.state.bump("ips")
        http_ok = None
        if "http" in stages or "fingerprint" in stages:
            for res in self._guard(host, "http", lambda: self.http.probe(host)) or []:
                self.store.add_http(scan_id, res)
                self.state.bump("http")
                if res["blocked"]:
                    self.state.bump("blocked")
                    self._event("blocked", f"{host}: {res['error']}")
                if res["status_code"] is not None and http_ok is None:
                    http_ok = res
        if "fingerprint" in stages and http_ok is not None:
            techs = self._guard(host, "fingerprint",
                                lambda: self.fingerprint.analyze(http_ok["headers"], http_ok["body"])) or []
            for tech in techs:
                self.store.add_tech(scan_id, host, tech)
                self.state.bump("technologies")
        if "tls" in stages and not is_ip(host):
            row = self._guard(host, "tls", lambda: self.tls.inspect(host))
            if row:
                self.store.add_tls(scan_id, row)
                self.state.bump("tls")
                if row["error"]:
                    self._event("warn", f"{host} TLS: {row['error'][:120]}")
        with self.state._lock:
            self.state.done += 1

    def _record_refused(self, scan_id: int, entry: str, host: str, reason: str) -> None:
        res = {"host": host, "scheme": None, "url": entry, "final_url": None,
               "status_code": None, "redirect_chain": [], "error": f"refused: {reason}"}
        self.store.add_http(scan_id, res)
        self.store.add_event(scan_id, "blocked", f"{entry}: {reason}")
        self.state.bump("blocked")
        self.state.log("blocked", f"{entry}: {reason}")

    def _process_entry(self, entry: str, fingerprint_on: bool, scan_id: int) -> None:
        """Fetch one entry. Full URL -> that URL only. Bare host -> https first, then http."""
        if self.stop.is_set():
            return
        self.state.set_current(entry)
        if "://" in entry:
            host = urlsplit(entry).hostname or entry
            results = self._guard(host, "url", lambda: [self.http._fetch(entry, host)]) or []
        else:
            host = entry
            results = self._guard(host, "probe", lambda: self.http.probe(host)) or []
        for res in results:
            self.store.add_http(scan_id, res)
            self.state.bump("http")
            if res["blocked"]:
                self.state.bump("blocked")
                self._event("blocked", f"{entry}: {res['error']}")
        if fingerprint_on:
            ok = next((r for r in results if r["status_code"] is not None), None)
            if ok is not None:
                techs = self._guard(host, "fingerprint",
                                    lambda: self.fingerprint.analyze(ok["headers"], ok["body"])) or []
                for tech in techs:
                    self.store.add_tech(scan_id, host, tech)
                    self.state.bump("technologies")
        with self.state._lock:
            self.state.done += 1

    def run_urls(self, entries: List[str], fingerprint_on: bool = True) -> Tuple[int, str]:
        """Scan a mixed list of full URLs and bare hosts. Every entry is scope-checked first.
        Refused entries are still stored, so every line in the input gets a result row."""
        scan_id = self.store.start_scan(f"urls:{len(entries)}", "urls", self.settings.as_dict())
        self._scan_id = scan_id
        status = "completed"
        pool = cf.ThreadPoolExecutor(max_workers=self.settings.concurrency)
        try:
            ready: List[str] = []
            for entry in entries:
                if "://" in entry:
                    ok, reason = self.scope.validate_url(entry)
                    host = urlsplit(entry).hostname or ""
                else:
                    try:
                        host = normalize_host(entry)
                        ok = self.scope.is_in_scope(host)
                        reason = "out of scope (default-deny)"
                    except ValueError:
                        host, ok, reason = entry, False, "invalid host"
                if not ok:
                    self._record_refused(scan_id, entry, host or entry, reason)
                    continue
                if entry not in ready:
                    ready.append(entry)
                    self.store.add_asset(scan_id, "ip" if is_ip(host) else "domain", host)
            ready = ready[: self.settings.max_hosts]
            with self.state._lock:
                self.state.total = len(ready)
                self.state.done = 0
            futures = {pool.submit(self._process_entry, e, fingerprint_on, scan_id): e for e in ready}
            for fut in cf.as_completed(futures):
                exc = fut.exception()
                if exc and not isinstance(exc, ScanInterrupted):
                    self._event("error", f"{futures[fut]}: {exc}")
            if self.stop.is_set():
                status = "interrupted"
            else:
                AssetCorrelation(self.store).run(scan_id)
        except KeyboardInterrupt:
            self.stop.set()
            status = "interrupted"
        except Exception as exc:
            status = "failed"
            self._event("error", f"scan failed: {type(exc).__name__}: {exc}")
        finally:
            pool.shutdown(wait=False, cancel_futures=True)
            self.store.finish_scan(scan_id, status)
        return scan_id, status

    def run(self, target: str, stages: Iterable[str], module: str,
            hosts: Optional[List[str]] = None) -> Tuple[int, str]:
        stage_set = set(stages)
        if "fingerprint" in stage_set:
            stage_set.add("http")
        if not target.startswith("bulk:"):
            target = self.scope.assert_in_scope(target)
        scan_id = self.store.start_scan(target, module, self.settings.as_dict())
        self._scan_id = scan_id
        status = "completed"
        pool = cf.ThreadPoolExecutor(max_workers=self.settings.concurrency)
        try:
            self._event("info", f"Scan #{scan_id} started for {target} [{module}]")
            self.store.add_asset(scan_id, "domain" if not is_ip(target) else "ip", target)
            if "discovery" in stage_set and not is_ip(target):
                found = self.discovery.run(target, scan_id, self.state, self.stop)
                hosts = [target] + sorted(found)
            elif hosts is None:
                hosts = [target]
            hosts = [h for h in dict.fromkeys(hosts)][: self.settings.max_hosts]
            with self.state._lock:
                self.state.total = len(hosts)
                self.state.done = 0
            futures = {pool.submit(self._process_host, h, stage_set, scan_id): h for h in hosts}
            for fut in cf.as_completed(futures):
                exc = fut.exception()
                if exc and not isinstance(exc, ScanInterrupted):
                    self._event("error", f"{futures[fut]}: {exc}")
            if self.stop.is_set():
                status = "interrupted"
            else:
                AssetCorrelation(self.store).run(scan_id)
                self._event("info", "Correlation complete")
        except KeyboardInterrupt:
            self.stop.set()
            status = "interrupted"
            self._event("warn", "Interrupted by user")
        except Exception as exc:
            status = "failed"
            self._event("error", f"scan failed: {type(exc).__name__}: {exc}")
        finally:
            pool.shutdown(wait=False, cancel_futures=True)
            self.store.finish_scan(scan_id, status)
        return scan_id, status


# ---------------------------------------------------------------------------
# Reporting engine: JSON, CSV and Markdown into ~/Desktop/Eugyne-Conextion
# ---------------------------------------------------------------------------
class ReportingEngine:
    def __init__(self, store: Store, paths: AppPaths) -> None:
        self.store = store
        self.paths = paths

    def generate(self, scan_id: int) -> Dict[str, Path]:
        scan = self.store.get_scan(scan_id)
        if scan is None:
            raise ValueError(f"no scan with id {scan_id}")
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        safe = re.sub(r"[^a-z0-9.-]+", "_", scan["target"].lower())
        folder = self.paths.report_dir / f"{safe}_scan{scan_id}_{stamp}"
        folder.mkdir(parents=True, exist_ok=True)
        data = {"scan": scan}
        for table in TABLES_BY_SCAN:
            data[table] = self.store.scan_rows(table, scan_id)
        data["shared_ips"] = self.store.shared_ips(scan_id)
        outputs: Dict[str, Path] = {}
        json_path = folder / "report.json"
        json_path.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
        outputs["json"] = json_path
        for table in ("subdomain_sources", "dns_records", "ip_intel",
                      "http_results", "technologies", "tls_certs"):
            if data[table]:
                path = folder / f"{table}.csv"
                with path.open("w", newline="", encoding="utf-8") as fh:
                    writer = csv.DictWriter(fh, fieldnames=list(data[table][0].keys()))
                    writer.writeheader()
                    writer.writerows(data[table])
                outputs[table] = path
        md = folder / "summary.md"
        md.write_text(self._markdown(data), encoding="utf-8")
        outputs["markdown"] = md
        return outputs

    @staticmethod
    def _markdown(data: Dict[str, Any]) -> str:
        scan = data["scan"]
        lines = [
            f"# Eugyne-Conextion report — {scan['target']}",
            "",
            f"- Scan ID: {scan['id']}  |  Module: {scan['module']}  |  Status: {scan['status']}",
            f"- Started: {scan['started_at']}  |  Finished: {scan['finished_at'] or '-'}",
            "",
            "## Counts",
        ]
        for table in TABLES_BY_SCAN:
            lines.append(f"- {table}: {len(data[table])}")
        lines += ["", "## Subdomains (host — sources)"]
        by_host: Dict[str, Set[str]] = {}
        for row in data["subdomain_sources"]:
            by_host.setdefault(row["host"], set()).add(row["source"])
        for host in sorted(by_host):
            lines.append(f"- {host} — {', '.join(sorted(by_host[host]))}")
        lines += ["", "## HTTP", "| Host | Scheme | Status | Server | Title |", "|---|---|---|---|---|"]
        for row in data["http_results"]:
            lines.append(f"| {row['host']} | {row['scheme']} | {row['status_code'] or row['error'] or '-'} "
                         f"| {row['server'] or '-'} | {(row['title'] or '-').replace('|', '/')} |")
        lines += ["", "## Technologies (confidence)"]
        for row in data["technologies"]:
            version = f" {row['version']}" if row["version"] else ""
            lines.append(f"- {row['host']}: {row['name']}{version} ({row['confidence']})")
        warnings = [r for r in data["tls_certs"] if r["days_left"] is not None and r["days_left"] < 30]
        lines += ["", "## Certificate expiry warnings (< 30 days)"]
        lines += [f"- {r['host']}: {r['days_left']} days left" for r in warnings] or ["- none"]
        lines += ["", "## Shared IPs (multiple hosts)"]
        lines += [f"- {r['ip']}: {r['hosts']} hosts" for r in data["shared_ips"]] or ["- none"]
        lines += ["", "---", RESPONSIBLE_USE, ""]
        return "\n".join(lines)


# ---------------------------------------------------------------------------
# Startup animation: progressive cyan/green ASCII reveal
# ---------------------------------------------------------------------------
def fit_art(raw: str, width: int, height: int) -> Optional[List[str]]:
    """Downsample the embedded art to the terminal; None means use the fallback."""
    lines = [ln.rstrip() for ln in raw.strip("\n").splitlines()]
    if width < 40 or height < 18:
        return None
    art_w = max((len(ln) for ln in lines), default=0)
    max_w = width - 4
    if art_w > max_w:
        step = -(-art_w // max_w)
        lines = [ln[::step] for ln in lines]
    max_h = height - 6
    if len(lines) > max_h:
        step = -(-len(lines) // max_h)
        lines = lines[::step]
    return lines


def _gradient(index: int, total: int) -> str:
    start, end = (0, 255, 255), (0, 255, 136)  # cyan -> green
    t = index / max(1, total - 1)
    rgb = [int(start[i] + (end[i] - start[i]) * t) for i in range(3)]
    return "#%02x%02x%02x" % tuple(rgb)


PARTICLES = "·.:*+'`"


def _art_frame(art: List[str], progress: float, sweep_row: int, glitch: float) -> Group:
    """One frame: particles converge into the art, a white scan line sweeps down."""
    rows: List[Text] = []
    total = len(art)
    for r, line in enumerate(art):
        text = Text(no_wrap=True)
        base = _gradient(r, total)
        for ch in line:
            if ch == " ":
                if random.random() < 0.10 * (1 - progress):
                    text.append(random.choice(PARTICLES), style=f"dim {base}")
                else:
                    text.append(" ")
                continue
            if random.random() > progress:
                text.append(random.choice(PARTICLES), style=f"bold {base}")
                continue
            if glitch and random.random() < glitch:
                ch = random.choice("░▒▓")
            style = "bold #ffffff" if r == sweep_row else f"bold {base}"
            text.append(ch, style=style)
        rows.append(text)
    return Group(*rows)


def startup_animation(console: Console, no_animation: bool) -> None:
    width, height = shutil.get_terminal_size((80, 24))
    art = fit_art(ANIME_ART, width, height)
    if art is None:
        art = [ln.rstrip() for ln in FALLBACK_ART.strip("\n").splitlines()]
    try:
        title_lines = pyfiglet.figlet_format("EUGYNE", font="slant").rstrip("\n").splitlines()
    except Exception:
        title_lines = [APP_NAME]
    hud_text = f"[ SYSTEM ONLINE ]  {APP_NAME} v{VERSION}  //  authorized recon only"

    if no_animation or not console.is_terminal:
        for ln in art:
            console.print(Text(ln, style="bold cyan"))
        for ln in title_lines:
            console.print(Text(ln, style="bold green"))
        console.print(Text(hud_text, style="bold cyan"))
        return

    def title_group(reveal: float) -> Group:
        longest = max((len(ln) for ln in title_lines), default=0)
        cut = int(longest * reveal)
        return Group(*[Text(ln[:cut], style="bold green", no_wrap=True) for ln in title_lines])

    def hud(chars: int, cursor: bool) -> Text:
        shown = hud_text[:chars]
        return Text(shown + ("█" if cursor else ""), style="bold #00ff88", no_wrap=True)

    frame_delay = 0.035
    with Live(console=console, refresh_per_second=30, transient=False) as live:
        # 1) particles assemble into the bird
        steps = 40
        for i in range(steps + 1):
            live.update(_art_frame(art, i / steps, -1, 0.0))
            time.sleep(frame_delay)
        # 2) white scan line sweeps top to bottom
        for row in range(len(art)):
            live.update(_art_frame(art, 1.0, row, 0.0))
            time.sleep(0.03)
        # 3) short glitch burst
        for _ in range(8):
            live.update(_art_frame(art, 1.0, -1, 0.04))
            time.sleep(0.05)
        # 4) title reveals, then the HUD line types out
        for i in range(1, 16):
            live.update(Group(_art_frame(art, 1.0, -1, 0.0), title_group(i / 15)))
            time.sleep(0.04)
        for n in range(1, len(hud_text) + 1):
            live.update(Group(_art_frame(art, 1.0, -1, 0.0), title_group(1.0),
                              hud(n, cursor=True)))
            time.sleep(0.02)
        live.update(Group(_art_frame(art, 1.0, -1, 0.0), title_group(1.0), hud(len(hud_text), cursor=False)))
    console.print()


# ---------------------------------------------------------------------------
# Self-test: exercises the modules without touching the network
# ---------------------------------------------------------------------------
def run_self_test() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="eugyne-selftest-"))
    os.environ["EUGYNE_HOME"] = str(tmp)
    paths = AppPaths()
    paths.ensure()
    results: List[Tuple[str, bool, str]] = []

    def check(name: str, fn) -> None:
        try:
            fn()
            results.append((name, True, ""))
        except Exception as exc:  # report, keep going
            results.append((name, False, f"{type(exc).__name__}: {exc}"))

    def t_normalize() -> None:
        assert normalize_host("https://Example.COM:443/x") == "example.com"
        assert normalize_host("sub.example.com.") == "sub.example.com"
        assert normalize_host("203.0.113.7") == "203.0.113.7"
        for bad in ("", "localhost", "exa mple.com", "-bad.com"):
            try:
                normalize_host(bad)
            except ValueError:
                continue
            raise AssertionError(f"accepted invalid host {bad!r}")

    def t_scope() -> None:
        scope = ScopeManager(paths.scope_file)
        scope.allow, scope.deny = ["example.com"], ["admin.example.com"]
        assert scope.is_in_scope("example.com")
        assert scope.is_in_scope("api.example.com")
        assert not scope.is_in_scope("admin.example.com"), "denylist must win"
        assert not scope.is_in_scope("evilexample.com"), "suffix look-alike must be out"
        assert not scope.is_in_scope("example.com.evil.net")
        assert not scope.is_in_scope("203.0.113.7"), "default deny"
        assert ScopeManager.is_strict_subdomain("a.example.com", "example.com")
        assert not ScopeManager.is_strict_subdomain("example.com", "example.com")
        assert not ScopeManager.is_strict_subdomain("xexample.com", "example.com")

    def t_redirects() -> None:
        scope = ScopeManager(paths.scope_file)
        scope.allow, scope.deny = ["example.com"], []
        assert scope.validate_url("https://app.example.com/login")[0]
        assert not scope.validate_url("http://evil.net/")[0], "off-scope redirect"
        assert not scope.validate_url("https://app.example.com:8443/")[0], "port blocked"
        assert not scope.validate_url("ftp://app.example.com/")[0], "scheme blocked"
        assert not scope.validate_url("https://u:p@app.example.com/")[0], "credentials blocked"

    def t_store() -> None:
        store = Store(paths.db_file)
        sid = store.start_scan("example.com", "self-test", {})
        store.add_asset(sid, "subdomain", "a.example.com")
        store.add_subdomain(sid, "a.example.com", "crt.sh")
        store.add_subdomain(sid, "a.example.com", "crt.sh")  # dedupe
        assert len(store.scan_rows("subdomain_sources", sid)) == 1
        store.add_relation(sid, ("subdomain", "a.example.com"), "resolves_to", ("ip", "203.0.113.7"))
        assert store.relations_for("203.0.113.7", sid)
        store.finish_scan(sid, "completed")
        assert store.get_scan(sid)["status"] == "completed"
        store._execute("DELETE FROM scans WHERE id = ?", (sid,))
        assert store.scan_rows("assets", sid) == [], "foreign key cascade failed"
        store.close()

    def t_fingerprint() -> None:
        fp = FingerprintEngine().analyze(
            {"Server": "nginx/1.24.0", "X-Powered-By": "PHP/8.2.1"},
            '<link href="/wp-content/themes/x.css">')
        names = {t["name"]: t for t in fp}
        assert names["Nginx"]["version"] == "1.24.0" and names["Nginx"]["confidence"] == "high"
        assert names["PHP"]["version"] == "8.2.1"
        assert "WordPress" in names and "evidence" in names["WordPress"]

    def t_discovery_filter() -> None:
        scope = ScopeManager(paths.scope_file)
        scope.allow, scope.deny = ["example.com"], []
        assert scope.is_strict_subdomain("api.example.com", "example.com")
        assert not scope.is_strict_subdomain("api.example.org", "example.com")

    def t_settings() -> None:
        s = Settings(delay=0.0, concurrency=99, timeout=1)
        assert s.delay == 0.5 and s.concurrency == 5 and s.timeout == 3.0
        s.save(paths.config_file)
        assert Settings.load(paths.config_file).concurrency == 5

    def t_rate_limit() -> None:
        limiter = RateLimiter(0.05)
        t0 = time.monotonic()
        limiter.wait(); limiter.wait()
        assert time.monotonic() - t0 >= 0.045, "requests not spaced"

    def t_retry_after() -> None:
        assert parse_retry_after("7") == 7.0
        assert parse_retry_after(None) == 30.0
        assert parse_retry_after("9999") == 120.0

    def t_report() -> None:
        store = Store(paths.db_file)
        sid = store.start_scan("example.com", "self-test", {})
        store.add_asset(sid, "domain", "example.com")
        store.add_subdomain(sid, "www.example.com", "wordlist")
        store.add_dns(sid, {"host": "www.example.com", "rtype": "A",
                            "value": "203.0.113.7", "ttl": 300})
        store.add_tls(sid, {"host": "www.example.com", "port": 443, "sans": ["www.example.com"],
                            "days_left": 12, "sha256": "AA:BB", "tls_version": "TLSv1.3"})
        store.finish_scan(sid, "completed")
        out = ReportingEngine(store, paths).generate(sid)
        data = json.loads(out["json"].read_text(encoding="utf-8"))
        assert data["scan"]["target"] == "example.com"
        assert "Certificate expiry warnings" in out["markdown"].read_text(encoding="utf-8")
        assert out["subdomain_sources"].exists()
        store.close()

    for name, fn in [("Host normalisation", t_normalize), ("Scope enforcement", t_scope),
                     ("Redirect/URL validation", t_redirects), ("SQLite operations", t_store),
                     ("Technology fingerprinting", t_fingerprint),
                     ("Subdomain boundary filter", t_discovery_filter),
                     ("Settings persistence and clamping", t_settings),
                     ("Rate limiter spacing", t_rate_limit), ("Retry-After parsing", t_retry_after),
                     ("Report generation", t_report)]:
        check(name, fn)

    console = Console()
    console.print(Panel(f"{APP_NAME} self-test  ·  temp home: {tmp}", border_style="cyan"))
    failures = 0
    for name, ok, detail in results:
        failures += 0 if ok else 1
        mark = "[green]PASS[/green]" if ok else "[red]FAIL[/red]"
        console.print(f"  {mark}  {name} {detail}")
    console.print(f"\n{len(results) - failures}/{len(results)} checks passed")
    shutil.rmtree(tmp, ignore_errors=True)
    return 0 if failures == 0 else 1


# ---------------------------------------------------------------------------
# CLI / dashboard application
# ---------------------------------------------------------------------------
class EugyneApp:
    MENU = [
        "New Reconnaissance", "Subdomain Discovery", "DNS Intelligence", "IP Intelligence",
        "HTTP Analysis", "Technology Fingerprinting", "TLS Analysis", "Asset Explorer",
        "Scan History", "Generate Reports", "Settings", "Exit",
    ]

    def __init__(self, console: Console, paths: AppPaths) -> None:
        self.console = console
        self.paths = paths
        paths.ensure()
        self.settings = Settings.load(paths.config_file)
        self.scope = ScopeManager(paths.scope_file)
        self.store = Store(paths.db_file)
        self.reports = ReportingEngine(self.store, paths)
        if not paths.config_file.exists():
            self.settings.save(paths.config_file)
        if not paths.scope_file.exists():
            self.scope.save()

    # -- helpers -----------------------------------------------------------
    def _ensure_scope(self, host: str, interactive: bool = True) -> Optional[str]:
        try:
            return self.scope.assert_in_scope(host)
        except ScopeViolation:
            pass
        if not interactive:
            self.console.print(f"[red]Refused:[/red] {host} is not in the allowlist "
                               f"({self.paths.scope_file}). Default-deny scope.")
            return None
        self.console.print(Panel(
            f"{host} is not in the allowlist. Eugyne is default-deny.\n"
            "Adding it scopes the host and its subdomains (denylist still applies).",
            border_style="yellow"))
        if not Confirm.ask("Do you have written authorization to assess this target?", default=False):
            return None
        return self.scope.add_allow(host)

    def _run(self, target: str, stages: Iterable[str], module: str,
             hosts: Optional[List[str]] = None) -> Tuple[Optional[int], str]:
        orch = Orchestrator(self.settings, self.scope, self.store)
        result: Dict[str, Any] = {}
        worker = threading.Thread(
            target=lambda: result.update(zip(("sid", "status"),
                                             orch.run(target, stages, module, hosts))),
            daemon=True)
        if self.console.is_terminal:
            with Live(console=self.console, refresh_per_second=4, transient=False,
                      get_renderable=lambda: render_scan_view(orch.state, target, module)) as live:
                worker.start()
                try:
                    while worker.is_alive():
                        worker.join(0.25)
                except KeyboardInterrupt:
                    orch.request_stop()
                    worker.join(15)
                live.update(render_scan_view(orch.state, target, module))
        else:
            worker.start()
            worker.join()
        sid, status = result.get("sid"), result.get("status", "failed")
        style = {"completed": "green", "interrupted": "yellow"}.get(status, "red")
        self.console.print(f"Scan #{sid} finished: [{style}]{status}[/{style}]")
        return sid, status

    def _table(self, title: str, columns: List[str], rows: List[List[Any]]) -> Table:
        table = Table(title=title, box=box.ROUNDED, header_style="bold cyan", expand=True)
        for col in columns:
            table.add_column(col, overflow="fold")
        for row in rows:
            table.add_row(*[("" if v is None else str(v)) for v in row])
        return table

    def _report(self, sid: Optional[int]) -> None:
        if sid is None:
            return
        out = self.reports.generate(sid)
        self.console.print(f"[green]Report written:[/green] {out['markdown'].parent}")

    def _show_subdomains(self, sid: int) -> None:
        rows = self.store.scan_rows("subdomain_sources", sid)
        by_host: Dict[str, List[str]] = {}
        for r in rows:
            by_host.setdefault(r["host"], []).append(r["source"])
        self.console.print(self._table(
            f"Subdomains (scan #{sid})", ["Host", "Sources"],
            [[h, ", ".join(sorted(s))] for h, s in sorted(by_host.items())]))

    # -- menu actions ------------------------------------------------------
    def new_recon(self) -> None:
        target = Prompt.ask("Root domain (or IP) to assess")
        try:
            normalized = normalize_host(target)
        except ValueError as exc:
            self.console.print(f"[red]{exc}[/red]")
            return
        if self._ensure_scope(normalized) is None:
            self.console.print("[yellow]Out of scope; nothing was run.[/yellow]")
            return
        sid, _ = self._run(normalized, ALL_STAGES, "full-recon")
        if sid:
            self._show_subdomains(sid)
            self._report(sid)

    def subdomain_discovery(self) -> None:
        target = self._prompt_host("Root domain")
        if target is None:
            return
        sid, _ = self._run(target, ("discovery",), "subdomain-discovery")
        if sid:
            self._show_subdomains(sid)

    def dns_intel(self) -> None:
        host = self._prompt_host("Host")
        if host is None:
            return
        sid, _ = self._run(host, ("dns",), "dns", hosts=[host])
        if sid:
            rows = self.store.scan_rows("dns_records", sid)
            self.console.print(self._table(f"DNS records (scan #{sid})",
                                           ["Type", "Value", "TTL"],
                                           [[r["rtype"], r["value"], r["ttl"]] for r in rows]))

    def ip_intel(self) -> None:
        target = self._prompt_host("Host or IP")
        if target is None:
            return
        sid, _ = self._run(target, ("dns", "ip") if not is_ip(target) else ("ip",), "ip", hosts=[target])
        if sid:
            rows = self.store.scan_rows("ip_intel", sid)
            self.console.print(self._table(f"IP intelligence (scan #{sid})",
                                           ["IP", "ASN", "AS name", "Country", "Hosting", "CDN", "rDNS"],
                                           [[r["ip"], r["asn"], r["as_name"], r["country"],
                                             "yes" if r["hosting"] else "no", r["cdn"],
                                             r["rdns"]] for r in rows]))

    def http_analysis(self) -> None:
        mode = Prompt.ask("Mode: 1 = one host, 2 = paste many direct URLs", choices=["1", "2"], default="1")
        if mode == "2":
            self.http_urls()
            return
        host = self._prompt_host("Host")
        if host is None:
            return
        sid, _ = self._run(host, ("http",), "http", hosts=[host])
        if sid:
            rows = self.store.scan_rows("http_results", sid)
            self.console.print(self._table(
                f"HTTP analysis (scan #{sid})",
                ["Scheme", "Status", "Final URL", "ms", "Bytes", "Server", "Title", "API"],
                [[r["scheme"], r["status_code"] or r["error"], r["final_url"], r["response_ms"],
                  r["size_bytes"], r["server"], r["title"], "yes" if r["api_detected"] else "no"]
                 for r in rows]))

    @staticmethod
    def parse_entries(text: str) -> List[str]:
        """Split pasted text on any whitespace, comma or semicolon; strip junk around links."""
        out: List[str] = []
        for token in re.split(r"[\s,;]+", text):
            token = token.strip().strip("'\"<>()[]{}`").rstrip(".")
            if not token:
                continue
            if token not in out:
                out.append(token)
        return out

    def http_urls(self) -> None:
        self.console.print(Panel(
            "Paste links in any layout: one per line, or separated by spaces/commas.\n"
            "Scheme is optional: without it, https is tried first, then http.\n"
            "Finish with a line 'done' or two empty lines. Out-of-scope entries are reported, not fetched.",
            border_style="cyan"))
        lines: List[str] = []
        blanks = 0
        while True:
            try:
                line = input()
            except EOFError:
                break
            s = line.strip()
            if s.lower() in ("done", "fin", "end"):
                break
            if not s:
                blanks += 1
                if blanks >= 2:
                    break
                continue
            blanks = 0
            lines.append(s)
        entries = self.parse_entries("\n".join(lines))
        if not entries:
            self.console.print("[yellow]No entries found.[/yellow]")
            return
        self.console.print(f"Parsed {len(entries)} unique entr{'y' if len(entries) == 1 else 'ies'}.")
        orch = Orchestrator(self.settings, self.scope, self.store)
        result: Dict[str, Any] = {}
        worker = threading.Thread(target=lambda: result.update(
            zip(("sid", "status"), orch.run_urls(entries))), daemon=True)
        with Live(console=self.console, refresh_per_second=4, transient=False,
                  get_renderable=lambda: render_scan_view(orch.state, "pasted list", "urls")):
            worker.start()
            try:
                while worker.is_alive():
                    worker.join(0.25)
            except KeyboardInterrupt:
                orch.request_stop()
                worker.join(15)
        sid, status = result.get("sid"), result.get("status", "failed")
        self.console.print(f"Scan #{sid} finished: {status}")
        if sid:
            rows = self.store.scan_rows("http_results", sid)
            self.console.print(self._table(
                f"Results per entry (scan #{sid})",
                ["Entry", "Scheme", "Status", "Final URL", "ms", "Server", "Title", "Note"],
                [[r["url"], r["scheme"] or "-", r["status_code"] or "-", r["final_url"] or "-",
                  r["response_ms"], r["server"], r["title"], r["error"] or ""] for r in rows]))
            self._report(sid)

    def fingerprint(self) -> None:
        host = self._prompt_host("Host")
        if host is None:
            return
        sid, _ = self._run(host, ("http", "fingerprint"), "fingerprint", hosts=[host])
        if sid:
            rows = self.store.scan_rows("technologies", sid)
            self.console.print(self._table(f"Technologies (scan #{sid})",
                                           ["Technology", "Category", "Version", "Confidence", "Evidence"],
                                           [[r["name"], r["category"], r["version"], r["confidence"],
                                             r["evidence"]] for r in rows]))

    def tls_analysis(self) -> None:
        host = self._prompt_host("Host")
        if host is None:
            return
        sid, _ = self._run(host, ("tls",), "tls", hosts=[host])
        if sid:
            rows = self.store.scan_rows("tls_certs", sid)
            self.console.print(self._table(
                f"TLS (scan #{sid})",
                ["Host", "Version", "Issuer", "Subject", "Expires", "Days left", "SANs", "Error"],
                [[r["host"], r["tls_version"], r["issuer"], r["subject"], r["not_after"],
                  r["days_left"], ", ".join(json.loads(r["sans"] or "[]"))[:120], r["error"]]
                 for r in rows]))
            if rows and rows[0]["sha256"]:
                self.console.print(f"SHA-256 fingerprint: {rows[0]['sha256']}")

    def asset_explorer(self) -> None:
        term = Prompt.ask("Search assets (blank = recent)", default="")
        rows = self.store.search_assets(term)
        self.console.print(self._table("Assets", ["Scan", "Target", "Type", "Value", "First seen"],
                                       [[r["scan_id"], r["target"], r["kind"], r["value"], r["first_seen"]]
                                        for r in rows]))
        value = Prompt.ask("Show relationships for value (blank to skip)", default="")
        if value:
            rels = self.store.relations_for(value)
            self.console.print(self._table("Relationships", ["Scan", "Source", "Relation", "Target"],
                                           [[r["scan_id"], f"{r['src_kind']}:{r['src_value']}", r["relation"],
                                             f"{r['dst_kind']}:{r['dst_value']}"] for r in rels]))

    def scan_history(self) -> None:
        scans = self.store.list_scans()
        self.console.print(self._table("Scan history", ["ID", "Target", "Module", "Status", "Started"],
                                       [[s["id"], s["target"], s["module"], s["status"], s["started_at"]]
                                        for s in scans]))
        if not scans:
            return
        choice = Prompt.ask("Scan ID for details (blank to skip)", default="")
        if choice.isdigit() and self.store.get_scan(int(choice)):
            sid = int(choice)
            counts = self.store.scan_counts(sid)
            self.console.print(self._table(f"Counts for scan #{sid}", ["Table", "Rows"],
                                           [[k, v] for k, v in counts.items()]))
            for ev in reversed(self.store.scan_events(sid)):
                self.console.print(f"{ev['created_at']} [{ev['level']}] {ev['message']}")

    def generate_reports(self) -> None:
        default = self.store.latest_scan_id()
        if default is None:
            self.console.print("[yellow]No scans yet.[/yellow]")
            return
        sid = int(Prompt.ask("Scan ID", default=str(default)))
        if self.store.get_scan(sid) is None:
            self.console.print("[red]Unknown scan ID.[/red]")
            return
        self._report(sid)

    def settings_menu(self) -> None:
        while True:
            s = self.settings
            self.console.print(self._table("Settings", ["Key", "Value"], [
                ["delay range (s)", f"{s.delay} – {s.delay_max}"], ["concurrency", s.concurrency],
                ["timeout (s)", s.timeout], ["active wordlist", s.active_wordlist],
                ["wordlist path", s.wordlist_path or "(built-in)"],
                ["max wordlist labels", s.max_wordlist], ["max hosts", s.max_hosts],
                ["allowlist", ", ".join(self.scope.allow) or "(empty)"],
                ["denylist", ", ".join(self.scope.deny) or "(empty)"],
                ["config", str(self.paths.config_file)], ["scope file", str(self.paths.scope_file)],
            ]))
            opt = Prompt.ask("1 delay range  2 concurrency  3 timeout  4 toggle wordlist  5 wordlist path  "
                             "6 max wordlist  7 add allow  8 remove allow  9 add deny  10 remove deny  0 back",
                             default="0")
            if opt == "0":
                return
            try:
                if opt == "1":
                    s.delay = float(Prompt.ask("Minimum delay seconds (0.5–30)", default=str(s.delay)))
                    s.delay_max = float(Prompt.ask("Maximum delay seconds (≥ minimum)", default=str(s.delay_max)))
                elif opt == "2":
                    s.concurrency = int(Prompt.ask("Concurrency (1–5)", default=str(s.concurrency)))
                elif opt == "3":
                    s.timeout = float(Prompt.ask("Timeout seconds (3–60)", default=str(s.timeout)))
                elif opt == "4":
                    s.active_wordlist = not s.active_wordlist
                elif opt == "5":
                    path = Prompt.ask("Wordlist file (blank = built-in)", default=s.wordlist_path)
                    if path and not Path(path).expanduser().is_file():
                        self.console.print("[red]File not found.[/red]")
                        continue
                    s.wordlist_path = path
                elif opt == "6":
                    s.max_wordlist = int(Prompt.ask("Max labels (1–500)", default=str(s.max_wordlist)))
                elif opt == "7":
                    host = self.scope.add_allow(Prompt.ask("Host to allow"))
                    self.console.print(f"Allowed: {host}")
                    continue
                elif opt == "8":
                    self.scope.remove_allow(Prompt.ask("Allowlist entry to remove"))
                    continue
                elif opt == "9":
                    self.scope.add_deny(Prompt.ask("Host to deny"))
                    continue
                elif opt == "10":
                    self.scope.remove_deny(Prompt.ask("Denylist entry to remove"))
                    continue
                else:
                    continue
                s.clamp()
                s.save(self.paths.config_file)
                self.console.print("[green]Saved.[/green]")
            except ValueError as exc:
                self.console.print(f"[red]Invalid value: {exc}[/red]")

    def _prompt_host(self, label: str) -> Optional[str]:
        try:
            host = normalize_host(Prompt.ask(label))
        except ValueError as exc:
            self.console.print(f"[red]{exc}[/red]")
            return None
        return self._ensure_scope(host)

    # -- dispatch ----------------------------------------------------------
    def menu_table(self) -> Table:
        table = Table(box=box.HEAVY_HEAD, header_style="bold cyan", show_lines=False)
        table.add_column("#", justify="right", style="bold cyan")
        table.add_column("Action", style="bold")
        for i, label in enumerate(self.MENU, start=1):
            table.add_row(str(i), label)
        return table

    def run_menu(self) -> int:
        handlers = [self.new_recon, self.subdomain_discovery, self.dns_intel, self.ip_intel,
                    self.http_analysis, self.fingerprint, self.tls_analysis, self.asset_explorer,
                    self.scan_history, self.generate_reports, self.settings_menu]
        while True:
            self.console.print(self.menu_table())
            choice = Prompt.ask("Select", choices=[str(i) for i in range(1, 13)], show_choices=False)
            if choice == "12":
                return 0
            try:
                handlers[int(choice) - 1]()
            except KeyboardInterrupt:
                self.console.print("[yellow]Action interrupted; returning to menu.[/yellow]")
            except ScopeViolation as exc:
                self.console.print(f"[red]Scope violation:[/red] {exc}")

    def run_cli_target(self, target: str) -> int:
        try:
            host = normalize_host(target)
        except ValueError as exc:
            self.console.print(f"[red]{exc}[/red]")
            return 2
        if self._ensure_scope(host, interactive=False) is None:
            return 2
        sid, status = self._run(host, ALL_STAGES, "full-recon")
        if sid:
            self._show_subdomains(sid)
            self._report(sid)
        return 0 if status == "completed" else 130 if status == "interrupted" else 1

    def run_hosts_file(self, path: str) -> int:
        """Run the non-discovery stages against every host listed in a file (one per line)."""
        file_path = Path(path).expanduser()
        try:
            lines = file_path.read_text(encoding="utf-8").splitlines()
        except OSError as exc:
            self.console.print(f"[red]Cannot read {file_path}: {exc}[/red]")
            return 2
        hosts: List[str] = []
        skipped: List[str] = []
        for raw in lines:
            token = raw.split("#", 1)[0].strip()
            if not token:
                continue
            try:
                host = normalize_host(token)
            except ValueError:
                skipped.append(f"{token} (invalid)")
                continue
            if not self.scope.is_in_scope(host):
                skipped.append(f"{host} (out of scope)")
                continue
            if host not in hosts:
                hosts.append(host)
        for item in skipped:
            self.console.print(f"[yellow]Skipped:[/yellow] {item}")
        if not hosts:
            self.console.print("[red]No in-scope hosts to scan.[/red]")
            return 2
        if len(hosts) > self.settings.max_hosts:
            self.console.print(f"[yellow]Capping to max_hosts={self.settings.max_hosts}.[/yellow]")
        self.console.print(f"Scanning {len(hosts)} in-scope host(s) from {file_path.name}")
        label = f"bulk:{file_path.name}"
        sid, status = self._run(label, ("dns", "ip", "http", "fingerprint", "tls"),
                                "bulk", hosts=hosts)
        if sid:
            self._report(sid)
        return 0 if status == "completed" else 130 if status == "interrupted" else 1

    def close(self) -> None:
        self.store.close()


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="eugyne_conextion.py",
        description=f"{APP_NAME}: authorized reconnaissance and asset intelligence.",
        epilog=RESPONSIBLE_USE)
    parser.add_argument("--version", action="version", version=f"{APP_NAME} {VERSION}")
    parser.add_argument("--no-animation", action="store_true", help="skip the startup animation")
    parser.add_argument("--target", metavar="DOMAIN",
                        help="run full reconnaissance on an allowlisted domain, then exit")
    parser.add_argument("--hosts-file", metavar="FILE",
                        help="scan every in-scope host listed in FILE (one per line, # comments allowed)")
    parser.add_argument("--self-test", action="store_true",
                        help="run offline checks of scope, storage, parsing and reporting")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.self_test:
        return run_self_test()
    console = Console()

    def _terminate(signum, frame):  # treat SIGTERM like Ctrl+C for graceful stop
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, _terminate)

    app = EugyneApp(console, AppPaths())
    try:
        startup_animation(console, args.no_animation or args.target is not None)
        if args.hosts_file:
            return app.run_hosts_file(args.hosts_file)
        if args.target:
            return app.run_cli_target(args.target)
        return app.run_menu()
    except KeyboardInterrupt:
        console.print("\n[yellow]Interrupted. Running scans were marked interrupted; data kept.[/yellow]")
        return 130
    finally:
        app.close()


if __name__ == "__main__":
    sys.exit(main())


def main_entry() -> None:
    """Console-script entry point installed as `eugyne-conextion`."""
    sys.exit(main())
