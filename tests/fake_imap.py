"""A small in-memory IMAP server, enough for what the agent does.

It answers like imaplib does (('OK', [...]) tuples), keeps UIDs, UIDVALIDITY
and flags per folder, honours read-only selects (EXAMINE), and records what
was done so tests can assert on it, e.g. that nothing ever ran a plain
EXPUNGE or wrote to a folder opened read-only.
"""
from __future__ import annotations

import re
import time
from datetime import datetime, timedelta, timezone
from email import message_from_bytes
from email.utils import format_datetime

_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def make_msg(subject: str, sender: str = "Shop <news@shop.example>", body: str = "Hello there.",
             message_id: str | None = None, received: list[str] | None = None,
             headers: dict | None = None) -> bytes:
    lines = [f"Received: {r}" for r in (received or [])]
    lines += [
        f"From: {sender}",
        "To: user@test.local",
        f"Subject: {subject}",
        f"Message-ID: {message_id or f'<{abs(hash((subject, body, time.time())))}@test>'}",
        f"Date: {format_datetime(datetime.now(timezone.utc))}",
    ]
    lines += [f"{k}: {v}" for k, v in (headers or {}).items()]
    return ("\r\n".join(lines) + "\r\n\r\n" + body + "\r\n").encode()


def _unquote(name: str) -> str:
    if len(name) >= 2 and name[0] == name[-1] == '"':
        return re.sub(r"\\(.)", r"\1", name[1:-1])
    return name


class Folder:
    def __init__(self, name: str, flags: str = "", uidvalidity: int = 1000):
        self.name, self.flags, self.uidvalidity = name, flags, uidvalidity
        self.uidnext = 1
        self.msgs: dict[int, dict] = {}

    def add(self, raw: bytes, flags=(), date: datetime | None = None) -> int:
        uid = self.uidnext
        self.uidnext += 1
        self.msgs[uid] = {"raw": raw, "flags": set(flags), "date": date or datetime.now(timezone.utc)}
        return uid


class FakeServer:
    def __init__(self, caps=("IMAP4REV1", "MOVE", "UIDPLUS")):
        self.caps = tuple(caps)
        self.folders: dict[str, Folder] = {}
        self.create("INBOX")
        self.create("spam", "\\Junk")
        self.plain_expunges = 0
        self.writes: list[tuple[str, str]] = []      # (folder, command) of every write
        self.selects: list[tuple[str, bool]] = []    # (folder, readonly)
        self.logins = 0
        self.refuse_login: bytes | None = None   # set to make LOGIN fail with this text

    def create(self, name: str, flags: str = "") -> Folder:
        self.folders[name] = Folder(name, flags, uidvalidity=1000 + len(self.folders))
        return self.folders[name]

    def add(self, folder: str, raw: bytes, **kw) -> int:
        return self.folders[folder].add(raw, **kw)

    def subjects(self, folder: str) -> list[str]:
        return [message_from_bytes(m["raw"])["Subject"] for m in self.folders[folder].msgs.values()]

    def flags(self, folder: str) -> list[set]:
        return [m["flags"] for m in self.folders[folder].msgs.values()]

    def move(self, src: str, uid: int, dst: str) -> int:
        """Move a message by hand, as a mail client would."""
        m = self.folders[src].msgs.pop(uid)
        return self.folders[dst].add(m["raw"], m["flags"], m["date"])

    def connect(self, host, port=993, **kw) -> "FakeConn":
        return FakeConn(self)


class FakeConn:
    def __init__(self, server: FakeServer):
        self.server = server
        self.capabilities = ("IMAP4REV1",)   # more after login, as on real servers
        self.selected: Folder | None = None
        self.readonly = False
        self._untagged: dict[str, list] = {}

    # -- session
    def login(self, user, password):
        self.server.logins += 1
        if self.server.refuse_login:
            import imaplib
            raise imaplib.IMAP4.error(self.server.refuse_login)
        return "OK", [b"LOGIN completed"]

    def shutdown(self):
        pass

    def capability(self):
        return "OK", [" ".join(self.server.caps).encode()]

    def logout(self):
        return "BYE", [b"bye"]

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.logout()

    def list(self, directory='""', pattern="*"):
        return "OK", [f'({f.flags or "\\HasNoChildren"}) "/" "{f.name}"'.encode()
                      for f in self.server.folders.values()]

    def select(self, mailbox="INBOX", readonly=False):
        folder = self.server.folders.get(_unquote(mailbox))
        if folder is None:
            return "NO", [b"Mailbox does not exist"]
        self.selected, self.readonly = folder, readonly
        self.server.selects.append((folder.name, readonly))
        self._untagged = {"UIDVALIDITY": [str(folder.uidvalidity).encode()],
                          "UIDNEXT": [str(folder.uidnext).encode()]}
        return "OK", [str(len(folder.msgs)).encode()]

    def response(self, code):
        return code, self._untagged.pop(code, [None])

    def expunge(self):
        self._write("EXPUNGE")
        self.server.plain_expunges += 1
        for uid in [u for u, m in self.selected.msgs.items() if "\\Deleted" in m["flags"]]:
            del self.selected.msgs[uid]
        return "OK", [None]

    # -- UID commands
    def _write(self, cmd):
        if self.readonly:
            raise AssertionError(f"{cmd} on {self.selected.name}, which was opened read-only")
        self.server.writes.append((self.selected.name, cmd))

    def uid(self, command, *args):
        cmd = command.upper()
        folder = self.selected
        if cmd == "SEARCH":
            return "OK", [" ".join(str(u) for u in self._search([a for a in args if a is not None])).encode()]
        if cmd == "FETCH":
            m = folder.msgs.get(int(args[0]))
            if m is None:
                return "OK", [None]
            if "PEEK" not in args[1].upper():
                self._write("FETCH")
                m["flags"].add("\\Seen")
            raw = m["raw"]
            return "OK", [(f"1 (UID {args[0]} BODY[] {{{len(raw)}}}".encode(), raw), b")"]
        if cmd == "MOVE":
            if "MOVE" not in self.server.caps:
                return "BAD", [b"Unknown command"]
            self._write("MOVE")
            dest = self.server.folders.get(_unquote(args[1]))
            m = folder.msgs.get(int(args[0]))
            if dest is None or m is None:
                return "NO", [b"move failed"]
            del folder.msgs[int(args[0])]
            dest.add(m["raw"], m["flags"], m["date"])
            return "OK", [None]
        if cmd == "COPY":
            self._write("COPY")
            dest = self.server.folders.get(_unquote(args[1]))
            m = folder.msgs.get(int(args[0]))
            if dest is None or m is None:
                return "NO", [b"copy failed"]
            dest.add(m["raw"], m["flags"], m["date"])
            return "OK", [None]
        if cmd == "STORE":
            self._write("STORE")
            m = folder.msgs.get(int(args[0]))
            if m is not None and args[1].upper().startswith("+FLAGS"):
                m["flags"] |= set(args[2].strip("()").split())
            return "OK", [None]
        if cmd == "EXPUNGE":
            if "UIDPLUS" not in self.server.caps:
                return "BAD", [b"Unknown command"]
            self._write("UID EXPUNGE")
            uid = int(args[0])
            if "\\Deleted" in folder.msgs.get(uid, {}).get("flags", ()):
                del folder.msgs[uid]
            return "OK", [None]
        raise NotImplementedError(cmd)

    def _search(self, criteria: list[str]) -> list[int]:
        msgs = self.selected.msgs
        key = criteria[0].upper()
        if key == "ALL":
            return sorted(msgs)
        if key == "UID":
            lo = int(criteria[1].split(":")[0])
            found = [u for u in sorted(msgs) if u >= lo]
            # RFC 3501: "n:*" always matches the highest UID, even below n.
            return found or ([max(msgs)] if msgs else [])
        if key == "SINCE":
            d, mon, y = criteria[1].split("-")
            since = datetime(int(y), _MONTHS.index(mon) + 1, int(d), tzinfo=timezone.utc)
            return sorted(u for u, m in msgs.items() if m["date"] >= since)
        if key == "HEADER":
            name, value = criteria[1], _unquote(criteria[2])
            return sorted(u for u, m in msgs.items()
                          if value.lower() in (message_from_bytes(m["raw"]).get(name) or "").lower())
        raise NotImplementedError(criteria)


def days_ago(n: int) -> datetime:
    return datetime.now(timezone.utc) - timedelta(days=n)
