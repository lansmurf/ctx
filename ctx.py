#!/usr/bin/env python3
import argparse
import datetime
import glob
import hashlib
import json
import os
import re
import socket
import sqlite3
import subprocess
import sys

try:
    import fcntl
except ImportError:
    fcntl = None

try:
    import msvcrt
except ImportError:
    msvcrt = None

CONFIG_PATH = os.path.expanduser(os.environ.get("CTX_CONFIG") or "~/.config/ctx/config.json")
DEFAULT_STORE = os.path.expanduser("~/.local/share/ctx")
DEFAULT_STATE = os.path.expanduser("~/.local/state/ctx")
DEFAULT_LIVE_CMDS = ("ssh", "kubectl", "scp", "rsync", "helm", "terraform", "docker")
IGNORED_PREFIXES = frozenset({"UTF", "SHA", "ISO", "RFC", "ARM", "AMD", "WIN", "MAC", "HTTP", "TLS", "SSL", "TCP", "UDP"})

HOST = re.compile(r"\b(?:[a-z][a-z0-9]*(?:-[a-z0-9]+)*-(\d{2,})|[a-z][a-z0-9]*(\d{3,}))\b")
TICKET = re.compile(r"\b([A-Za-z]{2,6})-(\d{1,6})\b")
BRANCH_TICKET = re.compile(r"(?i)(?<![a-z0-9])([a-z]{2,6})-(\d{2,6})(?!\d)")
ENTRY = re.compile(r"(?m)^(?=\d{4}-\d{2}-\d{2}\b)")
DATED = re.compile(r"^(\d{4}-\d{2}-\d{2})(?:[ T](\d{2}:\d{2})(?::\d{2})?Z?)?[.:]?\s+(.*)", re.S)
STATED = re.compile(r"verdict[^.\n]*?\b(ruled out|confirmed|inconclusive)\b", re.I)
KINDS = ("experiment", "decision", "change", "access", "fact")
VERDICTS = {"ruled out": "ruled_out", "confirmed": "confirmed", "inconclusive": "inconclusive"}
WORD = re.compile(r"^[A-Za-z][A-Za-z_]*$")


def load_config():
    try:
        with open(CONFIG_PATH, encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_config(cfg):
    os.makedirs(os.path.dirname(CONFIG_PATH), exist_ok=True)
    tmp = f"{CONFIG_PATH}.{os.getpid()}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)
        f.write("\n")
    os.replace(tmp, CONFIG_PATH)


def paths():
    cfg = load_config()
    store = os.path.expanduser(os.environ.get("CTX_DIR") or cfg.get("store_dir") or DEFAULT_STORE)
    logs = os.path.expanduser(os.environ.get("CTX_LOG_DIR") or os.path.join(store, "log"))
    findings = os.path.expanduser(os.environ.get("CTX_FINDINGS_DIR") or cfg.get("findings_dir") or os.path.join(store, "findings"))
    memory = os.path.expanduser(os.environ.get("CTX_MEMORY_DIR") or cfg.get("memory_dir") or os.path.join(store, "memory"))
    state = os.path.expanduser(os.environ.get("CTX_STATE_DIR") or cfg.get("state_dir") or DEFAULT_STATE)
    return cfg, store, logs, findings, memory, state


def ticket_prefixes(cfg):
    raw = os.environ.get("CTX_TICKET_PREFIX") or cfg.get("ticket_prefix") or ""
    if isinstance(raw, list):
        return [str(x).strip().upper() for x in raw if str(x).strip()]
    return [x.strip().upper() for x in str(raw).split(",") if x.strip()]


def live_pattern(cfg):
    raw = os.environ.get("CTX_LIVE_CMDS") or cfg.get("live_commands")
    if isinstance(raw, list):
        cmds = [str(x).strip() for x in raw if str(x).strip()]
    elif isinstance(raw, str) and raw.strip():
        cmds = [x.strip() for x in raw.split(",") if x.strip()]
    else:
        cmds = list(DEFAULT_LIVE_CMDS)
    alt = "|".join(re.escape(c) for c in cmds)
    return re.compile(rf"(?:^|[;&|(\n])\s*(?:\w+=\S+\s+)*(?:{alt})\s[^\n;&|]*")


def short(text):
    return hashlib.sha1(text.encode("utf-8")).hexdigest()[:7]


def guess(text):
    head = text[:200].lower()
    found = [(head.find(k), k) for k in KINDS if k in head]
    kind = min(found)[1] if found else None
    stated = STATED.search(text)
    verdict = VERDICTS[stated.group(1).lower()] if stated else next((v for k, v in VERDICTS.items() if k in head), None)
    if verdict and not kind:
        kind = "experiment"
    return kind, verdict


def extract_ticket(source, prefixes):
    if not source:
        return None
    if prefixes:
        pat = re.compile(r"(?i)(?<![a-z])(" + "|".join(re.escape(p) for p in prefixes) + r")-?(\d{1,6})(?!\d)")
        m = pat.search(source)
        return f"{m.group(1).upper()}-{m.group(2)}" if m else None
    for m in BRANCH_TICKET.finditer(source):
        prefix = m.group(1).upper()
        if prefix not in IGNORED_PREFIXES:
            return f"{prefix}-{m.group(2)}"
    return None


def branch(cwd=None):
    try:
        cmd = ["git", "-C", cwd, "branch", "--show-current"] if cwd else ["git", "branch", "--show-current"]
        return subprocess.run(cmd, capture_output=True, text=True, timeout=3).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def ticket_here(cwd=None):
    cfg = load_config()
    prefixes = ticket_prefixes(cfg)
    explicit = os.environ.get("CTX_TICKET", "").strip()
    if explicit:
        return explicit.upper()
    target = cwd or os.getcwd()
    for source in (branch(target), os.path.basename(target), target):
        found = extract_ticket(source, prefixes)
        if found:
            return found
    return None


def shard(logs):
    host = socket.gethostname().split(".")[0].lower()
    host = re.sub(r"[^a-z0-9_-]", "-", host) or "local"
    return os.path.join(logs, f"{host}-{datetime.datetime.now(datetime.timezone.utc):%Y-%m}.jsonl")


def git(store, *args):
    return subprocess.run(["git", "-C", store, *args], capture_output=True, text=True, stdin=subprocess.DEVNULL)


def has_git_remote(store):
    if not os.path.isdir(os.path.join(store, ".git")):
        return False
    res = git(store, "remote", "get-url", "origin")
    return res.returncode == 0 and bool(res.stdout.strip())


class FileLock:
    def __init__(self, path):
        self.path = path
        self.fh = None

    def __enter__(self):
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        self.fh = open(self.path, "a+")
        if fcntl:
            fcntl.flock(self.fh, fcntl.LOCK_EX)
        elif msvcrt:
            self.fh.seek(0)
            msvcrt.locking(self.fh.fileno(), msvcrt.LK_LOCK, 1)
        return self

    def __exit__(self, exc_type, exc, tb):
        try:
            if fcntl:
                fcntl.flock(self.fh, fcntl.LOCK_UN)
            elif msvcrt:
                self.fh.seek(0)
                msvcrt.locking(self.fh.fileno(), msvcrt.LK_UNLCK, 1)
        finally:
            self.fh.close()


def spawn_background_sync(path, label):
    cmd = [sys.executable, os.path.realpath(__file__), "sync", "--quiet", "--label", label]
    if path:
        cmd += ["--path", path]
    kwargs = {"stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
    if os.name == "nt":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) | getattr(subprocess, "DETACHED_PROCESS", 0)
    else:
        kwargs["start_new_session"] = True
    try:
        subprocess.Popen(cmd, **kwargs)
    except OSError:
        pass


def sync(path=None, label="context", wait=False, quiet=False):
    _, store, logs, _, _, state = paths()
    if os.environ.get("CTX_NO_SYNC") or os.environ.get("CTX_LOG_DIR"):
        return
    if not has_git_remote(store):
        if wait and not quiet:
            print("local only (no git origin remote configured)")
        return
    if not wait:
        spawn_background_sync(path, label)
        return
    os.makedirs(state, exist_ok=True)
    out = []
    with FileLock(os.path.join(state, "sync.lock")):
        target_paths = [path] if path else sorted(glob.glob(os.path.join(logs, "*.jsonl")))
        for p in target_paths:
            if not os.path.exists(p):
                continue
            git(store, "add", "--", p)
            out.append(git(store, "commit", "-q", "--only", "-m", f"context: {label}", "--", p))
        for _ in range(3):
            out.append(git(store, "pull", "-q", "--no-rebase", "--no-edit"))
            push = git(store, "push", "-q")
            out.append(push)
            if push.returncode == 0:
                break
    failed = [r for r in out[-2:] if r.returncode]
    if failed:
        with open(os.path.join(state, "sync.log"), "a", encoding="utf-8") as f:
            f.write(f"{datetime.datetime.now().isoformat()} {failed[-1].args[3:]} {failed[-1].stderr.strip()[:300]}\n")
    if not quiet:
        print("synced" if not failed else f"sync failed: {failed[-1].stderr.strip()[:200]}")


def append(record, push=True):
    _, _, logs, _, _, _ = paths()
    path = shard(logs)
    os.makedirs(logs, exist_ok=True)
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps({k: v for k, v in record.items() if v}, ensure_ascii=False) + "\n")
    if push:
        sync(path, record.get("ticket") or "context")


def log_records(logs):
    rows, edits = [], []
    for path in sorted(glob.glob(os.path.join(logs, "*.jsonl"))):
        with open(path, encoding="utf-8") as f:
            for line_text in f:
                line_text = line_text.strip()
                if not line_text:
                    continue
                record = json.loads(line_text)
                if "amend" in record or "retract" in record:
                    edits.append(record)
                else:
                    record["source"] = "log"
                    edits = [e for e in edits if e.get("retract") != record["id"]]
                    rows.append(record)
    return rows, edits


def finding_rows(findings):
    rows = []
    if not os.path.isdir(findings):
        return rows
    for path in sorted(glob.glob(os.path.join(findings, "*.md"))):
        if os.path.islink(path) or path.endswith("-design.md"):
            continue
        m = TICKET.search(os.path.basename(path))
        ticket = f"{m.group(1).upper()}-{m.group(2)}" if m else None
        with open(path, encoding="utf-8") as f:
            content = f.read()
        for entry in ENTRY.split(content):
            entry = entry.strip()
            if not entry or (entry.startswith("#") and "\n" not in entry):
                continue
            d = DATED.match(entry)
            at = (d.group(1) + (f"T{d.group(2)}Z" if d.group(2) else "")) if d else None
            text = d.group(3) if d else entry
            kind, verdict = guess(text)
            rows.append({
                "id": short(path + entry), "at": at, "ticket": ticket, "kind": kind, "verdict": verdict,
                "text": text, "source": "findings", "path": path,
            })
    return rows


def memory_rows(memory):
    rows = []
    if not os.path.isdir(memory):
        return rows
    for path in sorted(glob.glob(os.path.join(memory, "*.md"))):
        if os.path.basename(path) == "MEMORY.md":
            continue
        with open(path, encoding="utf-8") as f:
            body = f.read()
        m = re.match(r"---\n(.*?)\n---\n(.*)", body, re.S)
        desc = re.search(r"^description:\s*(.*)$", m.group(1), re.M) if m else None
        text = ((desc.group(1).strip() + "\n\n") if desc else "") + (m.group(2).strip() if m else body.strip())
        rows.append({
            "id": short(path), "at": None, "ticket": None, "kind": "fact", "verdict": None,
            "topics": os.path.basename(path)[:-3].replace("-", " "), "text": text, "source": "memory", "path": path,
        })
    return rows


def database():
    _, _, logs, findings, memory, _ = paths()
    db = sqlite3.connect(":memory:")
    db.row_factory = sqlite3.Row
    db.execute("""create table events (id text primary key, at text, ticket text, kind text, verdict text,
        topics text, text text, source text, path text, session text, agent text, cwd text,
        supersedes text, hidden_by text)""")
    db.execute("create virtual table search using fts5(id unindexed, ticket, topics, text, tokenize='porter unicode61')")
    cols = ("id", "at", "ticket", "kind", "verdict", "topics", "text", "source", "path", "session", "agent", "cwd",
            "supersedes")
    logged, edits = log_records(logs)
    for row in logged + finding_rows(findings) + memory_rows(memory):
        db.execute(f"insert or replace into events ({','.join(cols)}) values ({','.join('?' * len(cols))})",
                   [row.get(c) for c in cols])
    db.execute("update events set ticket = upper(trim(ticket)) where ticket is not null")
    for edit in edits:
        if "amend" in edit:
            for col in ("kind", "verdict", "topics", "ticket"):
                if edit.get(col):
                    db.execute(f"update events set {col} = ? where id like ?",
                               (None if edit[col] == "none" else edit[col], edit["amend"] + "%"))
        else:
            db.execute("update events set hidden_by = ? where id like ?",
                       ("retracted: " + edit.get("reason", ""), edit["retract"] + "%"))
    db.execute("""update events set hidden_by = 'superseded by ' || (select e2.id from events e2 where e2.supersedes = events.id)
        where exists (select 1 from events e2 where e2.supersedes = events.id)""")
    db.execute("insert into search select id, ticket, topics, text from events")
    return db


def line(row, width):
    tag = "/".join(x for x in (row["kind"], row["verdict"]) if x)
    head = " ".join(x for x in (row["id"], (row["at"] or "")[:10], row["ticket"] or row["source"], tag) if x)
    text = " ".join(row["text"].split())
    return f"{head}  {text[:width]}{'…' if len(text) > width else ''}"


def select(db, terms, filters, limit, any_term=False, show_hidden=False, newest=False):
    where, params = [], []
    words = [t for t in terms if WORD.match(t)]
    exact = [t for t in terms if t and not WORD.match(t)]
    if words:
        where.append("search match ?")
        params.append((" OR " if any_term else " AND ").join(f'"{t}"' for t in words))
    literal = [("instr(lower(e.text || ' ' || coalesce(e.topics, '')), ?) > 0", t.lower()) for t in exact]
    if literal:
        where.append("(" + (" or " if any_term else " and ").join(c for c, _ in literal) + ")")
        params += [p for _, p in literal]
    for col, value in filters.items():
        if value:
            where.append(f"e.{col} = ? collate nocase")
            params.append(value)
    if not show_hidden:
        where.append("e.hidden_by is null")
    order = "e.at desc" if newest or not words else "bm25(search, 0, 4, 4, 1)"
    sql = f"""select e.* from events e join search on search.id = e.id
        {'where ' + ' and '.join(where) if where else ''} order by {order} limit ?"""
    return db.execute(sql, params + [limit]).fetchall()


def cmd_init(args):
    cfg = load_config()
    store = os.path.abspath(os.path.expanduser(args.dir or cfg.get("store_dir") or DEFAULT_STORE))
    os.makedirs(os.path.join(store, "log"), exist_ok=True)
    cfg["store_dir"] = store
    if args.ticket_prefix is not None:
        prefixes = [p.strip().upper() for p in args.ticket_prefix.split(",") if p.strip()]
        if prefixes:
            cfg["ticket_prefix"] = prefixes
        else:
            cfg.pop("ticket_prefix", None)
    if args.live_cmds is not None:
        cmds = [c.strip() for c in args.live_cmds.split(",") if c.strip()]
        if cmds:
            cfg["live_commands"] = cmds
        else:
            cfg.pop("live_commands", None)
    if args.git or args.remote:
        if not os.path.isdir(os.path.join(store, ".git")):
            git(store, "init", "-q")
        attrs_path = os.path.join(store, ".gitattributes")
        existing = open(attrs_path, encoding="utf-8").read() if os.path.exists(attrs_path) else ""
        if "log/*.jsonl merge=union" not in existing:
            with open(attrs_path, "a", encoding="utf-8") as f:
                if existing and not existing.endswith("\n"):
                    f.write("\n")
                f.write("log/*.jsonl merge=union\n")
        if args.remote:
            if git(store, "remote", "get-url", "origin").returncode == 0:
                git(store, "remote", "set-url", "origin", args.remote)
            else:
                git(store, "remote", "add", "origin", args.remote)
    save_config(cfg)
    print(f"initialized store at {store}")
    print(f"config saved to {CONFIG_PATH}")


def cmd_add(args):
    text = " ".join(args.text).strip() if args.text else sys.stdin.read().strip()
    if not text:
        sys.exit("ctx add: no text")
    if text.startswith("-"):
        sys.exit("ctx add: the text starts with a flag; put flags before the quoted text")
    ticket = (args.ticket or "").strip().upper() or ticket_here()
    if not ticket and not args.no_ticket:
        sys.exit("ctx add: no ticket in the branch or directory; pass -t PROJ-123, or -g for a fact that belongs to none")
    kind, verdict = guess(text)
    for flag, k, v in (("ruled_out", "experiment", "ruled_out"), ("confirmed", "experiment", "confirmed"),
                       ("decision", "decision", None), ("mutation", "change", None), ("fact", "fact", None)):
        if getattr(args, flag):
            kind, verdict = k, v or verdict
    at = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%MZ")
    row = {
        "id": short(at + (ticket or "") + text), "at": at, "text": text, "ticket": ticket, "kind": kind, "verdict": verdict,
        "topics": args.topics,
        "session": os.environ.get("CLAUDE_CODE_SESSION_ID") or os.environ.get("CODEX_THREAD_ID") or os.environ.get("CTX_SESSION_ID"),
        "agent": os.environ.get("TMUX_PANE") or os.environ.get("TERM_SESSION_ID"),
        "cwd": os.getcwd(), "supersedes": args.supersedes,
    }
    append(row)
    print(row["id"], ticket or "no ticket", "/".join(x for x in (kind, verdict) if x))


def cmd_amend(args):
    append({"amend": args.id, "kind": args.kind, "verdict": args.verdict, "topics": args.topics, "ticket": args.ticket})


def cmd_retract(args):
    db = database()
    rows = db.execute("select * from events where id like ?", (args.id + "%",)).fetchall()
    if len(rows) != 1:
        sys.exit(f"ctx retract: {len(rows)} rows match {args.id}")
    append({"retract": rows[0]["id"], "reason": " ".join(args.reason),
            "at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%MZ")})
    print("retracted", line(rows[0], 100))


def cmd_q(args):
    filters = {c: getattr(args, c) for c in ("ticket", "kind", "verdict", "source")}
    db = database()
    rows = select(db, args.terms, filters, args.n, args.any, args.all, args.newest)
    if not rows and any(" " in t for t in args.terms):
        args.terms = [w for t in args.terms for w in t.split()]
        rows = select(db, args.terms, filters, args.n, args.any, args.all, args.newest)
    for row in rows:
        print(line(row, args.width))
    if not rows:
        print("nothing found")
        return
    count = {}
    for row in select(db, args.terms, filters, 200, args.any, args.all, args.newest):
        if row["ticket"]:
            count[row["ticket"]] = count.get(row["ticket"], 0) + 1
    top = sorted(count.items(), key=lambda kv: -kv[1])[:4]
    if len(count) > 1 and not args.ticket:
        print("Tickets: " + ", ".join(f"{t} ({n})" for t, n in top) + ". Whole ticket: ctx brief <ticket>.")


def brief(db, subject, n=6, width=150, only=None):
    is_ticket = bool(TICKET.fullmatch(subject)) and bool(
        db.execute("select 1 from events where ticket = ? collate nocase limit 1", (subject,)).fetchone()
    )
    terms, filters = ([], {"ticket": subject}) if is_ticket else ([subject], {})
    sections = (("Ruled out", {"verdict": "ruled_out"}), ("Confirmed", {"verdict": "confirmed"}),
                ("Decisions", {"kind": "decision"}), ("Changes to live systems", {"kind": "change"}),
                ("Facts", {"kind": "fact"}))
    out = []
    for title, extra in sections:
        if only and title not in only:
            continue
        rows = select(db, terms, {**filters, **extra}, n, newest=True)
        if rows:
            out.append(f"{title}, newest first:")
            out += ["  " + line(row, width) for row in rows]
    if out:
        out.append("Full text: ctx show <id>. More: ctx q <words> or ctx q -t <ticket>.")
    return "\n".join(out)


def cmd_brief(args):
    print(brief(database(), args.subject, args.n, args.width) or f"nothing recorded for {args.subject}")


def event():
    try:
        return json.load(sys.stdin)
    except ValueError:
        return {}


def session_brief_text(ev):
    cwd = ev.get("cwd") or os.getcwd()
    found = ticket_here(cwd)
    db = database()
    if not found and ev.get("session_id"):
        row = db.execute("select ticket from events where session = ? and ticket is not null order by at desc limit 1",
                         (ev["session_id"],)).fetchone()
        found = row["ticket"] if row else None
    text = brief(db, found) if found else ""
    if not text:
        return ""
    return f"Context store, {found}. Recorded by earlier sessions; a ruled-out item is never rerun unless a new fact reopens it.\n{text}"


def touch_brief_text(ev):
    cfg, _, _, _, _, state = paths()
    command = (ev.get("tool_input") or {}).get("command") or ""
    live_re = live_pattern(cfg)
    if not isinstance(command, str) or not live_re.search(command):
        return ""
    prefixes = {p.lower() for p in ticket_prefixes(cfg)}
    keys = []
    for live in live_re.finditer(command):
        for m in HOST.finditer(live.group(0).lower()):
            token = m.group(0)
            if prefixes and "-" in token and token.split("-", 1)[0] in prefixes:
                continue
            digits = m.group(1) or m.group(2)
            key = digits if len(digits) >= 4 else token
            if key not in keys:
                keys.append(key)
    seen = os.path.join(state, "seen", re.sub(r"[^A-Za-z0-9_-]", "_", ev.get("session_id") or "none"))
    os.makedirs(seen, exist_ok=True)
    fresh = [k for k in keys if not os.path.exists(os.path.join(seen, k))][:2]
    if not fresh:
        return ""
    db = database()
    parts = []
    for key in fresh:
        open(os.path.join(seen, key), "w", encoding="utf-8").close()
        text = brief(db, key, 4, 140, ("Ruled out", "Changes to live systems"))
        if text:
            parts.append(f"Recorded earlier about {key} (context store; verify a fact before relying on it):\n{text}")
    return "\n\n".join(parts)


def hook_session(ev):
    text = session_brief_text(ev)
    if text:
        print(text)


def hook_touch(ev):
    text = touch_brief_text(ev)
    if text:
        print(json.dumps({"hookSpecificOutput": {"hookEventName": "PostToolUse", "additionalContext": text}}))


def _agy_pending(ev):
    _, _, _, _, _, state = paths()
    name = re.sub(r"[^A-Za-z0-9_-]", "_", ev.get("conversationId") or "none")
    return os.path.join(state, "agy", name)


def _agy_inject(text):
    print(json.dumps({"injectSteps": [{"systemMessage": {"systemMessage": text}}]} if text else {}))


def hook_agy_session(ev):
    text = session_brief_text({"session_id": ev.get("conversationId"), "cwd": ev.get("cwd")})
    _agy_inject(text)


def hook_agy_touch(ev):
    command = ((ev.get("toolCall") or {}).get("args") or {}).get("CommandLine") or ""
    text = touch_brief_text({"session_id": ev.get("conversationId"), "cwd": ev.get("cwd"), "tool_input": {"command": command}})
    if text:
        path = _agy_pending(ev)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "a", encoding="utf-8") as f:
            f.write(text + "\n\n")
    print("{}")


def hook_agy_turn(ev):
    path = _agy_pending(ev)
    try:
        with open(path, encoding="utf-8") as f:
            text = f.read().strip()
        os.remove(path)
    except OSError:
        text = ""
    _agy_inject(text)


def cmd_hook(args):
    handlers = {
        "session": hook_session,
        "touch": hook_touch,
        "agy-session": hook_agy_session,
        "agy-touch": hook_agy_touch,
        "agy-turn": hook_agy_turn,
    }
    handlers[args.which](event())


def cmd_sync(args):
    sync(path=args.path, label=args.label, wait=True, quiet=args.quiet)


def cmd_show(args):
    db = database()
    for ident in args.ids:
        row = db.execute("select * from events where id like ?", (ident + "%",)).fetchone()
        if not row:
            print(f"{ident}: not found")
            continue
        print(json.dumps({k: row[k] for k in row.keys() if k != "text" and row[k]}, ensure_ascii=False))
        print(row["text"])
        print()


def cmd_sql(args):
    for row in database().execute(" ".join(args.sql)).fetchall():
        print("\t".join("" if v is None else " ".join(str(v).split())[:args.width] for v in row))


class Count:
    def __init__(self, out):
        self.out, self.n = out, 0

    def write(self, text):
        self.n += len(text)
        return self.out.write(text)

    def flush(self):
        self.out.flush()


def used(args, chars):
    if args.cmd in ("stats", "sync", "init"):
        return
    _, _, _, _, _, state = paths()
    os.makedirs(state, exist_ok=True)
    with open(os.path.join(state, "usage.jsonl"), "a", encoding="utf-8") as f:
        f.write(json.dumps({
            "at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%MZ"),
            "cmd": args.cmd + (":" + args.which if args.cmd == "hook" else ""),
            "out": chars,
            "session": os.environ.get("CLAUDE_CODE_SESSION_ID") or os.environ.get("CODEX_THREAD_ID") or os.environ.get("CTX_SESSION_ID"),
        }) + "\n")


def cmd_stats(args):
    _, _, logs, _, _, state = paths()
    rows, _ = log_records(logs)
    sizes = sorted(len(r["text"]) for r in rows)
    sessions = {r.get("session") for r in rows if r.get("session")}
    print(f"written: {len(rows)} rows from {len(sessions)} sessions; median {sizes[len(sizes) // 2] if sizes else 0} chars, longest {sizes[-1] if sizes else 0}")
    kinds = {}
    for r in rows:
        key = "/".join(x for x in (r.get("kind"), r.get("verdict")) if x) or "unflagged"
        kinds[key] = kinds.get(key, 0) + 1
    print("  " + ", ".join(f"{k} {v}" for k, v in sorted(kinds.items(), key=lambda kv: -kv[1])))
    path = os.path.join(state, "usage.jsonl")
    use = [json.loads(line_text) for line_text in open(path, encoding="utf-8")] if os.path.exists(path) else []
    by = {}
    for u in use:
        c = by.setdefault(u["cmd"], [0, 0, 0])
        c[0] += 1
        c[1] += u["out"]
        c[2] += 1 if u["out"] else 0
    print("read on this machine (calls, calls with output, chars out):")
    for cmd, (n, chars, hit) in sorted(by.items()):
        print(f"  {cmd}: {n}, {hit}, {chars}")


def main():
    p = argparse.ArgumentParser(prog="ctx", description="Append-only context store: one sentence in, keyword search out.")
    sub = p.add_subparsers(dest="cmd", required=True)

    i = sub.add_parser("init", help="initialize store directory, config and optional git sync")
    i.add_argument("dir", nargs="?", help=f"store directory (default: {DEFAULT_STORE})")
    i.add_argument("--git", action="store_true", help="initialize git repo with union merge driver for log/*.jsonl")
    i.add_argument("--remote", help="git origin URL for background sync across machines")
    i.add_argument("--ticket-prefix", help="comma-separated ticket prefixes to detect from branches (e.g. ENG,OPS)")
    i.add_argument("--live-cmds", help="comma-separated command names watched by hook touch")
    i.set_defaults(fn=cmd_init)

    a = sub.add_parser("add", help="store one finding; text from arguments or stdin")
    a.add_argument("text", nargs="*")
    a.add_argument("-r", "--ruled-out", action="store_true", help="an experiment that ruled its hypothesis out")
    a.add_argument("-c", "--confirmed", action="store_true", help="an experiment that confirmed its hypothesis")
    a.add_argument("-d", "--decision", action="store_true", help="a decision by the user, in the user's words")
    a.add_argument("-m", "--mutation", action="store_true", help="a manual change to a live system")
    a.add_argument("-f", "--fact", action="store_true", help="how a system behaves or where something lives")
    a.add_argument("-t", "--ticket")
    a.add_argument("-g", "--no-ticket", action="store_true", help="belongs to no ticket")
    a.add_argument("--topics")
    a.add_argument("--supersedes")
    a.set_defaults(fn=cmd_add)

    m = sub.add_parser("amend", help="set kind, verdict, topics or ticket on any row")
    m.add_argument("id")
    m.add_argument("-t", "--ticket")
    m.add_argument("-k", "--kind", choices=KINDS)
    m.add_argument("-v", "--verdict", choices=sorted(VERDICTS.values()))
    m.add_argument("--topics")
    m.set_defaults(fn=cmd_amend)

    x = sub.add_parser("retract", help="hide a row that turned out wrong or was reversed, with the reason")
    x.add_argument("id")
    x.add_argument("reason", nargs="+")
    x.set_defaults(fn=cmd_retract)

    q = sub.add_parser("q", help="search: every term must match; a term with digits or punctuation matches literally")
    q.add_argument("terms", nargs="*")
    q.add_argument("-t", "--ticket")
    q.add_argument("-k", "--kind")
    q.add_argument("-v", "--verdict")
    q.add_argument("-s", "--source", choices=("log", "findings", "memory"))
    q.add_argument("-n", type=int, default=12)
    q.add_argument("--width", type=int, default=170)
    q.add_argument("--any", action="store_true", help="match any term")
    q.add_argument("--newest", action="store_true", help="newest first")
    q.add_argument("--all", action="store_true", help="include retracted and superseded rows")
    q.set_defaults(fn=cmd_q)

    b = sub.add_parser("brief", help="what is ruled out, confirmed, decided and changed for a ticket, host or term")
    b.add_argument("subject")
    b.add_argument("-n", type=int, default=6)
    b.add_argument("--width", type=int, default=150)
    b.set_defaults(fn=cmd_brief)

    h = sub.add_parser("hook", help="session/touch hooks for Claude Code, Codex, and Antigravity CLI")
    h.add_argument("which", choices=("session", "touch", "agy-session", "agy-touch", "agy-turn"))
    h.set_defaults(fn=cmd_hook)

    y = sub.add_parser("sync", help="commit the log files, pull and push")
    y.add_argument("--path", help=argparse.SUPPRESS)
    y.add_argument("--label", default="context", help=argparse.SUPPRESS)
    y.add_argument("--quiet", action="store_true", help=argparse.SUPPRESS)
    y.set_defaults(fn=cmd_sync)

    s = sub.add_parser("show", help="full text and metadata of rows, by id prefix")
    s.add_argument("ids", nargs="+")
    s.set_defaults(fn=cmd_show)

    r = sub.add_parser("sql", help="run SQL over tables events and search")
    r.add_argument("sql", nargs="+")
    r.add_argument("--width", type=int, default=120)
    r.set_defaults(fn=cmd_sql)

    t = sub.add_parser("stats", help="how much is written and read, from the local usage log")
    t.set_defaults(fn=cmd_stats)

    args = p.parse_args()
    before = sys.stdout
    sys.stdout = Count(before)
    try:
        args.fn(args)
    finally:
        used(args, sys.stdout.n)
        sys.stdout = before


if __name__ == "__main__":
    main()
