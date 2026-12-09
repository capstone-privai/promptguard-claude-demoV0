"""데모 전용: 시연 세션에서 온 이벤트(프롬프트, 도구 출력)를 메모리에만 잠깐 들고 있어요.

- 최근 LIMIT(50)개만 보관하고, 서버가 꺼지면 사라져요. 파일이나 로그에 쓰지 않아요.
- 번호는 실제 세션(Native Mod)처럼 이벤트를 넘어 이어져요: 같은 값은 같은 placeholder, 종류마다 따로 세요.
- 합성 프로젝트(sample-protected-project) 시연에만 써요.
- Final Guard의 실제 판정: 런처가 쓰는 감사 기록(guard-audit.jsonl)을 따라 읽어 이벤트에 붙여요(GuardAudit,
  guard_verdicts). 그 파일에는 원문이 없고 요청마다 판정, 이유, 종류, 개수, 시각만 있어요.
"""

from __future__ import annotations

import json
import re
import threading
import time
from collections import deque
from datetime import datetime
from pathlib import Path
from typing import Any

LIMIT = 50
# Native Mod의 SHORT_REMASK: 이보다 짧은 값은 앞뒤가 영문·숫자·밑줄이 아닐 때만 다시 가려요.
SHORT_REMASK = 8
WORD_CHAR = "[A-Za-z0-9_]"
# 같은 프롬프트를 Mod가 연달아 두 번 검사할 때 이벤트를 하나로 봐요.
SAME_PROMPT_SECONDS = 2.0


def type_name(value: str | None) -> str:
    return re.sub(r"[^A-Z0-9_]", "_", str(value or "CREDENTIAL").upper()) or "CREDENTIAL"


def utf16_len(text: str) -> int:
    return len(text.encode("utf-16-le")) // 2


class Ledger:
    """세션 금고: 값 → placeholder. Native Mod의 placeholder()와 remaskText()에서 번호와 다시 가리기 규칙만 따라 해요.

    따라 하지 않는 것: 값 일부만 나온 경우의 [TYPE_N_PART], 공개 접두어 표, 비밀 파일 미리 읽기.
    """

    def __init__(self) -> None:
        self.by_value: dict[str, str] = {}
        self.counters: dict[str, int] = {}

    def placeholder(self, raw: str, kind: str | None) -> str:
        known = self.by_value.get(raw)
        if known:
            return known
        name = type_name(kind)
        self.counters[name] = self.counters.get(name, 0) + 1
        self.by_value[raw] = f"[{name}_{self.counters[name]}]"
        return self.by_value[raw]

    def remask(self, text: str, taken: list[tuple[int, int]]) -> list[tuple[int, int, str]]:
        """탐지기가 이번에 못 찾았어도 금고에 있는 값이 나온 자리(코드 포인트 위치). 긴 값부터, 겹치면 건너뛰어요."""
        used = list(taken)
        found: list[tuple[int, int, str]] = []
        for raw in sorted(self.by_value, key=len, reverse=True):
            if raw not in text:
                continue
            pattern = re.escape(raw)
            if utf16_len(raw) < SHORT_REMASK:
                pattern = f"(?<!{WORD_CHAR}){pattern}(?!{WORD_CHAR})"
            for match in re.finditer(pattern, text):
                start, end = match.span()
                if any(start < b and a < end for a, b in used):
                    continue
                used.append((start, end))
                found.append((start, end, self.by_value[raw]))
        return sorted(found)

    def cover(self, text: str) -> str:
        """제목처럼 짧은 글에서 금고에 있는 값을 placeholder로 바꿔요."""
        out = text
        for start, end, placeholder in reversed(self.remask(text, [])):
            out = out[:start] + placeholder + out[end:]
        return out


GUARD_ROWS_KEPT = 500
GUARD_ENDPOINT = "/v1/messages"


def parse_guard_row(line: bytes) -> dict[str, Any] | None:
    """감사 기록 한 줄에서 화면에 쓸 것만 꺼내요: 시각, 판정, 이유, 종류, 개수. 모델 요청이 아니면 None."""
    try:
        row = json.loads(line.decode("utf-8"))
        if not isinstance(row, dict) or row.get("endpoint") != GUARD_ENDPOINT or row.get("decision") not in ("allow", "block"):
            return None
        at = datetime.fromisoformat(str(row["timestamp"]).replace("Z", "+00:00")).timestamp()
    except (ValueError, KeyError, UnicodeDecodeError):
        return None
    types = row.get("finding_types") if isinstance(row.get("finding_types"), list) else []
    count = row.get("finding_count")
    return {
        "at": at,
        "decision": row["decision"],
        "reason": re.sub(r"[^A-Z0-9_]", "", str(row.get("reason") or ""))[:48],
        # 종류 이름 모양인 것만 받아요. 이 줄의 다른 글자는 화면으로 가지 않아요.
        "finding_types": sorted({type_name(t) for t in types if isinstance(t, str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9_ ]{0,31}", t)}),
        "finding_count": count if isinstance(count, int) and not isinstance(count, bool) and count >= 0 else 0,
    }


class GuardAudit:
    """guard-audit.jsonl에 새로 붙는 줄만 따라 읽어요. 서버가 뜨기 전에 있던 줄(지난 세션)은 건너뛰어요."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self.lock = threading.Lock()
        self.rows: deque[dict[str, Any]] = deque(maxlen=GUARD_ROWS_KEPT)
        self.tail = b""
        try:
            self.offset = self.path.stat().st_size
        except OSError:
            self.offset = 0

    def poll(self) -> list[dict[str, Any]]:
        with self.lock:
            try:
                size = self.path.stat().st_size
                if size < self.offset:  # 파일이 새로 만들어졌어요
                    self.offset, self.tail = 0, b""
                if size > self.offset:
                    with self.path.open("rb") as handle:
                        handle.seek(self.offset)
                        chunk = handle.read(size - self.offset)
                    self.offset += len(chunk)
                    lines = (self.tail + chunk).split(b"\n")
                    self.tail = lines.pop()  # 아직 다 안 쓰인 줄은 다음에 읽어요
                    for line in lines:
                        row = parse_guard_row(line)
                        if row is not None:
                            self.rows.append(row)
            except OSError:
                pass
            return list(self.rows)


def guard_verdicts(events: list[tuple[int, float]], rows: list[dict[str, Any]]) -> dict[int, dict[str, Any] | None]:
    """이벤트마다 그 이벤트를 실어 간 요청의 실제 판정. 아직 요청이 없으면 None.

    한 턴에 도구 출력이 여러 개여도 요청은 하나라서, 직전 요청 뒤에 온 이벤트는 모두 다음 요청의 판정을 같이 받아요.
    다음 이벤트가 오기 전에 요청이 여러 개였으면(제목 만들기, 다시 시도) 그중 하나라도 막혔을 때 차단이에요.
    events는 (번호, 도착 시각), rows는 parse_guard_row의 결과예요.
    """
    out: dict[int, dict[str, Any] | None] = {}
    group: list[int] = []
    decided: list[dict[str, Any]] = []

    def close() -> None:
        verdict = None
        if decided:
            blocked = [row for row in decided if row["decision"] == "block"]
            first = (blocked or decided)[0]
            verdict = {
                "decision": "block" if blocked else "allow",
                "requests": len(decided),
                "blocked": len(blocked),
                "reason": first["reason"],
                "finding_types": sorted({kind for row in blocked for kind in row["finding_types"]}),
                "finding_count": sum(row["finding_count"] for row in blocked),
                "at_ms": round(first["at"] * 1000),
            }
        for event_id in group:
            out[event_id] = verdict

    # 같은 시각이면 이벤트가 먼저예요(요청은 이벤트를 받은 뒤에 나가요).
    timeline = sorted([(at, 0, event_id, None) for event_id, at in events] + [(row["at"], 1, 0, row) for row in rows], key=lambda item: item[:3])
    for _at, kind, event_id, row in timeline:
        if kind == 0:
            if decided:
                close()
                group, decided = [], []
            group.append(event_id)
        elif group:
            decided.append(row)
    close()
    return out


class Event:
    __slots__ = ("id", "kind", "tool", "title", "text", "received", "result", "scan_ms", "ready_ms")

    def __init__(self, event_id: int, kind: str, tool: str | None, title: str, text: str, received: float) -> None:
        self.id, self.kind, self.tool, self.title, self.text, self.received = event_id, kind, tool, title, text, received
        self.result: dict[str, Any] | None = None
        self.scan_ms: float | None = None
        self.ready_ms: float | None = None

    def head(self) -> dict[str, Any]:
        return {"id": self.id, "kind": self.kind, "tool": self.tool, "title": self.title}


class LiveSession:
    """이벤트 목록과 금고. 검사는 받은 순서대로 한 스레드(server.py의 worker)가 해서 번호가 세션 순서를 따라요."""

    def __init__(self, limit: int = LIMIT) -> None:
        self.changed = threading.Condition()
        self.events: deque[Event] = deque(maxlen=limit)
        self.pending: deque[Event] = deque()
        self.ledger = Ledger()
        self.next_id = 1
        self.epoch = 1
        self.connected = False
        self.last_seen: float | None = None
        self.closed = False

    def touch(self) -> None:
        with self.changed:
            self.connected = True
            self.last_seen = time.time()

    def session(self, state: str, detail: str) -> None:
        with self.changed:
            self.last_seen = time.time()
            if state == "end":
                self.connected = False
                return
            self.connected = True
            # /clear와 압축은 같은 프로세스라 Mod의 금고가 그대로예요. 새로 띄운 세션만 번호를 1부터 다시 세요.
            if detail in ("clear", "compact"):
                return
            if self.events or self.pending or self.ledger.by_value:
                self.epoch += 1
                self.events.clear()
                self.pending.clear()
                self.ledger = Ledger()
            self.changed.notify_all()

    def feed(self, text: str) -> None:
        """화면에 띄우지 않는 글(CLAUDE.md, 자동 컨텍스트, 대화 기록, 도구 결과의 조각)을 검사 줄에만 넣어요.

        실제 세션에서는 Mod가 이런 글에서 가린 값이 번호를 먼저 가져가요. 그래서 같은 순서로 검사해 금고에만
        반영하고, 글은 검사 뒤 바로 버려요(이벤트 목록에 들어가지 않아요)."""
        with self.changed:
            now = time.time()
            self.connected = True
            self.last_seen = now
            self.pending.append(Event(0, "context", None, "", text, now))
            self.changed.notify_all()

    def add(self, kind: str, tool: str | None, title: str, text: str) -> int:
        with self.changed:
            now = time.time()
            self.connected = True
            self.last_seen = now
            last = self.events[-1] if self.events else None
            if kind == "prompt" and last and last.kind == "prompt" and last.text == text and now - last.received < SAME_PROMPT_SECONDS:
                return last.id
            event = Event(self.next_id, kind, tool, title, text, now)
            self.next_id += 1
            self.events.append(event)
            self.pending.append(event)
            self.changed.notify_all()
            return event.id

    def shown_title(self, event: Event) -> str:
        """화면에 보일 제목. 명령이나 검색어는 복원된 원래 값이 들어 있을 수 있어서, 그 이벤트의 검사가 끝나
        금고가 앞 이벤트들을 다 알게 된 뒤에만 (값을 placeholder로 바꿔) 보여 줘요. 그 전에는 도구 이름만요."""
        if event.result is None and event.tool not in (None, "Read", "Glob"):
            return event.tool or ""
        return self.ledger.cover(event.title)

    def after(self, number: int) -> dict[str, Any]:
        with self.changed:
            now = time.time()
            rows = [{**e.head(), "title": self.shown_title(e), "text": e.text, "ready": e.result is not None,
                     "received_ms": round(e.received * 1000)} for e in self.events if e.id > number]
            return {"ok": True, "connected": self.connected, "epoch": self.epoch, "last_id": self.next_id - 1,
                    "idle_seconds": None if self.last_seen is None else round(now - self.last_seen, 1), "events": rows}

    def times(self) -> list[tuple[int, float]]:
        """들고 있는 이벤트의 (번호, 도착 시각). Final Guard의 요청 기록과 맞춰 볼 때 써요."""
        with self.changed:
            return [(event.id, event.received) for event in self.events]

    def take(self, timeout: float = 0.5) -> tuple[Event, Ledger] | None:
        """다음에 검사할 이벤트와 그 세션의 금고. worker만 불러요."""
        with self.changed:
            if not self.pending and not self.closed:
                self.changed.wait(timeout)
            return (self.pending.popleft(), self.ledger) if self.pending and not self.closed else None

    def finish(self, event: Event, result: dict[str, Any], scan_ms: float) -> None:
        with self.changed:
            event.result, event.scan_ms = result, scan_ms
            event.ready_ms = round((time.time() - event.received) * 1000, 1)
            self.changed.notify_all()

    def result(self, event_id: int, timeout: float) -> tuple[str, Event | None]:
        """("ready", event), 목록에 없으면 ("missing", None), 시간 안에 검사가 안 끝나면 ("pending", event)."""
        deadline = time.monotonic() + timeout
        with self.changed:
            while True:
                event = next((e for e in self.events if e.id == event_id), None)
                if event is None:
                    return "missing", None
                if event.result is not None:
                    return "ready", event
                left = deadline - time.monotonic()
                if left <= 0 or self.closed:
                    return "pending", event
                self.changed.wait(left)

    def close(self) -> None:
        with self.changed:
            self.closed = True
            self.events.clear()
            self.pending.clear()
            self.ledger = Ledger()
            self.changed.notify_all()
