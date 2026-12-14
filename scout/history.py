"""Account/server-scoped battle evidence, never raw traffic or inferred troops."""
from __future__ import annotations

import json
from pathlib import Path
import sqlite3
import threading
from typing import Any, Iterator

_ASSETS = Path(__file__).with_name("assets")
HERO_NAMES = json.loads((_ASSETS / "hero.json").read_text(encoding="utf-8"))
TROOP_NAMES = json.loads((_ASSETS / "troop_type.json").read_text(encoding="utf-8"))["全部"]


def _integer(value: Any) -> int | None:
    return value if type(value) is int and -(1 << 63) <= value < (1 << 63) else None


def basic_troop_type(value: Any) -> int | None:
    code = _integer(value)
    if code is not None and str(code) in TROOP_NAMES and code % 10 in (1, 2, 3):
        return code % 10
    return None


def map_troop_types(value: Any) -> list[int | None]:
    result: list[int | None] = [None] * 3
    if not isinstance(value, str):
        return result
    parts = value.strip().removesuffix(";").split(";")
    if len(parts) != 3:
        return result
    for i, part in enumerate(parts):
        fields = part.split(",")
        if len(fields) != 2:
            continue
        try:
            original, selected = map(int, fields)
        except ValueError:
            continue
        result[i] = original if selected == 0 and original in (1, 2, 3) else basic_troop_type(selected)
    return result


def report_troop_types(value: Any, attacker: bool) -> list[int | None]:
    if not isinstance(value, str):
        return [None] * 3
    fields = value.strip().removesuffix(",").split(",")
    if len(fields) != 4 or fields[0 if attacker else 3].strip() != "0":
        return [None] * 3
    result = []
    for position in ((1, 2, 3) if attacker else (2, 1, 0)):
        try:
            result.append(basic_troop_type(int(fields[position])))
        except ValueError:
            result.append(None)
    return result


def _heroes(value: Any) -> list[int | None]:
    if not isinstance(value, str):
        return [None] * 3
    parts = value.strip().removesuffix(";").split(";")
    if len(parts) != 3:
        return [None] * 3
    result = []
    for part in parts:
        try:
            hero = int(part.split(",", 1)[0])
            result.append(hero if hero > 0 else None)
        except ValueError:
            result.append(None)
    return result


def _reports(payload: Any) -> Iterator[dict]:
    # Iterative traversal also bounds direct callers, not only FrameStream users.
    stack = [(payload, 0)]
    visited = 0
    while stack and visited < 200_000:
        value, depth = stack.pop()
        visited += 1
        if depth > 64:
            continue
        if isinstance(value, dict):
            if "battle_id" in value:
                yield value
            else:
                stack.extend((child, depth + 1) for child in value.values())
        elif isinstance(value, list):
            stack.extend((child, depth + 1) for child in value)


class History:
    def __init__(self, path: Path):
        self._lock = threading.RLock()
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(str(path), check_same_thread=False)
        self._db.execute("PRAGMA foreign_keys=ON")
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.executescript("""
            CREATE TABLE IF NOT EXISTS reports (
                scope TEXT NOT NULL, battle INTEGER NOT NULL, seen INTEGER NOT NULL,
                PRIMARY KEY(scope,battle));
            CREATE TABLE IF NOT EXISTS lineups (
                scope TEXT NOT NULL, battle INTEGER NOT NULL, side INTEGER NOT NULL,
                name TEXT NOT NULL, heroes TEXT NOT NULL, types TEXT NOT NULL,
                conflict INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY(scope,battle,side),
                FOREIGN KEY(scope,battle) REFERENCES reports(scope,battle));
            CREATE INDEX IF NOT EXISTS lineup_player ON lineups(scope,name);
        """)

    def ingest(self, account_id: str, payload: Any) -> int:
        changed_reports = set()
        with self._lock, self._db:
            for report in _reports(payload):
                battle = _integer(report.get("battle_id"))
                if battle is None or battle <= 0:
                    continue
                seen = max(0, _integer(report.get("time")) or 0)
                old = self._db.execute("SELECT seen FROM reports WHERE scope=? AND battle=?",
                                       (account_id, battle)).fetchone()
                changed = old is None
                if old is None:
                    self._db.execute("INSERT INTO reports VALUES (?,?,?)", (account_id, battle, seen))
                elif seen > old[0]:
                    self._db.execute("UPDATE reports SET seen=? WHERE scope=? AND battle=?",
                                     (seen, account_id, battle))
                    changed = True
                for side, prefix in enumerate(("attack", "defend")):
                    name = report.get(prefix + "_name")
                    name = name if isinstance(name, str) else ""
                    heroes = _heroes(report.get(prefix + "_all_hero_info"))
                    types = report_troop_types(report.get(prefix + "_hero_type"), side == 0)
                    previous = self._db.execute(
                        "SELECT name,heroes,types,conflict FROM lineups WHERE scope=? AND battle=? AND side=?",
                        (account_id, battle, side)).fetchone()
                    if previous is None:
                        self._db.execute("INSERT INTO lineups VALUES (?,?,?,?,?,?,0)",
                                         (account_id, battle, side, name, json.dumps(heroes), json.dumps(types)))
                        continue
                    old_name, old_heroes, old_types, conflict = previous
                    merged_heroes, merged_types = json.loads(old_heroes), json.loads(old_types)
                    if name and old_name and name != old_name:
                        conflict = 1
                    for current, observed in ((merged_heroes, heroes), (merged_types, types)):
                        for i, value in enumerate(observed):
                            if value is not None:
                                if current[i] is not None and current[i] != value:
                                    conflict = 1
                                elif current[i] is None:
                                    current[i] = value
                    merged = (old_name or name, json.dumps(merged_heroes), json.dumps(merged_types), conflict)
                    if merged != previous:
                        self._db.execute(
                            "UPDATE lineups SET name=?,heroes=?,types=?,conflict=? WHERE scope=? AND battle=? AND side=?",
                            (*merged, account_id, battle, side))
                        changed = True
                if changed:
                    changed_reports.add(battle)
        return len(changed_reports)

    def candidates(self, account_id: str, player_name: str, troop_types: list) -> dict:
        if len(troop_types) != 3 or any(type(t) is not int or t not in (1, 2, 3)
                                        for t in troop_types if t is not None):
            raise ValueError("troop_types must contain three basic types or nulls")
        matched = sum(t is not None for t in troop_types)
        result = {"candidates": [], "matched_positions": matched, "total_candidates": 0,
                  "unfiltered": matched == 0}
        if not isinstance(player_name, str) or not player_name.strip():
            return result
        groups: dict[tuple, dict] = {}
        with self._lock:
            rows = self._db.execute("""
                SELECT l.battle,r.seen,l.heroes,l.types FROM lineups l
                JOIN reports r ON r.scope=l.scope AND r.battle=l.battle
                WHERE l.scope=? AND l.name=? AND l.conflict=0
            """, (account_id, player_name))
            for battle, seen, raw_heroes, raw_types in rows:
                heroes, historical = tuple(json.loads(raw_heroes)), json.loads(raw_types)
                if any(hero is None for hero in heroes):
                    continue
                if any(live is not None and live != old for live, old in zip(troop_types, historical)):
                    continue
                item = groups.get(heroes)
                if item is None:
                    item = groups[heroes] = {"types": historical, "seen": seen, "reports": set()}
                if (seen, sum(v is not None for v in historical), tuple(v or 0 for v in historical)) > (
                    item["seen"], sum(v is not None for v in item["types"]), tuple(v or 0 for v in item["types"])):
                    item["seen"], item["types"] = seen, historical
                item["reports"].add(battle)
        result["total_candidates"] = len(groups)
        ranked = sorted(groups.items(), key=lambda pair: (-pair[1]["seen"], -len(pair[1]["reports"]), pair[0]))
        result["candidates"] = [
            {"heroes": [HERO_NAMES.get(str(hero), f"#{hero}") for hero in heroes],
             "troop_types": item["types"], "last_seen": item["seen"], "report_count": len(item["reports"])}
            for heroes, item in ranked[:3]
        ]
        return result

    def count(self, account_id: str) -> int:
        with self._lock:
            return self._db.execute("SELECT COUNT(*) FROM reports WHERE scope=?", (account_id,)).fetchone()[0]

    def delete_account(self, account_id: str) -> None:
        # Match the entire account prefix, not a LIKE pattern or another account.
        prefix = account_id + ':server:'
        with self._lock, self._db:
            for table in ('lineups', 'reports'):
                self._db.execute(f'DELETE FROM {table} WHERE scope=? OR substr(scope,1,?)=?',
                                 (account_id, len(prefix), prefix))

    def close(self) -> None:
        with self._lock:
            self._db.close()
