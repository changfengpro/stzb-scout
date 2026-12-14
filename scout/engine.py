"""Connection-local reconnaissance state built only from observed game evidence."""
from __future__ import annotations

from dataclasses import dataclass, field
import threading
import time
from typing import Any

from .history import History, TROOP_NAMES, map_troop_types

_EXPIRY = 7200
_MAX_CONNECTIONS = 32
_MAX_OBJECTS = 20_000
_LOGIN_WARNING = "登录游戏后才能按服务器隔离匹配历史阵容"


def _int(value: Any, default: int = 0) -> int:
    return value if type(value) is int else default


def _at(value: Any, index: int, default: Any = None) -> Any:
    return value[index] if isinstance(value, list) and len(value) > index else default


def _table(login: Any, name: str) -> list:
    tables = _at(_at(login, 4), 0)
    if isinstance(tables, list):
        for table in tables:
            rows = _at(table, 1)
            if _at(table, 0) == name and isinstance(rows, list):
                return rows
    return []


def _identity(login: Any, server_names: dict[int, str]) -> dict | None:
    if _at(login, 0) != 1:
        return None
    player_id = _int(_at(_at(login, 1), 0))
    server_id = _int(_at(login, 5))
    if player_id <= 0 or server_id <= 0:
        return None
    for row in _table(login, "Tb_user"):
        name = _at(row, 6)
        if _at(row, 0) == player_id and isinstance(name, str) and name.strip():
            server_name = server_names.get(server_id)
            for param in _table(login, "Tb_sys_param"):
                value = _at(param, 1)
                if _at(param, 0) == 34 and isinstance(value, str) and value.strip():
                    server_name = value.strip()
            return {"player_id": player_id, "player_name": name.strip(),
                    "server_id": server_id, "server_name": server_name}
    return None


@dataclass
class _Connection:
    last_seen: float
    identity: dict | None = None
    server_names: dict[int, str] = field(default_factory=dict)
    viewed: int | None = None
    order: int = 0
    last_map: int | None = None
    marches: dict[int, dict] = field(default_factory=dict)
    names: dict[int, str] = field(default_factory=dict)
    unions: dict[int, int] = field(default_factory=dict)
    owners: dict[int, int] = field(default_factory=dict)
    skipped_history: bool = False
    bounded: bool = False


def _bound(mapping: dict) -> bool:
    over = len(mapping) - _MAX_OBJECTS
    if over > 0:
        for _ in range(over):
            del mapping[next(iter(mapping))]
        return True
    return False


class Engine:
    def __init__(self, history: History, account_id: str):
        self._history = history
        self._account_id = account_id
        self._lock = threading.RLock()
        self._connections: dict[str, _Connection] = {}
        self._selected: str | None = None

    def open(self, connection_id: str) -> None:
        with self._lock:
            # IDs may be reused after a gateway reconnect; never retain old login/map.
            self._connections[connection_id] = _Connection(time.time())
            if self._selected is None:
                self._selected = connection_id
            if len(self._connections) > _MAX_CONNECTIONS:
                oldest = min((key for key in self._connections if key != connection_id),
                             key=lambda key: self._connections[key].last_seen)
                del self._connections[oldest]
                if self._selected == oldest:
                    self._selected = connection_id

    def close(self, connection_id: str) -> None:
        with self._lock:
            self._connections.pop(connection_id, None)
            if self._selected == connection_id:
                self._selected = None

    def _scope(self, state: _Connection) -> str | None:
        if state.identity is None:
            return None
        return self._account_id + ":server:" + str(state.identity["server_id"])

    def observe(self, connection_id: str, protocol_id: int, payload: Any,
                now: float | None = None) -> None:
        now = time.time() if now is None else now
        with self._lock:
            state = self._connections.get(connection_id)
            if state is None:
                return  # Observations cannot resurrect a closed gateway connection.
            if now - state.last_seen >= _EXPIRY:
                state = self._connections[connection_id] = _Connection(now)
            state.last_seen = now
            if protocol_id == 99991:
                server_names = state.server_names
                # Even failed/unsupported relogins remove the previous account's data.
                state = self._connections[connection_id] = _Connection(now, server_names=server_names)
                for row in _table(payload, "Tb_sys_server_info"):
                    sid, name = _int(_at(row, 0)), _at(row, 2)
                    if sid > 0 and isinstance(name, str) and name.strip():
                        state.server_names[sid] = name.strip()
                _bound(state.server_names)
                state.identity = _identity(payload, state.server_names)
                self._selected = connection_id
                return
            if protocol_id == 99992:
                server = _at(payload, 9)
                if isinstance(server, dict):
                    sid, name = _int(server.get("server_id")), server.get("name")
                    if sid > 0 and isinstance(name, str) and name.strip():
                        state.server_names[sid] = name.strip()
                        _bound(state.server_names)
                        if state.identity and state.identity["server_id"] == sid and not state.identity["server_name"]:
                            state.identity["server_name"] = name.strip()
                return
            if protocol_id == 21:
                if isinstance(payload, list) and len(payload) == 2 and all(
                    type(n) is int and 1 <= n <= 2000 for n in payload
                ):
                    state.viewed = payload[0] * 10000 + payload[1]
                    self._selected = connection_id
                return
            if protocol_id == 92:
                scope = self._scope(state)
                if scope is None:
                    state.skipped_history = True
                else:
                    self._history.ingest(scope, payload)
                return
            if protocol_id not in (5026, 5028) or not isinstance(payload, list) or len(payload) != 34:
                return
            order = _int(payload[18])
            if protocol_id == 5028 and 0 < order < state.order:
                return
            if order > 0:
                state.order = order
            state.last_map = int(now)
            if self._selected is None:
                self._selected = connection_id
            self._expire_marches(state, now)
            chunks = payload[14]
            if isinstance(chunks, dict):
                for coordinate, chunk in chunks.items():
                    try:
                        coordinate = int(coordinate)
                    except (ValueError, TypeError):
                        continue
                    if not isinstance(chunk, dict) or "0" not in chunk:
                        continue
                    city = chunk["0"]
                    if city is None:
                        state.owners[coordinate] = 0
                    elif isinstance(city, list) and len(city) >= 3 and type(city[2]) is int:
                        state.owners[coordinate] = city[2]
            if isinstance(payload[1], dict):
                for player, fields in payload[1].items():
                    try:
                        player = int(player)
                    except (ValueError, TypeError):
                        continue
                    name, union = _at(fields, 0), _at(fields, 2)
                    if isinstance(name, str) and name:
                        state.names[player] = name
                    if type(union) is int:
                        state.unions[player] = union
            if isinstance(payload[7], list):
                for army in payload[7]:
                    if type(army) is int:
                        state.marches.pop(army, None)
            if isinstance(payload[6], dict):
                for army, fields in payload[6].items():
                    try:
                        army = int(army)
                    except (ValueError, TypeError):
                        continue
                    if not isinstance(fields, list) or not fields or type(fields[0]) is not int:
                        continue
                    army_state = fields[0]
                    if army_state not in (1, 6):
                        state.marches.pop(army, None)
                        continue
                    if len(fields) < 32:
                        continue
                    player, origin, target, starts, arrives = map(_int, fields[1:6])
                    if player <= 0 or origin <= 0 or target <= 0 or (
                        army_state == 1 and (origin == target or starts <= 0 or starts > now + 5
                                            or arrives <= now or arrives <= starts)
                    ):
                        state.marches.pop(army, None)
                        continue
                    state.marches[army] = {
                        "army_id": army, "state": army_state, "player_id": player,
                        "origin": origin, "target": target, "starts_at": starts,
                        "arrives_at": arrives, "observed_at": int(now),
                        "troop_types": map_troop_types(fields[16]),
                    }
            for mapping in (state.marches, state.names, state.unions, state.owners):
                state.bounded = _bound(mapping) or state.bounded

    @staticmethod
    def _expire_marches(state: _Connection, now: float) -> None:
        expired = [key for key, march in state.marches.items()
                   if now - march["observed_at"] >= _EXPIRY or (
                       march["state"] == 1 and march["arrives_at"] <= now)]
        for key in expired:
            del state.marches[key]

    def status(self, now: float | None = None) -> dict:
        now = time.time() if now is None else now
        with self._lock:
            result = {"connected": bool(self._connections), "identity": None, "viewed_tile": None,
                      "incoming": [], "last_observed_at": None, "history_reports": 0, "warnings": []}
            state = self._connections.get(self._selected)
            if state is None or now - state.last_seen >= _EXPIRY:
                result["warnings"].append(_LOGIN_WARNING)
                return result
            self._expire_marches(state, now)
            result["identity"] = dict(state.identity) if state.identity else None
            result["last_observed_at"] = state.last_map
            if state.last_map is not None:
                result['warnings'].append('地图为连接内近两小时观测；视野替换完整性尚未确认，不代表该地块的完整实时队伍。')
            scope = self._scope(state)
            if scope is None:
                result["warnings"].append(_LOGIN_WARNING)
            else:
                result["history_reports"] = self._history.count(scope)
            if state.skipped_history:
                result["warnings"].append("登录前收到的战报未保存，请登录后重新打开战报")
            if state.bounded:
                result["warnings"].append("地图对象达到内存上限，较早证据已清理")
            rendered: dict[int, dict] = {}
            histories: dict[tuple, dict] = {}

            def render(march: dict) -> dict:
                army = march["army_id"]
                if army not in rendered:
                    types = march["troop_types"]
                    name = state.names.get(march["player_id"])
                    history_key = (name, *types)
                    if history_key not in histories:
                        histories[history_key] = self._history.candidates(scope, name or "", types) if scope else {
                            "candidates": [], "matched_positions": sum(t is not None for t in types),
                            "total_candidates": 0, "unfiltered": not any(types)}
                    rendered[army] = {
                        **march, "troop_types": list(types), "player_name": name,
                        "troop_type_names": [TROOP_NAMES.get(str(t)) if t else None for t in types],
                        "history": histories[history_key],
                    }
                return rendered[army]

            marches = sorted(state.marches.values(), key=lambda m: (m["state"] != 1, m["arrives_at"], m["army_id"]))
            if state.viewed is not None:
                result["viewed_tile"] = {"coordinate": state.viewed,
                                         "marches": [render(m) for m in marches if m["target"] == state.viewed]}
            if state.identity:
                role = state.identity["player_id"]
                union = state.unions.get(role, 0)
                result["incoming"] = [render(m) for m in marches if m["state"] == 1
                                      and state.owners.get(m["target"]) == role and m["player_id"] != role
                                      and not (union > 0 and state.unions.get(m["player_id"]) == union)]
            return result
