from pathlib import Path
import tempfile
import unittest

from scout.engine import Engine
from scout.history import History
from scout.protocol import FrameStream
from tests.test_history import report
from tests.test_protocol import client_frame, server_frame

NOW = 2_000_000_000
TILE = 1230456


def login(player=7, server=1, name="自己", server_name="一服"):
    tables = [["Tb_user", [[player, 0, 0, 0, 0, 0, name]]],
              ["Tb_sys_server_info", [[server, 0, "目录服名"]]]]
    if server_name:
        tables.append(["Tb_sys_param", [[34, server_name]]])
    return [1, [player], None, None, [tables], server]


def army(player=8, state=1, target=TILE, starts=NOW - 50, arrives=NOW + 100, types="2,12;2,22;1,11;"):
    fields = [0] * 32
    fields[:6] = [state, player, 1000100, target, starts, arrives]
    fields[16] = types
    return fields


def scene(armies=None, names=None, owners=None, deleted=None, order=1):
    payload = [None] * 34
    payload[1] = names if names is not None else {"7": ["自己", 0, 10], "8": ["敌军", 0, 20]}
    payload[6] = armies or {}
    payload[7] = deleted or []
    payload[14] = owners if owners is not None else {str(TILE): {"0": [0, 0, 7]}}
    payload[18] = order
    return payload


class EngineTests(unittest.TestCase):
    def setUp(self):
        Path("F:/temp").mkdir(parents=True, exist_ok=True)
        self.tmp = tempfile.TemporaryDirectory(prefix="scout-engine-", dir="F:/temp")
        self.history = History(Path(self.tmp.name) / "history.sqlite")
        self.engine = Engine(self.history, "account-a")
        self.engine.open("a")

    def tearDown(self):
        self.history.close()
        self.tmp.cleanup()

    def observe(self, protocol, payload, connection="a", now=NOW):
        self.engine.observe(connection, protocol, payload, now)

    def test_real_fragmented_client_compressed_server_to_history_match(self):
        stream = FrameStream("server")
        wire = (server_frame(99991, login(), 3, prefix=True) + server_frame(92, [[report(), 1]], 3)
                + server_frame(5026, scene({"100": army()}), 3, prefix=True))
        for offset in range(0, len(wire), 11):
            for protocol, payload in stream.feed(wire[offset:offset + 11]):
                self.observe(protocol, payload)
        client = FrameStream("client")
        wire = client_frame(21, [123, 456])
        for offset in range(0, len(wire), 3):
            for protocol, payload in client.feed(wire[offset:offset + 3]):
                self.observe(protocol, payload)
        status = self.engine.status(NOW)
        self.assertEqual(status["identity"]["server_name"], "一服")
        march = status["viewed_tile"]["marches"][0]
        self.assertEqual(march["army_id"], 100)
        self.assertEqual(march["troop_types"], [2, 2, 1])
        self.assertEqual(march["troop_type_names"], ["步", "步", "弓"])
        self.assertEqual(march["history"]["candidates"][0]["heroes"], ["吕布", "蔡文姬", "貂蝉"])
        self.assertEqual([m["army_id"] for m in status["incoming"]], [100])
        self.assertEqual(status["history_reports"], 1)

    def test_target_only_garrison_old_arrival_and_departure_removal(self):
        self.observe(21, [123, 456])
        self.observe(5026, scene({"1": army(), "2": army(state=6, arrives=NOW - 5000, starts=0),
                                  "3": army(target=2220333), "4": army(arrives=NOW - 1)}))
        status = self.engine.status(NOW)
        self.assertEqual([m["army_id"] for m in status["viewed_tile"]["marches"]], [1, 2])
        self.assertEqual(status["incoming"], [])  # Personal target ownership needs login.
        self.observe(5028, scene({"1": [2]}, deleted=[2], order=2))
        self.assertEqual(self.engine.status(NOW)["viewed_tile"]["marches"], [])

    def test_moving_expiry_and_two_hour_garrison_expiry(self):
        self.observe(21, [123, 456])
        self.observe(5026, scene({"1": army(), "2": army(state=6, arrives=1)}))
        self.assertEqual([m["army_id"] for m in self.engine.status(NOW + 101)["viewed_tile"]["marches"]], [2])
        expired = self.engine.status(NOW + 7200)
        self.assertIsNone(expired["viewed_tile"])
        self.assertTrue(expired["connected"])  # Expiry is not a gateway close.
        self.observe(21, [123, 456], now=NOW + 7201)
        self.assertEqual(self.engine.status(NOW + 7201)["viewed_tile"]["marches"], [])

    def test_relogin_clears_old_identity_map_and_click_even_on_failure(self):
        self.observe(99991, login())
        self.observe(21, [123, 456])
        self.observe(5026, scene({"1": army()}))
        self.observe(99991, [0])
        status = self.engine.status(NOW)
        self.assertIsNone(status["identity"])
        self.assertIsNone(status["viewed_tile"])
        self.assertEqual(status["incoming"], [])
        self.observe(99991, login(player=9, name="另一个账号"))
        self.assertEqual(self.engine.status(NOW)["identity"]["player_id"], 9)
        self.assertIsNone(self.engine.status(NOW)["viewed_tile"])

    def test_connection_selection_does_not_mix_maps_names_owners_or_click(self):
        self.observe(99991, login())
        self.observe(5026, scene({"1": army()}))
        self.observe(21, [123, 456])
        self.engine.open("b")
        self.observe(5026, scene({"1": army(player=99)}, names={"99": ["另一连接", 0, 0]}), "b")
        status = self.engine.status(NOW)
        self.assertEqual(status["incoming"][0]["player_name"], "敌军")
        self.observe(21, [123, 456], "b")
        status = self.engine.status(NOW)
        self.assertIsNone(status["identity"])
        self.assertEqual(status["incoming"], [])
        self.assertEqual(status["viewed_tile"]["marches"][0]["player_name"], "另一连接")
        self.engine.close("b")
        self.assertTrue(self.engine.status(NOW)["connected"])
        self.assertIsNone(self.engine.status(NOW)["viewed_tile"])
        self.observe(5026, scene({"2": army()}), "b")
        self.engine.close("a")
        self.assertFalse(self.engine.status(NOW)["connected"])
        self.engine.open("a")
        self.assertIsNone(self.engine.status()["identity"])

    def test_history_skips_unknown_server_and_isolates_accounts_servers(self):
        self.observe(92, report())
        self.assertEqual(self.history.count("account-a:server:1"), 0)
        self.assertTrue(self.engine.status(NOW)["warnings"])
        self.observe(99991, login(server=1))
        self.observe(92, report())
        self.observe(99991, login(server=2))
        self.observe(5026, scene({"1": army()}))
        self.observe(21, [123, 456])
        status = self.engine.status(NOW)
        self.assertEqual(status["history_reports"], 0)
        self.assertEqual(status["viewed_tile"]["marches"][0]["history"]["total_candidates"], 0)
        other = Engine(self.history, "account-b")
        other.open("a")
        other.observe("a", 99991, login(server=1), NOW)
        self.assertEqual(other.status(NOW)["history_reports"], 0)
        self.observe(99991, login(server=1))
        self.assertEqual(self.engine.status(NOW)["history_reports"], 1)

    def test_ownership_clearing_friendly_exclusion_and_stale_delta(self):
        self.observe(99991, login())
        names = {"7": ["自己", 0, 10], "8": ["敌军", 0, 20], "9": ["友军", 0, 10]}
        self.observe(5026, scene({"1": army(), "2": army(player=9), "3": army(player=7)}, names=names, order=10))
        self.assertEqual([m["army_id"] for m in self.engine.status(NOW)["incoming"]], [1])
        self.observe(5028, scene(deleted=[1], order=9))
        self.assertEqual(len(self.engine.status(NOW)["incoming"]), 1)
        self.observe(5028, scene(owners={str(TILE): {"1": []}}, order=11))
        self.assertEqual(len(self.engine.status(NOW)["incoming"]), 1)
        self.observe(5028, scene(owners={str(TILE): {"0": None}}, order=12))
        self.assertEqual(self.engine.status(NOW)["incoming"], [])

    def test_identity_directory_metadata_fallback_and_invalid_request(self):
        self.observe(99991, login(server_name=None))
        self.assertEqual(self.engine.status(NOW)["identity"]["server_name"], "目录服名")
        self.observe(21, [123, 456, 789])
        self.assertIsNone(self.engine.status(NOW)["viewed_tile"])
        self.observe(21, [True, 456])
        self.assertIsNone(self.engine.status(NOW)["viewed_tile"])
        self.observe(99991, [1, [7], None, None, [[["Tb_user", [[7, 0, 0, 0, 0, 0, "自己"]]]]], 2])
        metadata = [None] * 10
        metadata[9] = {"server_id": 2, "name": "元数据服"}
        self.observe(99992, metadata)
        self.assertEqual(self.engine.status(NOW)["identity"]["server_name"], "元数据服")

    def test_status_result_mutation_cannot_change_engine_evidence(self):
        self.observe(99991, login())
        self.observe(5026, scene({"1": army()}))
        self.observe(21, [123, 456])
        status = self.engine.status(NOW)
        status["identity"]["player_name"] = "changed"
        status["viewed_tile"]["marches"][0]["troop_types"][0] = 3
        fresh = self.engine.status(NOW)
        self.assertEqual(fresh["identity"]["player_name"], "自己")
        self.assertEqual(fresh["viewed_tile"]["marches"][0]["troop_types"], [2, 2, 1])

    def test_wire_connections_with_same_army_and_player_ids_never_cross_servers(self):
        self.engine.open("b")
        for connection, server, heroes, troop_types in (
            ("a", 1, (100003, 100004, 100005), "0,12,22,11"),
            ("b", 2, (100016, 100017, 100018), "0,13,13,13"),
        ):
            stream = FrameStream("server")
            wire = (server_frame(99991, login(server=server), 3, prefix=True)
                    + server_frame(92, report(heroes=heroes, types=troop_types), 3)
                    + server_frame(5026, scene({"1": army(types="2,12;2,22;1,11;" if server == 1
                                                          else "3,13;3,13;3,13;")}), 3))
            for offset in range(0, len(wire), 17):
                for protocol, payload in stream.feed(wire[offset:offset + 17]):
                    self.observe(protocol, payload, connection)
        for connection, expected_server, expected_types, first_hero in (
            ("a", 1, [2, 2, 1], "吕布"), ("b", 2, [3, 3, 3], "刘备"),
        ):
            client = FrameStream("client")
            wire = client_frame(21, [123, 456])
            for offset in range(0, len(wire), 2):
                for protocol, payload in client.feed(wire[offset:offset + 2]):
                    self.observe(protocol, payload, connection)
            status = self.engine.status(NOW)
            self.assertEqual(status["identity"]["server_id"], expected_server)
            march = status["viewed_tile"]["marches"][0]
            self.assertEqual(march["troop_types"], expected_types)
            self.assertEqual(march["history"]["total_candidates"], 1)
            self.assertEqual(march["history"]["candidates"][0]["heroes"][0], first_hero)
