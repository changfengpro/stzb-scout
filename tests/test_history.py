from pathlib import Path
import tempfile
import unittest

from scout.history import History, basic_troop_type, map_troop_types, report_troop_types


def report(battle=1, name="敌军", heroes=(100003, 100004, 100005), types="0,12,22,11", seen=100):
    return {"battle_id": battle, "attack_name": name, "defend_name": "守军",
            "attack_all_hero_info": ";".join(f"{h},50,100,100,0" for h in heroes),
            "defend_all_hero_info": "100016,50,100,100,0;100017,50,100,100,0;100018,50,100,100,0",
            "attack_hero_type": types, "defend_hero_type": "13,22,11,0", "time": seen}


class HistoryTests(unittest.TestCase):
    def setUp(self):
        Path("F:/temp").mkdir(parents=True, exist_ok=True)
        self.tmp = tempfile.TemporaryDirectory(prefix="scout-history-", dir="F:/temp")
        self.history = History(Path(self.tmp.name) / "history.sqlite")

    def tearDown(self):
        self.history.close()
        self.tmp.cleanup()

    def test_exact_name_positions_and_actual_hero_dictionary(self):
        self.history.ingest("a", report())
        match = self.history.candidates("a", "敌军", [2, 2, 1])
        self.assertEqual(match["matched_positions"], 3)
        self.assertEqual(match["candidates"][0]["heroes"], ["吕布", "蔡文姬", "貂蝉"])
        self.assertEqual(match["candidates"][0]["troop_types"], [2, 2, 1])
        self.assertEqual(self.history.candidates("a", "敌", [2, 2, 1])["total_candidates"], 0)
        self.assertEqual(self.history.candidates("a", "敌军", [1, 2, 2])["total_candidates"], 0)
        self.assertEqual(self.history.candidates("a", "守军", [1, 2, 3])["total_candidates"], 1)

    def test_unknown_slots_and_all_unknown_are_explicit(self):
        self.history.ingest("a", report(types="0,12,999,11"))
        self.assertEqual(self.history.candidates("a", "敌军", [2, None, 1])["total_candidates"], 1)
        self.assertEqual(self.history.candidates("a", "敌军", [2, 2, 1])["total_candidates"], 0)
        result = self.history.candidates("a", "敌军", [None, None, None])
        self.assertTrue(result["unfiltered"])
        self.assertEqual(result["matched_positions"], 0)
        self.assertEqual(result["total_candidates"], 1)

    def test_full_history_filter_before_cap_and_distinct_triples(self):
        old = report(1, seen=1)
        self.history.ingest("a", old)
        for i in range(2, 12):
            self.history.ingest("a", report(i, heroes=(100010 + i, 100030 + i, 100050 + i),
                                             types="0,13,13,13", seen=100 + i))
        match = self.history.candidates("a", "敌军", [2, 2, 1])
        self.assertEqual(match["total_candidates"], 1)
        self.assertEqual(match["candidates"][0]["last_seen"], 1)
        all_types = self.history.candidates("a", "敌军", [None] * 3)
        self.assertEqual(all_types["total_candidates"], 11)
        self.assertEqual(len(all_types["candidates"]), 3)
        self.history.ingest("a", report(100, seen=500))
        distinct = self.history.candidates("a", "敌军", [2, 2, 1])
        self.assertEqual(distinct["total_candidates"], 1)
        self.assertEqual(distinct["candidates"][0]["report_count"], 2)

    def test_duplicate_enriches_then_conflict_invalidates_without_raw_storage(self):
        unknown = report(types="0,0,0,0")
        self.assertEqual(self.history.ingest("a", [[unknown, 42]]), 1)
        self.assertEqual(self.history.ingest("a", unknown), 0)
        self.assertEqual(self.history.candidates("a", "敌军", [2, 2, 1])["total_candidates"], 0)
        self.assertEqual(self.history.ingest("a", report()), 1)
        self.assertEqual(self.history.count("a"), 1)
        self.assertEqual(self.history.candidates("a", "敌军", [2, 2, 1])["total_candidates"], 1)
        self.assertEqual(self.history.ingest("a", unknown), 0)
        self.assertEqual(self.history.ingest("a", report(types="0,13,22,11")), 1)
        self.assertEqual(self.history.candidates("a", "敌军", [2, 2, 1])["total_candidates"], 0)
        self.assertEqual(self.history.candidates("a", "敌军", [None] * 3)["total_candidates"], 0)

    def test_partial_hero_slots_cannot_shift_and_duplicates_bind_names_and_ids(self):
        partial = report()
        partial["attack_all_hero_info"] = "100003,50,1,1,0;;100005,50,1,1,0"
        self.history.ingest("a", partial)
        self.assertEqual(self.history.candidates("a", "敌军", [None] * 3)["total_candidates"], 0)
        self.history.ingest("a", report())
        self.assertEqual(self.history.candidates("a", "敌军", [2, 2, 1])["total_candidates"], 1)
        changed = report(name="同名另人")
        self.history.ingest("a", changed)
        self.assertEqual(self.history.candidates("a", "敌军", [None] * 3)["total_candidates"], 0)
        self.assertEqual(self.history.candidates("a", "同名另人", [None] * 3)["total_candidates"], 0)

    def test_same_name_on_both_sides_counts_battle_once_and_scopes_persist(self):
        same = report()
        same["defend_name"] = same["attack_name"]
        same["defend_all_hero_info"] = same["attack_all_hero_info"]
        same["defend_hero_type"] = "11,22,12,0"
        self.history.ingest("a:server:1", same)
        self.assertEqual(self.history.candidates("a:server:1", "敌军", [2, 2, 1])["candidates"][0]["report_count"], 1)
        self.assertEqual(self.history.count("b:server:1"), 0)
        self.assertEqual(self.history.count("a:server:2"), 0)
        other = History(Path(self.tmp.name) / "history.sqlite")
        try:
            self.assertEqual(other.count("a:server:1"), 1)
        finally:
            other.close()

    def test_troop_specialization_validation_and_slot_preservation(self):
        self.assertEqual(map_troop_types("2,12;;1,11;"), [2, None, 1])
        self.assertEqual(map_troop_types("2,999;2,0;0,0;"), [None, 2, None])
        self.assertEqual(map_troop_types("2,12;2,22;"), [None] * 3)
        self.assertEqual(map_troop_types("2,12,99;2,22;1,11"), [None, 2, 1])
        self.assertEqual(map_troop_types("2,21;2,31;3,153;"), [1, 1, 3])
        self.assertEqual(report_troop_types("12,22,11", True), [None] * 3)
        self.assertEqual(report_troop_types("1,12,22,11", True), [None] * 3)
        self.assertIsNone(basic_troop_type(999))
        self.assertEqual(basic_troop_type(172), 2)
        with self.assertRaises(ValueError):
            self.history.candidates("a", "敌军", [12, 2, 1])

    def test_out_of_range_persisted_integers_are_not_sqlite_errors(self):
        oversized = report()
        oversized['battle_id'] = 1 << 63
        self.assertEqual(self.history.ingest('a', oversized), 0)
        oversized['battle_id'] = 12
        oversized['time'] = 1 << 63
        self.history.ingest('a', oversized)
        self.assertEqual(self.history.candidates('a', '敌军', [2,2,1])['candidates'][0]['last_seen'], 0)
