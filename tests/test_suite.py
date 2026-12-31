"""Automated Unit & Integration Test Suite for AS/400 RPG Flow Reader."""

import gzip
import http.client
import io
import json
import os
import re
import shutil
import sqlite3
import tempfile
import threading
import time
import unittest
import zipfile
from unittest import mock

from rpg_flow_reader import (
    config,
    diff_engine,
    ds_parser,
    exporters,
    ibmi_odbc,
    relasi,
    server,
    session,
    utils,
    web_ui,
)
from rpg_flow_reader.analyzer import engine as analyzer_engine
from rpg_flow_reader.analyzer import helpers as analyzer_helpers

# Expose package symbols (including internal helpers tested directly by unit tests)
for _m in (
    config,
    utils,
    session,
    ibmi_odbc,
    analyzer_helpers,
    analyzer_engine,
    exporters,
    ds_parser,
    relasi,
    diff_engine,
    web_ui,
    server,
):
    for _k, _v in vars(_m).items():
        if not _k.startswith("__"):
            globals().setdefault(_k, _v)


class TestRPGFlowWebV8(unittest.TestCase):
    """70 Unit Test komprehensif memverifikasi seluruh mesin analyzer, DS, Relasi SQLite, Diff, HTTP LAN & v9.0."""

    def setUp(self):
        with _REL_INDEX_LOCK:
            self._rel_snap = {
                "DESC_CACHE": dict(DESC_CACHE),
                "DESC_CACHE_TYPED": dict(DESC_CACHE_TYPED),
                "DESC_SCANNED_LIBS": set(DESC_SCANNED_LIBS),
                "DBR_CACHE": defaultdict(list, {k: list(v) for k, v in DBR_CACHE.items()}),
                "DBR_SCANNED_LIBS": set(DBR_SCANNED_LIBS),
                "VAR_CACHE": defaultdict(list, {k: list(v) for k, v in VAR_CACHE.items()}),
                "VAR_TRACED_PGMS": set(VAR_TRACED_PGMS),
                "VAR_TOTAL_BY_LIB": dict(VAR_TOTAL_BY_LIB),
                "VAR_DONE_BY_LIB": dict(VAR_DONE_BY_LIB),
                "OBJ_HOME_LIBS": defaultdict(list, {k: list(v) for k, v in OBJ_HOME_LIBS.items()}),
                "REL_SCANNED_LIBS": set(REL_SCANNED_LIBS),
                "LIB_META_CACHE": dict(LIB_META_CACHE),
                "callee_index": defaultdict(list, {k: list(v) for k, v in callee_index.items()}),
                "caller_index": defaultdict(list, {k: list(v) for k, v in caller_index.items()}),
                "total_rel_count": relasi.total_rel_count,
                "relasi._ACTIVE_REL_HOST": relasi._ACTIVE_REL_HOST,
                "relasi.REL_CACHE_DIR_OVERRIDE": relasi.REL_CACHE_DIR_OVERRIDE,
            }

    def tearDown(self):
        sn = getattr(self, "_rel_snap", None)
        if not sn:
            return
        with _REL_INDEX_LOCK:
            DESC_CACHE.clear(); DESC_CACHE.update(sn["DESC_CACHE"])
            DESC_CACHE_TYPED.clear(); DESC_CACHE_TYPED.update(sn["DESC_CACHE_TYPED"])
            DESC_SCANNED_LIBS.clear(); DESC_SCANNED_LIBS.update(sn["DESC_SCANNED_LIBS"])
            DBR_CACHE.clear(); DBR_CACHE.update(sn["DBR_CACHE"])
            DBR_SCANNED_LIBS.clear(); DBR_SCANNED_LIBS.update(sn["DBR_SCANNED_LIBS"])
            VAR_CACHE.clear(); VAR_CACHE.update(sn["VAR_CACHE"])
            VAR_TRACED_PGMS.clear(); VAR_TRACED_PGMS.update(sn["VAR_TRACED_PGMS"])
            VAR_TOTAL_BY_LIB.clear(); VAR_TOTAL_BY_LIB.update(sn["VAR_TOTAL_BY_LIB"])
            VAR_DONE_BY_LIB.clear(); VAR_DONE_BY_LIB.update(sn["VAR_DONE_BY_LIB"])
            OBJ_HOME_LIBS.clear(); OBJ_HOME_LIBS.update(sn["OBJ_HOME_LIBS"])
            REL_SCANNED_LIBS.clear(); REL_SCANNED_LIBS.update(sn["REL_SCANNED_LIBS"])
            LIB_META_CACHE.clear(); LIB_META_CACHE.update(sn["LIB_META_CACHE"])
            callee_index.clear(); callee_index.update(sn["callee_index"])
            caller_index.clear(); caller_index.update(sn["caller_index"])
            relasi.total_rel_count = sn["total_rel_count"]
            relasi._ACTIVE_REL_HOST = sn["relasi._ACTIVE_REL_HOST"]
            relasi.REL_CACHE_DIR_OVERRIDE = sn["relasi.REL_CACHE_DIR_OVERRIDE"]

    def test_01_sanitizer_seu_and_remarks(self):
        src_l = [
            ("0001.00", "50407*     C                   EVAL      W_OLD = 'X'"),
            ("0002.00", "     C\x22                 EVAL      W_OK = '1'"),
            ("0003.00", "     C                                                   "),
            ("0004.00", "      /EJECT"),
            ("0005.00", "     C                   RETURN"),
        ]
        an = RPGDeadCodeAnalyzer(src_l, src_label="LIB/T01")
        an.run()
        clean = an.build_clean_flow_txt()
        self.assertEqual(an.stats["active"], 2)
        self.assertNotIn("W_OLD", clean)
        self.assertIn("W_OK", clean)

    def test_02_fixed_rpg3_dialect(self):
        src_l = [
            ("0001.00", "     C                     SELEC"),
            ("0002.00", "     C           WOPT      WHEQ  '1'"),
            ("0003.00", "     C                     EXSR  SR01"),
            ("0004.00", "     C                     OTHER"),
            ("0005.00", "     C           WOPT      CASEQ '2'       SR02"),
            ("0006.00", "     C                     ENDCS"),
            ("0007.00", "     C                     END"),
            ("0008.00", "     C                     RETRN"),
            ("0009.00", "     C           SR01      BEGSR"),
            ("0010.00", "     C                     Z-ADD 1         WCNT"),
            ("0011.00", "     C                     ENDSR"),
            ("0012.00", "     C           SR02      BEGSR"),
            ("0013.00", "     C                     Z-ADD 2         WCNT"),
            ("0014.00", "     C                     ENDSR"),
        ]
        an = RPGDeadCodeAnalyzer(src_l, src_label="LIB/T02")
        an.run()
        self.assertIn("RPG III", an.dialect)
        clean = an.build_clean_flow_txt()
        self.assertIn("SR01", clean)
        self.assertIn("SR02", clean)

    def test_03_hybrid_dialect_sql_and_continuation(self):
        src_l = [
            ("0001.00", "     D W_A             S              5A"),
            ("0002.00", "     D W_B             S              5A"),
            ("0003.00", "     C                   IF        W_A = '1'"),
            ("0004.00", "      /FREE"),
            ("0005.00", "       // comment"),
            ("0006.00", "       W_B = '2';"),
            ("0007.00", "      /END-FREE"),
            ("0008.00", "     C/EXEC SQL"),
            ("0009.00", "     C+ SELECT COUNT(*) INTO :W_B FROM CUSTPF"),
            ("0010.00", "     C/END-EXEC"),
            ("0011.00", "     C                   ENDIF"),
            ("0012.00", "     C                   RETURN"),
        ]
        an = RPGDeadCodeAnalyzer(src_l, src_label="LIB/T03")
        an.run()
        self.assertIn("HYBRID", an.dialect)
        self.assertTrue(any(c["name"] == "CUSTPF" for c in an.impact_crud))

    def test_04_full_free_dialect_and_sp_autohide(self):
        src_l = [
            ("0001.00", "**FREE"),
            ("0002.00", "ctl-opt main(runMain);"),
            ("0003.00", "dcl-proc runMain;"),
            ("0004.00", "  monitor;"),
            ("0005.00", "    for i = 1 to 5;"),
            ("0006.00", "      x += i;"),
            ("0007.00", "    endfor;"),
            ("0008.00", "  on-error;"),
            ("0009.00", "    err = *on;"),
            ("0010.00", "  endmon;"),
            ("0011.00", "end-proc;"),
        ]
        an = RPGDeadCodeAnalyzer(src_l, src_label="LIB/T04")
        an.run()
        self.assertIn("FULL FREE", an.dialect)
        self.assertFalse(an.has_fixed_rows)
        self.assertNotIn("│ SP │", an.build_clean_flow_txt())

    def test_05_pass2_static_dead_conditions(self):
        src_l = [
            ("0001.00", "**FREE"),
            ("0002.00", "if *off;"),
            ("0003.00", "  dead1 = 1;"),
            ("0004.00", "endif;"),
            ("0005.00", "if 1 = 2;"),
            ("0006.00", "  dead2 = 2;"),
            ("0007.00", "else;"),
            ("0008.00", "  aliveElse = 3;"),
            ("0009.00", "endif;"),
            ("0010.00", "dow *off;"),
            ("0011.00", "  deadLoop = 4;"),
            ("0012.00", "enddo;"),
            ("0013.00", "return;"),
        ]
        an = RPGDeadCodeAnalyzer(src_l, src_label="LIB/T05")
        an.run()
        clean = an.build_clean_flow_txt()
        self.assertNotIn("dead1", clean)
        self.assertNotIn("dead2", clean)
        self.assertNotIn("deadLoop", clean)
        self.assertIn("aliveElse = 3;", clean)

    def test_06_pass2_unreachable_and_tag_recovery(self):
        src_l = [
            ("0001.00", "     C                   GOTO      LBL_END"),
            ("0002.00", "     C                   EVAL      W_UNREACH = 'X'"),
            ("0003.00", "     C     LBL_END       TAG"),
            ("0004.00", "     C                   EVAL      W_RECOVERED = 'Y'"),
            ("0005.00", "     C                   RETURN"),
            ("0006.00", "     C                   EVAL      W_AFTER_RET = 'Z'"),
        ]
        an = RPGDeadCodeAnalyzer(src_l, src_label="LIB/T06")
        an.run()
        clean = an.build_clean_flow_txt()
        self.assertNotIn("W_UNREACH", clean)
        self.assertIn("W_RECOVERED", clean)
        self.assertNotIn("W_AFTER_RET", clean)

    def test_07_pass3_unused_subroutines_and_protected(self):
        src_l = [
            ("0001.00", "     FCUSTPF    IF   E           K DISK    INFSR(SR_INF)"),
            ("0002.00", "     C                   EXSR      SR_LIVE"),
            ("0003.00", "     C                   RETURN"),
            ("0004.00", "     C     *INZSR        BEGSR"),
            ("0005.00", "     C                   CLEAR                   W1"),
            ("0006.00", "     C                   ENDSR"),
            ("0007.00", "     C     SR_INF        BEGSR"),
            ("0008.00", "     C                   DUMP"),
            ("0009.00", "     C                   ENDSR"),
            ("0010.00", "     C     SR_LIVE       BEGSR"),
            ("0011.00", "     C                   EVAL      W1 = 'A'"),
            ("0012.00", "     C                   ENDSR"),
            ("0013.00", "     C     SR_DEAD1      BEGSR"),
            ("0014.00", "     C                   EXSR      SR_DEAD2"),
            ("0015.00", "     C                   ENDSR"),
            ("0016.00", "     C     SR_DEAD2      BEGSR"),
            ("0017.00", "     C                   EVAL      W2 = 'B'"),
            ("0018.00", "     C                   ENDSR"),
        ]
        an = RPGDeadCodeAnalyzer(src_l, src_label="LIB/T07")
        an.run()
        clean = an.build_clean_flow_txt()
        self.assertIn("*INZSR", clean)
        self.assertIn("SR_INF", clean)
        self.assertIn("SR_LIVE", clean)
        self.assertNotIn("SR_DEAD1", clean)
        self.assertNotIn("SR_DEAD2", clean)

    def test_08_pass3_unused_internal_proc_vs_export(self):
        src_l = [
            ("0001.00", "**FREE"),
            ("0002.00", "ctl-opt main(entryP);"),
            ("0003.00", "dcl-proc entryP;"),
            ("0004.00", "  usedHelper();"),
            ("0005.00", "end-proc;"),
            ("0006.00", "dcl-proc usedHelper;"),
            ("0007.00", "  return;"),
            ("0008.00", "end-proc;"),
            ("0009.00", "dcl-proc exportedApi export;"),
            ("0010.00", "  return;"),
            ("0011.00", "end-proc;"),
            ("0012.00", "dcl-proc unusedInternal;"),
            ("0013.00", "  x = 1;"),
            ("0014.00", "end-proc;"),
        ]
        an = RPGDeadCodeAnalyzer(src_l, src_label="LIB/T08")
        an.run()
        clean = an.build_clean_flow_txt()
        self.assertIn("usedHelper", clean)
        self.assertIn("exportedApi", clean)
        self.assertNotIn("unusedInternal", clean)

    def test_09_pass3b_unused_vars_and_write_only(self):
        src_l = [
            ("0001.00", "**FREE"),
            ("0002.00", "dcl-s unusedVar char(10);"),
            ("0003.00", "dcl-s writeOnlyVar char(10);"),
            ("0004.00", "dcl-s usedVar char(10);"),
            ("0005.00", "writeOnlyVar = 'X';"),
            ("0006.00", "usedVar = 'Y';"),
            ("0007.00", "if usedVar = 'Y';"),
            ("0008.00", "  *in90 = *on;"),
            ("0009.00", "endif;"),
            ("0010.00", "return;"),
        ]
        an = RPGDeadCodeAnalyzer(src_l, src_label="LIB/T09")
        an.run()
        soft_names = {x["name"] for x in an.outline_soft_unused}
        warn_names = {x["name"] for x in an.outline_warnings}
        self.assertIn("UNUSEDVAR", soft_names)
        self.assertNotIn("USEDVAR", soft_names)
        self.assertIn("WRITEONLYVAR", warn_names)
        self.assertIn("*IN90", warn_names)

    def test_10_pass3b_qualified_ds_where_used_and_fixed_cont(self):
        src_l = [
            ("0001.00", "     D DSIN            DS                  QUALIFIED"),
            ("0002.00", "     D  USID                         10A"),
            ("0003.00", "     D W_RES           S             20A"),
            ("0004.00", "     C                   EVAL      W_RES = 'A' +"),
            ("0005.00", "     C                                     DSIN.USID"),
            ("0006.00", "     C                   RETURN"),
        ]
        an = RPGDeadCodeAnalyzer(src_l, src_label="LIB/T10")
        an.run()
        p = an.to_ui_payload()
        has_qual_read = any("DSIN.USID" in (l.get("r") or []) for l in p["lines"])
        self.assertTrue(has_qual_read)

    def test_11_pass5_process_flow_mermaid_drawio_xlsx(self):
        src_l = [
            ("0001.00", "     FCUSTPF    UF   E           K DISK"),
            ("0002.00", "     C                   EXSR      SR_PROC"),
            ("0003.00", "     C                   EVAL      *INLR = *ON"),
            ("0004.00", "     C                   RETURN"),
            ("0005.00", "     C     SR_PROC       BEGSR"),
            ("0006.00", "     C     W_KEY         CHAIN     CUSTPF"),
            ("0007.00", "     C                   UPDATE    CUSTPF"),
            ("0008.00", "     C                   CALL      'PGMEXT'"),
            ("0009.00", "     C                   ENDSR"),
        ]
        an = RPGDeadCodeAnalyzer(src_l, src_label="PGMLIB/T11")
        an.run()
        payload = an.to_ui_payload()
        self.assertIn("flowchart", build_mermaid_diagram(payload, mode="process"))
        self.assertIn("flowchart", build_mermaid_diagram(payload, mode="callgraph"))
        self.assertIn("<mxfile", build_drawio_xml(payload, mode="process"))
        x_bytes = build_impact_xlsx_bytes(payload)
        with zipfile.ZipFile(io.BytesIO(x_bytes), "r") as zf:
            self.assertIn("xl/workbook.xml", zf.namelist())

    def test_12_ds_spec_overlay_base_exclusion_and_gap_check(self):
        raw_src = [
            ("0001.00", "     D DSREQ           DS                  QUALIFIED"),
            ("0002.00", "     D  YTXAMT_C                     15A"),
            ("0003.00", "     D  YTXAMT                       15S 2 OVERLAY(YTXAMT_C)"),
            ("0004.00", "     D  YCHAMT_C                     15A"),
            ("0005.00", "     D  YCHAMT                       15S 2 OVERLAY(YCHAMT_C)"),
            ("0006.00", "     D  YCIF                         10A"),
        ]
        store = DSSpecStore()
        preproc = preprocess_source_for_ds_ram(raw_src, "LIB/QRPGLESRC(T12)", ["LIB"], None, {})
        prs = MiniDSParser(preproc, ["LIB"], store, prog_label="LIB/T12")
        prs.parse_local_only()
        rows = prs.get_clean_rows(prs.ds_defs["DSREQ"])
        fnames = [r["field"] for r in rows]
        self.assertNotIn("YTXAMT_C", fnames)
        self.assertNotIn("YCHAMT_C", fnames)
        self.assertEqual(fnames, ["YTXAMT", "YCHAMT", "YCIF"])
        self.assertEqual(analyze_payload_integrity(rows, prs.ds_defs["DSREQ"]["total_length"]), [])

    def test_13_v8_config_presets_persistence_and_blank_default(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            cfg0 = load_app_config(td)
            self.assertEqual(cfg0["lib_presets"], [])
            p1 = upsert_lib_preset("DEV", "USRLIBDM3, KFILDM3", base_dir=td)
            self.assertEqual(len(p1), 1)
            self.assertEqual(p1[0]["libs"], "USRLIBDM3, KFILDM3")
            cfg1 = load_app_config(td)
            self.assertEqual(len(cfg1["lib_presets"]), 1)
            p2 = delete_lib_preset("DEV", base_dir=td)
            self.assertEqual(p2, [])

    def test_14_v8_object_statistics_and_session_fallback_tgt_lib(self):
        class FakeCur:
            def __init__(self):
                self._row = None
            def execute(self, sql):
                if "OBJECT_STATISTICS('KFILDM3', '*FILE', 'CUSTPF')" in sql:
                    self._row = ("KFILDM3", "CUSTPF", "*FILE", "PF", "Master Customer Table")
                elif "OBJECT_STATISTICS('LIBGTWDM3', '*PGM', 'PGMB')" in sql:
                    self._row = ("LIBGTWDM3", "PGMB", "*PGM", "RPGLE", "Gateway Payment Engine")
                else:
                    self._row = None
            def fetchone(self):
                return self._row
        class FakeConn:
            def __init__(self):
                self._c = FakeCur()
            def cursor(self):
                return self._c

        res = {
            "data": [{"target_lib": "USRLIBDM3", "target_name": "PGMA", "desc": "", "exists": False, "has_var_call": False, "lf_pairs": [], "callees": [], "callers": [], "var_entries": []}],
            "table_rows": [],
        }
        last_an = {
            "obj_name": "PGMA",
            "payload": {
                "meta": {"program": "USRLIBDM3/PGMA", "obj_desc": "Main Order Program"},
                "impact": {
                    "crud": [{"name": "CUSTPF", "ops": ["READ", "UPDATE"], "sources": ["RPG I/O"], "formats": ["CUSTR"]}],
                    "calls": [{"program": "PGMB", "lib": "*LIBL", "count": 1}],
                    "dtaaras": [], "srvpgms": [],
                },
            },
        }
        _OBJ_STAT_CACHE.clear()
        _apply_session_fallback_rel(res, last_an, ["USRLIBDM3", "KFILDM3", "LIBGTWDM3"], conn=FakeConn(), host_key="T14")
        cals = {c["obj_name"]: c for c in res["data"][0]["callees"]}
        self.assertEqual(cals["CUSTPF"]["tgt_lib"], "KFILDM3")
        self.assertEqual(cals["CUSTPF"]["desc"], "Master Customer Table")
        self.assertEqual(cals["PGMB"]["tgt_lib"], "LIBGTWDM3")
        self.assertEqual(cals["PGMB"]["desc"], "Gateway Payment Engine")

    def test_15_v8_multilevel_impact_tree_10_levels_and_cycle_guard(self):
        # Seed in-memory relasi index with a 12-level chain + cycle P04 -> P01
        with _REL_INDEX_LOCK:
            old_callee = dict(callee_index)
            old_caller = dict(caller_index)
            old_home = dict(OBJ_HOME_LIBS)
            try:
                callee_index.clear()
                caller_index.clear()
                OBJ_HOME_LIBS.clear()
                for i in range(1, 13):
                    cur_p = f"P{i:02d}"
                    nxt_p = f"P{i+1:02d}"
                    OBJ_HOME_LIBS[cur_p] = ["USRLIB"]
                    r_nxt = {"source_lib": "USRLIB", "source_pgm": cur_p, "target_lib": "USRLIB", "target_obj": nxt_p, "target_desc": f"Desc {nxt_p}", "object_type": "*PGM", "file_usage": "Call / Bound"}
                    callee_index[("USRLIB", cur_p)].append(r_nxt)
                    caller_index[nxt_p].append(r_nxt)
                    if i == 4:
                        r_cyc = {"source_lib": "USRLIB", "source_pgm": cur_p, "target_lib": "USRLIB", "target_obj": "P01", "target_desc": "Cycle", "object_type": "*PGM", "file_usage": "Call / Bound"}
                        callee_index[("USRLIB", cur_p)].append(r_cyc)
                        caller_index["P01"].append(r_cyc)
                OBJ_HOME_LIBS["P13"] = ["USRLIB"]

                tr = build_multilevel_impact_tree(["USRLIB"], ["USRLIB/P01"], max_depth=15, direction="downstream")
                self.assertEqual(tr["max_depth_requested"], 10)
                self.assertEqual(tr["max_depth_reached"], 10)
                self.assertGreaterEqual(tr["cycles_detected"], 1)
                self.assertTrue(any(e["cycle"] for e in tr["edges"]))
            finally:
                callee_index.clear(); callee_index.update(old_callee)
                caller_index.clear(); caller_index.update(old_caller)
                OBJ_HOME_LIBS.clear(); OBJ_HOME_LIBS.update(old_home)

    def test_16_v8_cross_program_call_drilldown_metadata(self):
        src_l = [
            ("0001.00", "     D CallB           PR                  EXTPGM('PGMEXTB')"),
            ("0002.00", "     C                   CALL      'PGMEXTA'"),
            ("0003.00", "     C                   CALLP     CallB()"),
            ("0004.00", "     C                   RETURN"),
        ]
        an = RPGDeadCodeAnalyzer(src_l, src_label="USRLIB/PGMMAIN", obj_desc="Main Driver", obj_attr="RPGLE")
        an.run()
        p = an.to_ui_payload()
        self.assertEqual(p["meta"]["obj_desc"], "Main Driver")
        self.assertEqual(p["meta"]["extpgm_map"].get("CALLB"), "PGMEXTB")
        all_ext = [x for ln in p["lines"] for x in (ln.get("calls_ext") or [])]
        self.assertIn("PGMEXTA", all_ext)
        self.assertIn("PGMEXTB", all_ext)

    def test_17_v8_rpg_diff_ignore_comments_and_exports(self):
        la = [
            ("0001.00", "50407* Komentar lama di DEV"),
            ("0002.00", "50407C                   EVAL      W_AMT = 100"),
            ("0003.00", "     C                   RETURN"),
        ]
        lb = [
            ("0001.00", "99999* Komentar berbeda di PRD"),
            ("0002.00", "99999C                   EVAL      W_AMT = 250"),
            ("0003.00", "     C                   EVAL      W_NEW = 'Y'"),
            ("0004.00", "     C                   RETURN"),
        ]
        diff = compute_rpg_diff(la, lb, label_a="DEV/PGM1", label_b="PRD/PGM1", ignore_comments=True)
        self.assertEqual(diff["stats"]["replace"], 1)
        self.assertEqual(diff["stats"]["insert"], 1)
        self.assertEqual(diff["stats"]["equal"], 1)
        self.assertIn("DEV/PGM1", build_rpg_diff_html(diff))
        self.assertIn("PRD/PGM1", build_rpg_diff_txt(diff))



    def test_18_v81_ds_parser_mod_remark_and_hash_names(self):
        raw_src = [
            ("0001.00", "50407  dcl-ds W#DS qualified;"),
            ("0002.00", "50407    F#AMT packed(11:2);"),
            ("0003.00", "50407    F$STS char(2);"),
            ("0004.00", "50407  end-ds;"),
            ("0005.00", "**CTDATA ARR1"),
            ("0006.00", "DUMMY DATA THAT MUST NOT BE PARSED"),
        ]
        store = DSSpecStore()
        preproc = preprocess_source_for_ds_ram(raw_src, "LIB/QRPGLESRC(T18)", ["LIB"], None, {})
        prs = MiniDSParser(preproc, ["LIB"], store, prog_label="LIB/T18")
        prs.parse_local_only()
        self.assertIn("W#DS", prs.ds_defs)
        rows = prs.get_clean_rows(prs.ds_defs["W#DS"])
        self.assertEqual([r["field"] for r in rows], ["F#AMT", "F$STS"])
        self.assertEqual(prs.ds_defs["W#DS"]["total_length"], 8)

    def test_19_v81_variable_call_detection_and_fallback_trace(self):
        src_l = [
            ("0001.00", "     D W#PGM           S             10A"),
            ("0002.00", "     C                   IF        W#PGM = 'WRONGVAL'"),
            ("0003.00", "     C                   EVAL      W#PGM = 'YRSV001R'"),
            ("0004.00", "     C                   ENDIF"),
            ("0005.00", "     C                   CALL      W#PGM"),
            ("0006.00", "     C                   CALL      'YRSV007R'"),
            ("0007.00", "     C                   RETURN"),
        ]
        an = RPGDeadCodeAnalyzer(src_l, src_label="USRLIB/T19", src_id="USRLIB/QRPGLESRC(T19)")
        an.run()
        p = an.to_ui_payload()
        calls = p["impact"]["calls"]
        var_call = next((c for c in calls if c.get("is_var")), None)
        lit_call = next((c for c in calls if c["program"] == "YRSV007R"), None)
        self.assertIsNotNone(var_call)
        self.assertEqual(var_call["program"], "*VARIABLE")
        self.assertEqual(var_call["var_name"], "W#PGM")
        self.assertIsNotNone(lit_call)
        self.assertFalse(lit_call.get("is_var"))
        # Verify IF comparison 'WRONGVAL' was NOT misread as assignment, while 'YRSV001R' WAS resolved
        vt = p["impact"]["var_traces"]
        res_objs = {x["resolved_obj"] for x in vt}
        self.assertIn("YRSV001R", res_objs)
        self.assertNotIn("WRONGVAL", res_objs)
        # Verify _apply_session_fallback_rel populates *VARIABLE + var_entries
        res = {"data": [{"target_lib": "USRLIB", "target_name": "T19", "desc": "", "exists": False, "has_var_call": False, "lf_pairs": [], "callees": [], "callers": [], "var_entries": []}], "table_rows": [], "var_debug_rows": []}
        _apply_session_fallback_rel(res, {"obj_name": "T19", "payload": p}, ["USRLIB"])
        item = res["data"][0]
        self.assertTrue(item["has_var_call"])
        self.assertTrue(len(item["var_entries"]) >= 1)
        self.assertTrue(any(c["obj_name"] == "*VARIABLE" and "W#PGM" in c["desc"] for c in item["callees"]))

    def test_20_v81_pass1_non_fully_free_mod_remark(self):
        src_l = [
            ("0001.00", "50407  dcl-s W#OK char(1);"),
            ("0002.00", "50407  W#OK = '1';"),
            ("0003.00", "50407  if W#OK = '1';"),
            ("0004.00", "50407    return;"),
            ("0005.00", "50407  endif;"),
        ]
        an = RPGDeadCodeAnalyzer(src_l, src_label="LIB/T20")
        an.run()
        self.assertEqual(an.stats["active"], 5)
        self.assertTrue(any(b["kind"] == "IF" for b in an.blocks.values()))

    def test_21_v81_frontend_js_scope_and_flow_level_guard(self):
        html = render_web_ui_html(offline=False, session_token="TOK_TEST")
        # 1. executeAnalyze must be hoisted outside `if (!OFFLINE_MODE)`
        idx_exec = html.index("async function executeAnalyze(")
        idx_drill = html.index("async function drillDownProgram(")
        idx_off = html.index("if (!OFFLINE_MODE) {")
        self.assertLess(idx_exec, idx_drill)
        self.assertLess(idx_drill, idx_off)
        # 2. applyPfExpandLevel must NOT reset level=0 or includeUtil=false
        m_pf = re.search(r"function applyPfExpandLevel\(targetLvl\)\s*\{(.*?)\n  \}", html, re.S)
        self.assertIsNotNone(m_pf)
        self.assertNotIn("pfState.level = 0;", m_pf.group(1))
        self.assertNotIn("pfState.includeUtil = false;", m_pf.group(1))
        # 3. ds-load-form must NOT wipe ds-inp-obj value
        self.assertNotIn('$("ds-inp-obj").value = "";', html)



    def test_22_v82_download_source_keeps_program_library_not_source_library(self):
        class FakeCur:
            def __init__(self):
                self._rows = []
                self.description = [("SRCSEQ",), ("SRCDTA",)]
            def execute(self, sql):
                if "BOUND_MODULE_INFO" in sql:
                    self._rows = [("USRLIBBFQ", "BTPNBFQSRC", "QRPGLESRC", "YEVI01R")]
                elif "SELECT * FROM QTEMP.TMP_CLNSRC" in sql:
                    self._rows = [(1.0, "     C                   RETURN")]
                else:
                    self._rows = []
            def fetchall(self):
                return self._rows
        class FakeConn:
            def cursor(self):
                return FakeCur()

        lines, plabel, src_id = download_source_3layer_ram(FakeConn(), "YEVI01R", ["USRLIBBFQ", "BTPNBFQSRC"], {})
        self.assertIsNotNone(lines)
        self.assertEqual(plabel, "USRLIBBFQ/YEVI01R")
        self.assertEqual(src_id, "BTPNBFQSRC/QRPGLESRC(YEVI01R)")

    def test_23_v82_relasi_tracks_non_rpg_cl_caller_strict(self):
        with _REL_INDEX_LOCK:
            old_callee, old_caller, old_home, old_desc, old_rel_libs = (
                dict(callee_index), dict(caller_index), dict(OBJ_HOME_LIBS), dict(DESC_CACHE), set(REL_SCANNED_LIBS)
            )
            try:
                callee_index.clear(); caller_index.clear(); OBJ_HOME_LIBS.clear(); DESC_CACHE.clear(); REL_SCANNED_LIBS.clear()
                REL_SCANNED_LIBS.add("USRLIBBFQ")
                OBJ_HOME_LIBS["YEVI01C"] = ["USRLIBBFQ"]
                OBJ_HOME_LIBS["YEVI01R"] = ["USRLIBBFQ"]
                DESC_CACHE[("USRLIBBFQ", "YEVI01C")] = "SIB - BULK STANDING INSTRUCTION"
                DESC_CACHE[("USRLIBBFQ", "YEVI01R")] = "SIB - BULK STANDING INSTRUCTION"
                row_cl = {
                    "source_lib": "USRLIBBFQ", "source_pgm": "YEVI01C", "source_desc": "SIB - BULK STANDING INSTRUCTION",
                    "target_lib": "*LIBL", "target_obj": "YEVI01R", "target_desc": "SIB - BULK STANDING INSTRUCTION",
                    "object_type": "*PGM", "file_usage": "Call / Bound",
                }
                callee_index[("USRLIBBFQ", "YEVI01C")].append(row_cl)
                caller_index["YEVI01R"].append(row_cl)
                res = analyze_full_impact_local(["GTWOBJBFQ", "USRLIBBFQ", "KFILBFQ"], ["YEVI01R"])
                d0 = res["data"][0]
                self.assertEqual(d0["target_lib"], "USRLIBBFQ")
                self.assertEqual(len(d0["callers"]), 1)
                self.assertEqual(d0["callers"][0]["src_pgm"], "YEVI01C")
                self.assertEqual(d0["callers"][0]["src_lib"], "USRLIBBFQ")
            finally:
                callee_index.clear(); callee_index.update(old_callee)
                caller_index.clear(); caller_index.update(old_caller)
                OBJ_HOME_LIBS.clear(); OBJ_HOME_LIBS.update(old_home)
                DESC_CACHE.clear(); DESC_CACHE.update(old_desc)
                REL_SCANNED_LIBS.clear(); REL_SCANNED_LIBS.update(old_rel_libs)

    def test_24_v82_auto_import_legacy_cli_csv_and_autosync_ui(self):
        import tempfile
        
        with tempfile.TemporaryDirectory() as td:
            old_get_base = relasi.get_app_base_dir
            old_ov = relasi.REL_CACHE_DIR_OVERRIDE
            try:
                relasi.REL_CACHE_DIR_OVERRIDE = ""
                relasi.get_app_base_dir = lambda: td
                legacy_csv = os.path.join(td, "as400_impact_cache.csv")
                with open(legacy_csv, "w", newline="", encoding="utf-8") as f:
                    w = csv.writer(f)
                    w.writerow(CSV_HEADERS_REL)
                    w.writerow(["USRLIBBFQ", "YEVI01C", "CL Caller", "*LIBL", "YEVI01R", "RPG Target", "*PGM", "Call / Bound"])
                init_rel_sqlite_db()
                db_file = os.path.join(td, CACHE_DIR_NAME, REL_SQLITE_FILENAME)
                self.assertTrue(os.path.isfile(db_file))
                cnt = rebuild_all_memory_indexes()
                self.assertEqual(cnt, 1)
                self.assertIn("YEVI01R", caller_index)
            finally:
                relasi.get_app_base_dir = old_get_base
                relasi.REL_CACHE_DIR_OVERRIDE = old_ov
        html = render_web_ui_html(offline=False, session_token="TOK82")
        self.assertIn('id="chk-rel-autosync"', html)
        self.assertIn("triggerRelMissingSync", html)



    def test_25_v83_session_lru_analysis_cache_and_eviction(self):
        sess = ClientSession("TOK_LRU", "127.0.0.1")
        src_a = [("0001.00", "     C                   RETURN")]
        an_a = RPGDeadCodeAnalyzer(src_a, src_label="USRLIB/PGMA", src_id="USRLIB/QRPGLESRC(PGMA)")
        an_a.run()
        p_a = an_a.to_ui_payload()
        ds_st = sess.get_ds_store()
        ds_p = MiniDSParser([], ["USRLIB"], ds_st, prog_label="USRLIB/PGMA")
        ds_p.parse_local_only()
        sess.put_cached_analysis(["USRLIB", "KFIL"], "", "PGMA", {
            "obj_name": "PGMA", "req_obj": "PGMA", "scope_libs": ["USRLIB", "KFIL"],
            "prog_label": "USRLIB/PGMA", "payload": p_a,
            "clean_txt": an_a.build_clean_flow_txt(), "clean_txt_hide_unused": an_a.build_clean_flow_txt(True),
            "marked_txt": an_a.build_marked_txt(), "ds_parser": ds_p, "cached_at": time.time(),
        })
        # Exact hit & explicit LIB/OBJ hit on same scope
        k1, e1 = sess.get_cached_analysis(["USRLIB", "KFIL"], "", "PGMA")
        self.assertIsNotNone(e1)
        k2, e2 = sess.get_cached_analysis(["USRLIB", "KFIL"], "USRLIB", "PGMA")
        self.assertIsNotNone(e2)
        self.assertEqual(e2["prog_label"], "USRLIB/PGMA")
        # Different scope (PRD vs DEV) must NOT collide!
        _, e_prd = sess.get_cached_analysis(["PRDLIB"], "", "PGMA")
        self.assertIsNone(e_prd)
        # Evict removes analysis + raw source in shared_ram_cache
        sess.shared_ram_cache[("SRC", "USRLIB", "QRPGLESRC", "PGMA")] = src_a
        sess.shared_ram_cache[("SRCLOC", ("USRLIB", "KFIL"), "PGMA")] = ("USRLIB", "USRLIB", "QRPGLESRC", "PGMA")
        sess.evict_cached_analysis(["USRLIB", "KFIL"], "", "PGMA")
        _, e_after = sess.get_cached_analysis(["USRLIB", "KFIL"], "", "PGMA")
        self.assertIsNone(e_after)
        self.assertNotIn(("SRC", "USRLIB", "QRPGLESRC", "PGMA"), sess.shared_ram_cache)

    def test_26_v83_download_source_srcloc_ram_cache_zero_sql(self):
        calls = [0]
        class CountingCur:
            def __init__(self):
                self._rows = []
                self.description = [("SRCSEQ",), ("SRCDTA",)]
            def execute(self, sql):
                calls[0] += 1
                if "BOUND_MODULE_INFO" in sql:
                    self._rows = [("USRLIB", "SRCLIB", "QRPGLESRC", "PGMX")]
                elif "SELECT * FROM QTEMP.TMP_CLNSRC" in sql:
                    self._rows = [(1.0, "     C                   RETURN")]
                else:
                    self._rows = []
            def fetchall(self):
                return self._rows
        class CountingConn:
            def cursor(self):
                return CountingCur()

        shared = OrderedDict()
        l1, p1, s1 = download_source_3layer_ram(CountingConn(), "PGMX", ["USRLIB"], shared)
        self.assertIsNotNone(l1)
        first_sql_count = calls[0]
        self.assertGreater(first_sql_count, 0)
        # Second call with same shared cache -> ZERO SQL executed!
        l2, p2, s2 = download_source_3layer_ram(CountingConn(), "PGMX", ["USRLIB"], shared)
        self.assertEqual(calls[0], first_sql_count)
        self.assertEqual(p2, "USRLIB/PGMX")
        self.assertEqual(s2, "SRCLIB/QRPGLESRC(PGMX)")

    def test_27_v83_frontend_instant_ram_cache_controls(self):
        html = render_web_ui_html(offline=False, session_token="TOK83")
        self.assertIn('id="btn-analyze-refresh"', html)
        self.assertIn("progMemCache", html)
        self.assertIn("syncServerActiveCache", html)
        self.assertIn("data-ram-clear", html)
        self.assertIn("/api/cache/clear", html)



    def test_28_v84_cl_clle_detection_blocks_and_call_drilldown(self):
        cl_src = [
            ("0001.00", "/* Header Komentar CL */"),
            ("0002.00", "             PGM        PARM(&P1)"),
            ("0003.00", "             DCL        VAR(&P1) TYPE(*CHAR) LEN(10)"),
            ("0004.00", "             DCL        VAR(&W_USED) TYPE(*CHAR) LEN(10)"),
            ("0005.00", "             DCL        VAR(&W_DEAD) TYPE(*CHAR) LEN(5)"),
            ("0006.00", "             DCL        VAR(&W_PGM) TYPE(*CHAR) LEN(10)"),
            ("0007.00", "             DCLF       FILE(KFILBFQ/MYFILE)"),
            ("0008.00", "             MONMSG     MSGID(CPF0000) EXEC(GOTO CMDLBL(ERRTAG))"),
            ("0009.00", "             CHGVAR     VAR(&W_USED) VALUE(&P1)"),
            ("0010.00", "             OVRDBF     FILE(GFPF) TOFILE(KFILBFQ/GFPF)"),
            ("0011.00", "             RCVF"),
            ("0012.00", "             IF         COND(&W_USED *NE ' ') THEN(DO)"),
            ("0013.00", "             CALL       PGM(USRLIBBFQ/YEVI01R) +"),
            ("0014.00", "                          PARM(&W_USED)"),
            ("0015.00", "             CALLSUBR   SUBR(SR_OK)"),
            ("0016.00", "             ENDDO"),
            ("0017.00", "             CHGVAR     VAR(&W_PGM) VALUE('YDYN01R')"),
            ("0018.00", "             CALL       PGM(&W_PGM)"),
            ("0019.00", "             RTVDTAARA  DTAARA(KFILBFQ/DTA_CFG (1 10)) RTNVAR(&W_USED)"),
            ("0020.00", " ERRTAG:     RETURN"),
            ("0021.00", "             SUBR       SUBR(SR_OK)"),
            ("0022.00", "             CPYF       FROMFILE(SRCFILE) TOFILE(DSTFILE)"),
            ("0023.00", "             ENDSUBR"),
            ("0024.00", "             SUBR       SUBR(SR_MATI)"),
            ("0025.00", "             CLRPFM     FILE(UNUSEDFILE)"),
            ("0026.00", "             ENDSUBR"),
            ("0027.00", "             ENDPGM"),
        ]
        an = RPGDeadCodeAnalyzer(cl_src, src_label="USRLIBBFQ/YEVI01C", src_id="BTPNBFQSRC/QCLSRC(YEVI01C)", obj_attr="CLLE")
        an.run()
        self.assertTrue(an.is_cl)
        self.assertEqual(an.dialect, "CL / CLLE")
        sr_map = {s["name"]: s for s in an.outline_srs}
        self.assertTrue(sr_map["SR_OK"]["alive"])
        self.assertFalse(sr_map["SR_MATI"]["alive"])
        call_names = {c["program"] for c in an.impact_calls}
        self.assertIn("YEVI01R", call_names)
        self.assertIn("*VARIABLE", call_names)
        self.assertEqual(an.extpgm_proto_map.get("YEVI01R"), "USRLIBBFQ/YEVI01R")
        self.assertIn("YEVI01R", an.records[12]["calls_ext"])
        unused_names = {u["name"] for u in an.outline_soft_unused}
        self.assertIn("&W_DEAD", unused_names)
        self.assertNotIn("&P1", unused_names)
        self.assertNotIn("&W_USED", unused_names)
        crud_names = {c["name"] for c in an.impact_crud}
        self.assertTrue({"GFPF", "MYFILE", "SRCFILE", "DSTFILE"}.issubset(crud_names))
        dta_names = {d["name"] for d in an.impact_dtaaras}
        self.assertIn("DTA_CFG", dta_names)
        self.assertIn("YEVI01R", build_process_flow_txt(an.to_ui_payload()))

    def test_29_v84_cl_diff_preserves_columns_and_ignores_block_comments(self):
        cl_a = [
            ("0001.00", "/* Komentar versi lama */"),
            ("0002.00", "PGM"),
            ("0003.00", "CALL PGM(YEVI01R)"),
            ("0004.00", "ENDPGM"),
        ]
        cl_b = [
            ("0001.00", "/* Komentar versi baru */"),
            ("0002.00", "PGM"),
            ("0003.00", "CALL PGM(YEVI02R)"),
            ("0004.00", "ENDPGM"),
        ]
        d_clean = compute_rpg_diff(cl_a, cl_b, "A", "B", ignore_comments=True)
        d_raw = compute_rpg_diff(cl_a, cl_b, "A", "B", ignore_comments=False)
        self.assertEqual(d_clean["total_changes"], 1)
        self.assertEqual(d_raw["total_changes"], 2)

    def test_30_v84_shared_server_ram_cache_cross_session_and_host_isolation(self):
        sc = SharedServerSourceCache()
        src_l = [("0001.00", "     C                   RETURN")]
        an = RPGDeadCodeAnalyzer(src_l, src_label="USRLIB/SHPGM", src_id="SRCLIB/QRPGLESRC(SHPGM)")
        an.run()
        snap = {
            "obj_name": "SHPGM", "req_obj": "SHPGM", "scope_libs": ["USRLIB"],
            "prog_label": "USRLIB/SHPGM", "is_cl": False, "src_lines": src_l,
            "src_id": "SRCLIB/QRPGLESRC(SHPGM)", "pgm_lib_for_ds": "USRLIB", "pgmref_data": {},
            "payload": an.to_ui_payload(), "clean_txt": an.build_clean_flow_txt(),
            "clean_txt_hide_unused": an.build_clean_flow_txt(True),
            "marked_txt": an.build_marked_txt(), "ds_parser": None, "cached_at": time.time(),
        }
        sc.put_analysis("10.1.1.10", ["USRLIB"], "", "SHPGM", snap)
        _, hit = sc.get_analysis("10.1.1.10", ["USRLIB"], "", "SHPGM")
        self.assertIsNotNone(hit)
        _, miss_host = sc.get_analysis("10.1.1.99", ["USRLIB"], "", "SHPGM")
        self.assertIsNone(miss_host)
        sess_b = ClientSession("TOK_B", "10.0.0.22")
        p_b = sess_b.activate_cached_analysis(hit, from_shared=True)
        self.assertEqual(p_b["meta"]["program"], "USRLIB/SHPGM")
        sc.evict_analysis("10.1.1.10", ["USRLIB"], "", "SHPGM")
        _, after_ev = sc.get_analysis("10.1.1.10", ["USRLIB"], "", "SHPGM")
        self.assertIsNone(after_ev)

    def test_31_v84_config_shared_source_cache_persistence(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            c0 = load_app_config(td)
            self.assertFalse(c0["shared_source_cache"])
            c0["shared_source_cache"] = True
            self.assertTrue(save_app_config(c0, td))
            c1 = load_app_config(td)
            self.assertTrue(c1["shared_source_cache"])

    def test_32_v84_frontend_diff_modes_hunk_nav_and_cl_highlight(self):
        html = render_web_ui_html(offline=False, session_token="TOK84")
        for needle in (
            'id="btn-diff-mode-raw"',
            'id="btn-diff-mode-clean"',
            'id="btn-diff-refresh"',
            'id="btn-diff-prev"',
            'id="btn-diff-next"',
            'id="diff-nav-pos"',
            "jumpToDiffHunk",
            "tok-clvar",
            "CALLSUBR",
            "OVRDBF",
            "from_shared_cache",
        ):
            self.assertIn(needle, html)



    def test_33_v85_sqlite_precheck_1row_skip_and_delta_upsert(self):
        import tempfile
        
        with tempfile.TemporaryDirectory() as td:
            old_ov = relasi.REL_CACHE_DIR_OVERRIDE
            relasi.REL_CACHE_DIR_OVERRIDE = td
            try:
                init_rel_sqlite_db()
                state_as400 = {
                    "objects": [
                        ("YEVI01C", "*PGM", "CLLE", 40960, "2026-10-01-10.00.00", "2026-10-01-10.00.00", "", "CL CALLER"),
                        ("YEVI01R", "*PGM", "RPGLE", 81920, "2026-10-01-10.00.00", "2026-10-01-10.00.00", "", "RPG TARGET"),
                        ("GFPF", "*FILE", "PF", 1048576, "2025-01-01-08.00.00", "2026-12-01-09.00.00", "", "MASTER PF"),
                    ],
                    "prog_refs": {
                        "YEVI01C": [("USRLIB", "YEVI01C", "*LIBL", "YEVI01R", "*PGM", "0")],
                        "YEVI01R": [("USRLIB", "YEVI01R", "*LIBL", "GFPF", "*FILE", "1")],
                    },
                    "dbr": [("USRLIB", "GFPF", "USRLIB", "GFLF01")],
                    "progref_sql_calls": 0,
                    "dbr_sql_calls": 0,
                }
                class FakeAs400Cur:
                    def __init__(self):
                        self._rows = []
                        self.description = []
                    def execute(self, sql):
                        su = sql.upper()
                        if "OBJECT_STATISTICS" in su and "COUNT(*)" in su and "*PGM" in su:
                            pgms = [o for o in state_as400["objects"] if o[1] in PGM_OBJECT_TYPES]
                            self._rows = [(
                                len(pgms),
                                max((o[4] for o in pgms), default=""),
                                max((o[5] for o in pgms), default=""),
                                max((o[6] for o in pgms), default=""),
                                sum(o[3] for o in pgms),
                            )]
                        elif "OBJECT_STATISTICS" in su and "COUNT(*)" in su and "*FILE" in su:
                            fls = [o for o in state_as400["objects"] if o[1] == "*FILE"]
                            self._rows = [(len(fls), max((o[4] for o in fls), default=""))]
                        elif "OBJECT_STATISTICS" in su and "*ALL" in su:
                            self._rows = list(state_as400["objects"])
                        elif "QADBFDEP" in su:
                            state_as400["dbr_sql_calls"] += 1
                            self._rows = list(state_as400["dbr"])
                        elif "PROGRAM_REFERENCES" in su:
                            state_as400["progref_sql_calls"] += 1
                            out = []
                            for pnm, rws in state_as400["prog_refs"].items():
                                if "IN (" not in su or f"'{pnm}'" in su:
                                    out.extend(rws)
                            self._rows = out
                        else:
                            self._rows = []
                    def fetchone(self):
                        return self._rows[0] if self._rows else None
                    def fetchall(self):
                        return self._rows
                class FakeAs400Conn:
                    def cursor(self):
                        return FakeAs400Cur()

                fconn = FakeAs400Conn()
                r1 = sync_delta_library_sqlite(fconn, "USRLIB", ["USRLIB"])
                self.assertFalse(r1["skipped"])
                self.assertEqual(rebuild_all_memory_indexes(), 2)
                first_progref_calls = state_as400["progref_sql_calls"]
                first_dbr_calls = state_as400["dbr_sql_calls"]

                val_ok = validate_libraries_against_as400(fconn, ["USRLIB"])
                self.assertFalse(val_ok["any_changes"])
                self.assertEqual(val_ok["libraries"][0]["status"], "SYNCED")
                self.assertTrue(val_ok["libraries"][0]["precheck_hit"])

                # Pertumbuhan data transaksi PF harian (OBJSIZE & CHANGE_TIMESTAMP berubah) -> TETAP SYNCED!
                state_as400["objects"][2] = ("GFPF", "*FILE", "PF", 9999999, "2025-01-01-08.00.00", "2026-12-04-13.55.00", "", "MASTER PF")
                val_pf_grow = validate_libraries_against_as400(fconn, ["USRLIB"])
                self.assertFalse(val_pf_grow["any_changes"])
                self.assertEqual(val_pf_grow["libraries"][0]["status"], "SYNCED")

                # Rollback / Restore 1 PGM (OBJCREATED mundur, RESTORE_TIMESTAMP maju) -> terdeteksi & hanya 1 PGM ditarik!
                state_as400["objects"][1] = ("YEVI01R", "*PGM", "RPGLE", 82000, "2026-09-01-08.00.00", "2026-10-01-10.00.00", "2026-12-04-14.00.00", "RPG TARGET V2")
                state_as400["prog_refs"]["YEVI01R"] = [
                    ("USRLIB", "YEVI01R", "*LIBL", "GFPF", "*FILE", "1"),
                    ("USRLIB", "YEVI01R", "*LIBL", "YNEW02R", "*PGM", "0"),
                ]
                val_chg = validate_libraries_against_as400(fconn, ["USRLIB"])
                self.assertTrue(val_chg["any_changes"])
                self.assertEqual(val_chg["total_delta_pgms"], 1)
                self.assertEqual(val_chg["total_delta_files"], 0)

                r2 = sync_delta_library_sqlite(fconn, "USRLIB", ["USRLIB"])
                self.assertFalse(r2["skipped"])
                self.assertEqual(r2["updated_pgms"], 1)
                self.assertEqual(state_as400["dbr_sql_calls"], first_dbr_calls)
                self.assertEqual(state_as400["progref_sql_calls"], first_progref_calls + 1)
                self.assertEqual(rebuild_all_memory_indexes(), 3)
            finally:
                relasi.REL_CACHE_DIR_OVERRIDE = old_ov

    def test_34_v85_upsert_only_protects_against_restricted_user_authority(self):
        import tempfile
        
        with tempfile.TemporaryDirectory() as td:
            old_ov = relasi.REL_CACHE_DIR_OVERRIDE
            relasi.REL_CACHE_DIR_OVERRIDE = td
            try:
                init_rel_sqlite_db()
                with _DB_LOCK:
                    db = _open_rel_db()
                    with db:
                        for i in range(10):
                            nm = f"YPGM{i:02d}R"
                            db.execute("INSERT INTO obj_desc VALUES ('USRLIB', ?, '*PGM', 'DESC')", (nm,))
                            db.execute("INSERT INTO impact_rel VALUES ('USRLIB', ?, 'DESC', '*LIBL', 'GFPF', '', '*FILE', 'Input')", (nm,))
                            db.execute("INSERT INTO obj_stamps VALUES ('USRLIB', ?, '*PGM', 'RPGLE', 1000, '2026-01-01', '2026-01-01', '', 'DESC')", (nm,))
                        db.execute("INSERT INTO lib_meta (library, has_desc, has_dbr, has_rel, pgm_count, pgm_max_created, pgm_max_changed, pgm_sum_size) VALUES ('USRLIB', 1, 1, 1, 10, '2026-01-01', '2026-01-01', 10000)")
                    db.close()

                live_b = {
                    ("YPGM00R", "*PGM"): {"library": "USRLIB", "obj_name": "YPGM00R", "obj_type": "*PGM", "obj_attr": "RPGLE", "obj_size": 1000, "obj_created": "2026-01-01", "obj_changed": "2026-01-01", "obj_restored": "", "obj_text": "DESC"},
                    ("YPGM01R", "*PGM"): {"library": "USRLIB", "obj_name": "YPGM01R", "obj_type": "*PGM", "obj_attr": "RPGLE", "obj_size": 1000, "obj_created": "2026-01-01", "obj_changed": "2026-01-01", "obj_restored": "", "obj_text": "DESC"},
                }
                _, cached = _load_cached_lib_stamps("USRLIB")
                diff = _diff_stamps_against_cache(live_b, cached)
                self.assertEqual(len(diff["missing_objs"]), 8)
                self.assertTrue(diff["authority_warning"])

                class RestrictedCur:
                    def execute(self, sql):
                        su = sql.upper()
                        if "COUNT(*)" in su and "*PGM" in su:
                            self._r = [(2, "2026-01-01", "2026-01-01", "", 2000)]
                        elif "COUNT(*)" in su and "*FILE" in su:
                            self._r = [(0, "")]
                        elif "*ALL" in su:
                            self._r = [(v["obj_name"], v["obj_type"], v["obj_attr"], v["obj_size"], v["obj_created"], v["obj_changed"], v["obj_restored"], v["obj_text"]) for v in live_b.values()]
                        else:
                            self._r = []
                    def fetchone(self): return self._r[0] if self._r else None
                    def fetchall(self): return self._r
                class RestrictedConn:
                    def cursor(self): return RestrictedCur()
                sync_delta_library_sqlite(RestrictedConn(), "USRLIB", ["USRLIB"])
                self.assertEqual(rebuild_all_memory_indexes(), 10)
            finally:
                relasi.REL_CACHE_DIR_OVERRIDE = old_ov

    def test_35_v85_full_sync_prune_and_atomic_rollback(self):
        import tempfile
        
        with tempfile.TemporaryDirectory() as td:
            old_ov = relasi.REL_CACHE_DIR_OVERRIDE
            relasi.REL_CACHE_DIR_OVERRIDE = td
            try:
                init_rel_sqlite_db()
                with _DB_LOCK:
                    db = _open_rel_db()
                    with db:
                        db.execute("INSERT INTO impact_rel VALUES ('USRLIB', 'OLD99R', '', '*LIBL', 'GFPF', '', '*FILE', 'Input')")
                        db.execute("INSERT INTO lib_meta (library, has_desc, has_dbr, has_rel) VALUES ('USRLIB', 1, 1, 1)")
                    db.close()

                class FailingCur:
                    def execute(self, sql):
                        if "PROGRAM_REFERENCES" in sql or "QTEMP" in sql:
                            raise AS400ConnectionLost("link dropped")
                        self._r = [("NEW01R", "*PGM", "RPGLE", 5000, "2026-12-04", "2026-12-04", "", "NEW")] if "*ALL" in sql else [(1, "2026-12-04", "2026-12-04", "", 5000)]
                    def fetchone(self): return self._r[0] if self._r else None
                    def fetchall(self): return self._r
                class FailingConn:
                    def cursor(self): return FailingCur()
                with self.assertRaises(AS400ConnectionLost):
                    sync_full_library_sqlite(FailingConn(), "USRLIB", ["USRLIB"])
                self.assertEqual(rebuild_all_memory_indexes(), 1)
                self.assertIn(("USRLIB", "OLD99R"), callee_index)
            finally:
                relasi.REL_CACHE_DIR_OVERRIDE = old_ov

    def test_36_v85_frontend_sqlite_validate_and_delta_controls(self):
        html = render_web_ui_html(offline=False, session_token="TOK85")
        for needle in (
            "/api/rel/validate",
            "data-rel-validate",
            'data-rel-sync="delta"',
            'data-rel-sync="full"',
            "relasi_cache.db",
            "Validate vs AS/400",
            "Delta Sync (Safe Upsert)",
            "Full Re-Sync &amp; Prune",
        ):
            self.assertIn(needle, html)



    def test_37_v86_var_trace_parser_rpg_and_cl_comprehensive(self):
        # 1. Fixed RPG4 CALL(E), MOVEL tanpa spasi, EXTPGM(%TRIM(VAR)), DCL-C 1-hop constant, D-spec continuation INZ
        rpg_lines = [
            ("0001.00", "     D C_TARGET        C                   CONST('YACT001R')"),
            ("0002.00", "     D W_PGM1          S             10A"),
            ("0003.00", "     D                                     INZ('YINIT01R')"),
            ("0004.00", "     D W_PGM2          S             10A"),
            ("0005.00", "     D W_PGM3          S             10A"),
            ("0006.00", "     D RunExt          PR                  EXTPGM(%TRIM(W_PGM3))"),
            ("0007.00", "     C                   CALL(E)   W_PGM1"),
            ("0008.00", "     C                   MOVEL     'YMOVE02R'    W_PGM2"),
            ("0009.00", "     C                   CALL      W_PGM2"),
            ("0010.00", "     C                   EVAL      W_PGM3 = C_TARGET"),
            ("0011.00", "     C                   CALLP     RunExt()"),
        ]
        res_rpg = _parse_source_for_dynamic_calls_rel(rpg_lines, "QRPGLESRC")
        resolved_map = {(v, r) for v, r, t, _ in res_rpg if t == "RESOLVED_LITERAL"}
        self.assertIn(("W_PGM1", "YINIT01R"), resolved_map)
        self.assertIn(("W_PGM2", "YMOVE02R"), resolved_map)
        self.assertIn(("W_PGM3", "YACT001R"), resolved_map)

        # 2. CL/CLLE multi-line CHGVAR (+), positional CHGVAR, CALL PGM(*LIBL/&PGM), CALLPRC PRC(&PRC), non-CL source file name!
        cl_lines = [
            ("0001.00", "             PGM        PARM(&INPGM)"),
            ("0002.00", "             DCL        VAR(&INPGM) TYPE(*CHAR) LEN(10)"),
            ("0003.00", "             DCL        VAR(&PGM1) TYPE(*CHAR) LEN(10)"),
            ("0004.00", "             DCL        &PGM2 *CHAR 10 VALUE('YCL002R')"),
            ("0005.00", "             CHGVAR     VAR(&PGM1) +"),
            ("0006.00", "                          VALUE('YCL001R')"),
            ("0007.00", "             CALL       PGM(*LIBL/&PGM1)"),
            ("0008.00", "             CALLPRC    PRC(&PGM2)"),
            ("0009.00", "             CALL       PGM(&INPGM)"),
            ("0010.00", "             ENDPGM"),
        ]
        # Intentionally pass generic source file name 'QSRC' to verify auto-detection of CL!
        res_cl = _parse_source_for_dynamic_calls_rel(cl_lines, "QSRC")
        cl_resolved = {(v, r) for v, r, t, _ in res_cl if t == "RESOLVED_LITERAL"}
        cl_types = {(v, t) for v, _, t, _ in res_cl}
        self.assertIn(("&PGM1", "YCL001R"), cl_resolved)
        self.assertIn(("&PGM2", "YCL002R"), cl_resolved)
        self.assertIn(("&INPGM", "FROM_ENTRY_PARM"), cl_types)

    def test_38_v86_trace_var_4layer_ram_and_crosslib_source_lookup(self):
        import tempfile
        
        with tempfile.TemporaryDirectory() as td:
            old_ov = relasi.REL_CACHE_DIR_OVERRIDE
            relasi.REL_CACHE_DIR_OVERRIDE = td
            try:
                init_rel_sqlite_db()
                # Case A: Object in USRLIB, source lives in separate SRCLIB (not in scope_libs!) -> Layer 3B finds it!
                class CrossLibCur:
                    def __init__(self):
                        self._rows = []
                        self.description = []
                    def execute(self, sql):
                        su = sql.upper()
                        if "SYSPARTITIONSTAT" in su and "NOT IN" in su:
                            self._rows = [("SRCLIB", "QRPGLESRC", "YDYN01R")]
                        elif "CREATE OR REPLACE ALIAS" in su or "DROP ALIAS" in su:
                            self._rows = []
                        elif "TMP_CLNSRC" in su:
                            self.description = [("SRCSEQ",), ("SRCDTA",)]
                            self._rows = [
                                (1.0, "     D P_TGT           S             10A   INZ('YTGT99R')"),
                                (2.0, "     C                   CALL(E)   P_TGT"),
                            ]
                        else:
                            self._rows = []
                    def fetchall(self): return self._rows
                    def fetchone(self): return self._rows[0] if self._rows else None
                class CrossLibConn:
                    def cursor(self): return CrossLibCur()

                trace_variable_calls_for_program(CrossLibConn(), "*LIBL", "YDYN01R", ["USRLIB"])
                rebuild_all_memory_indexes()
                res = analyze_full_impact_local(["USRLIB"], ["USRLIB/YDYN01R"])
                d0 = res["data"][0]
                self.assertTrue(any(v["resolved_obj"] == "YTGT99R" and v["detection_method"] == "LAYER3B_CROSSLIB_SRC" for v in d0["var_entries"]))

                # Case B: Layer 0 RAM Cache hit (0 SQL queries!)
                ram_c = {
                    ("SRC", "USRLIB", "QCLSRC", "YDYN02C"): [
                        ("0001.00", "PGM"),
                        ("0002.00", "DCL &P *CHAR 10 VALUE('YRAM88R')"),
                        ("0003.00", "CALL PGM(*LIBL/&P)"),
                        ("0004.00", "ENDPGM"),
                    ]
                }
                class ZeroQueryConn:
                    def cursor(self):
                        class C:
                            def execute(self, sql): raise AssertionError(f"Should not query AS/400 when RAM cache hits: {sql}")
                        return C()
                trace_variable_calls_for_program(ZeroQueryConn(), "USRLIB", "YDYN02C", ["USRLIB"], ram_cache=ram_c)
                rebuild_all_memory_indexes()
                res2 = analyze_full_impact_local(["USRLIB"], ["USRLIB/YDYN02C"])
                self.assertTrue(any(v["resolved_obj"] == "YRAM88R" and v["detection_method"] == "LAYER0_RAM_CACHE" for v in res2["data"][0]["var_entries"]))
            finally:
                relasi.REL_CACHE_DIR_OVERRIDE = old_ov

    def test_39_v86_dsppgmref_primary_preserves_variable_and_baseline_var_trace(self):
        import tempfile
        
        with tempfile.TemporaryDirectory() as td:
            old_ov = relasi.REL_CACHE_DIR_OVERRIDE
            relasi.REL_CACHE_DIR_OVERRIDE = td
            try:
                init_rel_sqlite_db()
                # Pre-seed a migrated var_trace before obj_stamps baseline exists
                clear_var_from_sqlite(pgm_pairs=[("USRLIB", "YDYN10R")], append_rows=[
                    ["USRLIB", "YDYN10R", "USRLIB/QRPGLESRC(YDYN10R)", "MIGRATED", "W_PGM", "YSUB10R", "RESOLVED_LITERAL", "EVAL W_PGM='YSUB10R'"]
                ])
                class DspPrimaryCur:
                    def __init__(self):
                        self._r = []
                        self.description = []
                    def execute(self, sql):
                        su = sql.upper()
                        if "OBJECT_STATISTICS" in su and "COUNT(*)" in su and "*PGM" in su:
                            self._r = [(1, "2026-12-01", "2026-12-01", "", 40960)]
                        elif "OBJECT_STATISTICS" in su and "COUNT(*)" in su and "*FILE" in su:
                            self._r = [(0, "")]
                        elif "OBJECT_STATISTICS" in su and "*ALL" in su:
                            self._r = [("YDYN10R", "*PGM", "RPGLE", 40960, "2026-12-01", "2026-12-01", "", "DYN CALLER")]
                        elif "SELECT * FROM QTEMP.REF_" in su or "SELECT * FROM QTEMP.RDLT_" in su:
                            self.description = [("WHLIB",), ("WHPNAM",), ("WHLNAM",), ("WHFNAM",), ("WHOTYP",), ("WHFUSG",)]
                            self._r = [
                                ("USRLIB", "YDYN10R", "*LIBL", "*VARIABLE", "*PGM", 0),
                                ("USRLIB", "YDYN10R", "*LIBL", "GFPF", "*FILE", 1),
                            ]
                        else:
                            self._r = []
                    def fetchone(self): return self._r[0] if self._r else None
                    def fetchall(self): return self._r
                class DspPrimaryConn:
                    def cursor(self): return DspPrimaryCur()

                sync_delta_library_sqlite(DspPrimaryConn(), "USRLIB", ["USRLIB"])
                rebuild_all_memory_indexes()
                res = analyze_full_impact_local(["USRLIB"], ["USRLIB/YDYN10R"])
                d0 = res["data"][0]
                self.assertTrue(d0["has_var_call"])
                # Migrated var_trace preserved during initial baseline creation!
                self.assertTrue(any(v["resolved_obj"] == "YSUB10R" for v in d0["var_entries"]))
                self.assertTrue(any(c["obj_name"] == "*VARIABLE" for c in d0["callees"]))
                self.assertTrue(any(c["obj_name"] == "YSUB10R" for c in d0["callees"]))
            finally:
                relasi.REL_CACHE_DIR_OVERRIDE = old_ov

    def test_40_v86_impact_tree_zero_odbc_pf_lf_and_flat_edges(self):
        with _REL_INDEX_LOCK:
            old_callee, old_caller, old_home, old_dbr, old_var = (
                dict(callee_index), dict(caller_index), dict(OBJ_HOME_LIBS), dict(DBR_CACHE), dict(VAR_CACHE)
            )
            try:
                callee_index.clear(); caller_index.clear(); OBJ_HOME_LIBS.clear(); DBR_CACHE.clear(); VAR_CACHE.clear()
                OBJ_HOME_LIBS["GFPF"] = ["KFIL"]
                OBJ_HOME_LIBS["GFLF01"] = ["KFIL"]
                OBJ_HOME_LIBS["YPGM01R"] = ["USRLIB"]
                DBR_CACHE[("KFIL", "GFPF")].append(("KFIL", "GFLF01"))
                r1 = {"source_lib": "USRLIB", "source_pgm": "YPGM01R", "target_lib": "KFIL", "target_obj": "GFLF01", "target_desc": "LF", "object_type": "*FILE", "file_usage": "Input"}
                r2 = {"source_lib": "USRLIB", "source_pgm": "YPGM01R", "target_lib": "*LIBL", "target_obj": "*VARIABLE", "target_desc": "", "object_type": "*PGM", "file_usage": "Call / Bound"}
                callee_index[("USRLIB", "YPGM01R")].extend([r1, r2])
                caller_index["GFLF01"].append(r1)

                # Must NOT execute ANY ODBC query even if conn is passed!
                class BoomConn:
                    def cursor(self): raise AssertionError("Impact Tree must never call live ODBC!")

                # 1. PF target downstream shows LF child + reports other_dir_count (1 upstream caller via LF)
                tr_pf = build_multilevel_impact_tree(["USRLIB", "KFIL"], ["KFIL/GFPF"], max_depth=3, direction="downstream", conn=BoomConn())
                self.assertEqual(tr_pf["trees"][0]["type"], "*FILE")
                self.assertEqual(len(tr_pf["edges"]), 1)
                self.assertEqual(tr_pf["edges"][0]["child_name"], "GFLF01")
                self.assertEqual(tr_pf["other_dir_count"], 1)

                # 2. PF target upstream shows YPGM01R via LF
                tr_up = build_multilevel_impact_tree(["USRLIB", "KFIL"], ["KFIL/GFPF"], max_depth=3, direction="upstream", conn=BoomConn())
                self.assertEqual(len(tr_up["edges"]), 1)
                self.assertEqual(tr_up["edges"][0]["child_name"], "YPGM01R")

                # 3. PGM target downstream includes *VARIABLE leaf in tree & flat edges
                tr_pgm = build_multilevel_impact_tree(["USRLIB", "KFIL"], ["USRLIB/YPGM01R"], max_depth=3, direction="downstream", conn=BoomConn())
                edge_names = {e["child_name"] for e in tr_pgm["edges"]}
                self.assertIn("GFLF01", edge_names)
                self.assertIn("*VARIABLE", edge_names)
            finally:
                callee_index.clear(); callee_index.update(old_callee)
                caller_index.clear(); caller_index.update(old_caller)
                OBJ_HOME_LIBS.clear(); OBJ_HOME_LIBS.update(old_home)
                DBR_CACHE.clear(); DBR_CACHE.update(old_dbr)
                VAR_CACHE.clear(); VAR_CACHE.update(old_var)

    def test_41_v86_frontend_impact_tree_table_and_trace_var_controls(self):
        html = render_web_ui_html(offline=False, session_token="TOK86")
        for needle in (
            "Impact Tree Detail Table",
            "data-itree-switch-dir",
            "sel-itree-dir",
            "sel-itree-depth",
            "Re-Trace *VARIABLE",
            "Trace *VARIABLE Now",
            "relState.treeLoading",
        ):
            self.assertIn(needle, html)

    def test_42_v86_check_conn_error_reraises_connection_lost(self):
        with self.assertRaises(AS400ConnectionLost):
            _check_conn_error(AS400ConnectionLost("dropped"))



    def test_43_v87_full_free_slash2_comment_with_slash_star_never_eats_code(self):
        # Reproduksi persis temuan user: **free + komentar '// ... /*' (mis. path IFS '/ifs/out/*')
        # SEBELUMNYA memicu in_block_comment=True dan membuang seluruh dcl-ds/dcl-c di bawahnya sebagai COMMENT / REMARK!
        src_l = [
            ("0001.00", "**free"),
            ("0002.00", "// IFS utility — output path: /home/cbs/out/*"),
            ("0003.00", "// /* Catatan arsitektur tanpa penutup"),
            ("0798.00", "dcl-pr openFile int(10) extproc('open');"),
            ("0799.00", "  end-pr;"),
            ("0800.00", ""),
            ("0801.00", "  dcl-ds errorCode;"),
            ("0802.00", "    *n int(10) inz(0);"),
            ("0803.00", "    *n int(10) inz(0);"),
            ("0804.00", "  end-ds;"),
            ("0805.00", ""),
            ("0806.00", "  dcl-c CRLF const(x'0d25');"),
            ("0807.00", "  dcl-c WRITE_CHUNK_SIZE const(32768);"),
            ("0808.00", ""),
            ("0809.00", "dcl-s buf char(100);"),
            ("0810.00", "buf = CRLF;"),
            ("0811.00", "*inlr = *on;"),
            ("0812.00", "return;"),
        ]
        an = RPGDeadCodeAnalyzer(src_l, src_label="USRLIB/T43", src_id="USRLIB/QRPGLESRC(T43)")
        an.run()
        self.assertEqual(an.dialect, "FULL FREE-FORMAT (**FREE)")
        by_seq = {r["seq"]: r for r in an.records}
        self.assertEqual(by_seq["0002.00"]["delete_reason"], "COMMENT / REMARK")
        self.assertEqual(by_seq["0003.00"]["delete_reason"], "COMMENT / REMARK")
        for alive_seq in ("0798.00", "0799.00", "0801.00", "0802.00", "0803.00", "0804.00", "0806.00", "0807.00", "0809.00", "0810.00", "0811.00", "0812.00"):
            self.assertEqual(by_seq[alive_seq]["delete_reason"], "", f"Seq {alive_seq} salah ditandai hapus: {by_seq[alive_seq]['delete_reason']}")

    def test_44_v87_full_free_col1_seu_attr_byte_and_implicit_col1_without_directive(self):
        # 1. **free didahului byte warna SEU (\x1b**free -> ' **free')
        src_seu = [
            ("0001.00", "\x1b**free"),
            ("0002.00", "dcl-ds errorCode;"),
            ("0003.00", "      *n int(10) inz(0);"),
            ("0004.00", "end-ds;"),
            ("0005.00", "dcl-c CRLF const(x'0d25');"),
            ("0006.00", "if errorCode = CRLF;"),
            ("0007.00", "else;"),
            ("0008.00", "endif;"),
            ("0009.00", "return;"),
        ]
        an_seu = RPGDeadCodeAnalyzer(src_seu)
        an_seu.run()
        self.assertEqual(an_seu.dialect, "FULL FREE-FORMAT (**FREE)")
        for r in an_seu.records:
            self.assertEqual(r["delete_reason"], "", f"SEU **free seq {r['seq']} terhapus: {r['delete_reason']}")
        self.assertEqual(an_seu.records[4]["free_code_up"], "DCL-C CRLF CONST(X'0D25');")

        # 2. Full-free di kolom 1 TANPA baris **free (mis. /COPY member full-free)
        src_nohdr = [
            ("0001.00", "dcl-ds myReq qualified;"),
            ("0002.00", "      *n int(10) inz(0);"),
            ("0003.00", "  acctNo char(16);"),
            ("0004.00", "end-ds;"),
            ("0005.00", "dcl-c MAX_LEN const(256);"),
            ("0006.00", "if myReq.acctNo <> '';"),
            ("0007.00", "else;"),
            ("0008.00", "endif;"),
        ]
        an_nh = RPGDeadCodeAnalyzer(src_nohdr)
        an_nh.run()
        self.assertEqual(an_nh.dialect, "FULL FREE-FORMAT (**FREE)")
        for r in an_nh.records:
            self.assertEqual(r["delete_reason"], "", f"Implicit col1 seq {r['seq']} terhapus: {r['delete_reason']}")
        # Verify DS Spec parser also reads col-1 full-free DS cleanly!
        store = DSSpecStore()
        pre = preprocess_source_for_ds_ram(src_nohdr, "USRLIB/QCPYLESRC(T44)", ["USRLIB"], None, {})
        prs = MiniDSParser(pre, ["USRLIB"], store)
        prs.parse_local_only()
        self.assertIn("MYREQ", prs.ds_defs)
        self.assertEqual(prs.ds_defs["MYREQ"]["total_length"], 20)

    def test_45_v87_unclosed_slash_star_in_rpgle_never_wipes_file(self):
        src_l = [
            ("0001.00", "**free"),
            ("0002.00", "/* unclosed decorative banner without closing marker"),
            ("0003.00", "dcl-s a int(10);"),
            ("0004.00", "a = 1;"),
            ("0005.00", "return;"),
        ]
        an = RPGDeadCodeAnalyzer(src_l)
        an.run()
        by_seq = {r["seq"]: r for r in an.records}
        self.assertEqual(by_seq["0002.00"]["delete_reason"], "COMMENT / REMARK")
        self.assertEqual(by_seq["0003.00"]["delete_reason"], "")
        self.assertEqual(by_seq["0004.00"]["delete_reason"], "")
        self.assertEqual(by_seq["0005.00"]["delete_reason"], "")

    def test_46_v87_diff_full_free_with_slash2_ifs_path_preserves_code(self):
        a = [
            ("0001.00", "**free"),
            ("0002.00", "// path /ifs/dir/*"),
            ("0003.00", "dcl-c CRLF const(x'0d25');"),
            ("0004.00", "return;"),
        ]
        b = [
            ("0001.00", "**free"),
            ("0002.00", "// path /ifs/dir/*"),
            ("0003.00", "dcl-c CRLF const(x'0d0a');"),
            ("0004.00", "return;"),
        ]
        diff = compute_rpg_diff(a, b, ignore_comments=True)
        self.assertEqual(diff["stats"]["replace"], 1)
        self.assertEqual(diff["stats"]["equal"], 2)  # **free and return;

    def test_47_v90_rpg3_5char_opcodes_and_io(self):
        src_l = [
            ("0001.00", "     FCUSTPF  UF  E           K        DISK"),
            ("0002.00", "     C           KKEY      CHAINCUSTPF               90"),
            ("0003.00", "     C   N90               UPDATCUSTPF"),
            ("0004.00", "     C                     REDPECUSTPF               91"),
            ("0005.00", "     C   N91               DELETCUSTPF"),
            ("0006.00", "     C                     UNLCKCUSTPF"),
            ("0007.00", "     C                     EXCPTDTL"),
            ("0008.00", "     C                     COMIT"),
            ("0009.00", "     C           WAMT      DEFN AMT1      WTOT"),
            ("0010.00", "     C                     XFOOTARR1      WSUM"),
            ("0011.00", "     C                     RETRN"),
        ]
        an = RPGDeadCodeAnalyzer(src_l, src_label="KFIL/T47")
        an.run()
        self.assertIn("RPG III", an.dialect)
        crud = {c["name"]: set(c["ops"]) for c in an.impact_crud}
        self.assertTrue({"READ", "UPDATE", "DELETE"}.issubset(crud.get("CUSTPF", set())))

    def test_48_v90_leavesr_on_exit_foreach_and_dtaara(self):
        src_l = [
            ("0001.00", "**FREE"),
            ("0002.00", "dcl-s dta char(50) dtaara('MYDA');"),
            ("0003.00", "dcl-s arr char(10) dim(3);"),
            ("0004.00", "dcl-s itm char(10);"),
            ("0005.00", "dcl-proc mainProc;"),
            ("0006.00", "  in dta;"),
            ("0007.00", "  for-each itm in arr;"),
            ("0008.00", "    exsr subA;"),
            ("0009.00", "  endfor;"),
            ("0010.00", "  out dta;"),
            ("0011.00", "  on-exit;"),
            ("0012.00", "    return;"),
            ("0013.00", "  begsr subA;"),
            ("0014.00", "    leavesr;"),
            ("0015.00", "  endsr;"),
            ("0016.00", "end-proc;"),
        ]
        an = RPGDeadCodeAnalyzer(src_l, src_label="LIB/T48")
        an.run()
        self.assertTrue(any(d["name"] == "MYDA" for d in an.impact_dtaaras))
        by_seq = {r["seq"]: r for r in an.records}
        self.assertEqual(by_seq["0007.00"]["op"], "FOR-EACH")
        self.assertEqual(by_seq["0011.00"]["op"], "ON-EXIT")
        self.assertEqual(by_seq["0014.00"]["op"], "LEAVESR")

    def test_49_v90_data_into_data_gen_and_dclc_extpgm(self):
        src_l = [
            ("0001.00", "**FREE"),
            ("0002.00", "dcl-c C_PGM 'YACT001R';"),
            ("0003.00", "dcl-pr CallAct extpgm(C_PGM);"),
            ("0004.00", "end-pr;"),
            ("0005.00", "dcl-s jTxt varchar(500);"),
            ("0006.00", "dcl-ds dsIn qualified;"),
            ("0007.00", "  id char(10);"),
            ("0008.00", "end-ds;"),
            ("0009.00", "data-into dsIn %data(jTxt) %parser('YAJLINTO');"),
            ("0010.00", "CallAct();"),
            ("0011.00", "data-gen dsIn %data(jTxt) %gen('YAJLDTAGEN');"),
            ("0012.00", "return;"),
        ]
        an = RPGDeadCodeAnalyzer(src_l, src_label="LIB/T49")
        an.run()
        call_pgms = {c["program"] for c in an.impact_calls}
        self.assertIn("YACT001R", call_pgms)
        self.assertIn("YAJLINTO", call_pgms)
        self.assertIn("YAJLDTAGEN", call_pgms)

    def test_50_v90_exec_sql_3level_hostvars_cte_ignore_and_call(self):
        src_l = [
            ("0001.00", "**FREE"),
            ("0002.00", "dcl-s wInd int(5);"),
            ("0003.00", "dcl-ds root qualified;"),
            ("0004.00", "  dcl-ds sub;"),
            ("0005.00", "    fld char(10);"),
            ("0006.00", "  end-ds;"),
            ("0007.00", "end-ds;"),
            ("0008.00", "exec sql with cte1 as (select col1 from ORDPF) select extract(year from curdate()) into :root.sub.fld :wInd from cte1 for update of col1;"),
            ("0009.00", "exec sql call KFIL/MYSP();"),
            ("0010.00", "return;"),
        ]
        an = RPGDeadCodeAnalyzer(src_l, src_label="LIB/T50")
        an.run()
        tbls = {c["name"] for c in an.impact_crud}
        self.assertIn("ORDPF", tbls)
        self.assertNotIn("CTE1", tbls)
        self.assertTrue(any(c["program"] == "MYSP" for c in an.impact_calls))
        unused_names = {u["name"] for u in an.outline_soft_unused}
        self.assertNotIn("WIND", unused_names)

    def test_51_v90_hybrid_without_free_seu_color_and_tag_recovery(self):
        src_l = [
            ("0001.00", "     <*š Header SEU attribute before star"),
            ("0002.00", "     FMYFILE   IF   E           K DISK"),
            ("0003.00", "     C     1             IFEQ      2"),
            ("0004.00", "     C                   GOTO      RECOVER"),
            ("0005.00", "     C                   EVAL      X = 1"),
            ("0006.00", "     C     RECOVER       TAG"),
            ("0007.00", "     C                   ENDIF"),
            ("0008.00", "       close MYFILE; open MYFILE;"),
            ("0009.00", "       return;"),
        ]
        an = RPGDeadCodeAnalyzer(src_l, src_label="LIB/T51")
        an.run()
        by_seq = {r["seq"]: r for r in an.records}
        self.assertEqual(by_seq["0001.00"]["delete_reason"], "COMMENT / REMARK")
        self.assertNotEqual(by_seq["0005.00"]["delete_reason"], "")
        self.assertEqual(by_seq["0008.00"]["delete_reason"], "")
        self.assertEqual(by_seq["0009.00"]["delete_reason"], "")
        unused_names = {u["name"] for u in an.outline_soft_unused}
        self.assertNotIn("MYFILE", unused_names)

    def test_52_v90_cl_multiline_positional_rtv_and_dead_subr(self):
        cl_l = [
            ("0001.00", "             PGM"),
            ("0002.00", "             DCL VAR(&A) TYPE(*CHAR) LEN(10)"),
            ("0003.00", "             RTVDTAARA DTAARA(LIB1/DA1 *ALL) +"),
            ("0004.00", "                       RTNVAR(&A)"),
            ("0005.00", "             CALL ALIVEPGM (&A)"),
            ("0006.00", "             RETURN"),
            ("0007.00", "             SUBR SUBR(DEADSR)"),
            ("0008.00", "             OVRDBF FILE(DEADFILE) TOFILE(LIB1/REALDEAD)"),
            ("0009.00", "             CALL DEADPGM"),
            ("0010.00", "             ENDSUBR"),
            ("0011.00", "             ENDPGM"),
        ]
        an = RPGDeadCodeAnalyzer(cl_l, src_label="LIB/T52C", src_id="QCLLESRC")
        an.run()
        self.assertTrue(an.is_cl)
        call_pgms = {c["program"] for c in an.impact_calls}
        self.assertIn("ALIVEPGM", call_pgms)
        self.assertNotIn("DEADPGM", call_pgms)
        full_call_pgms = {c["program"] for c in an._full_impact_calls}
        self.assertIn("DEADPGM", full_call_pgms)
        self.assertTrue(any(d["name"] == "DA1" for d in an.impact_dtaaras))
        crud_names = {c["name"] for c in an.impact_crud}
        self.assertNotIn("REALDEAD", crud_names)

    def test_53_v90_ds_parser_samepos_const_dim_extname_fmt_and_ucs2(self):
        src_l = [
            ("0001.00", "**FREE"),
            ("0002.00", "dcl-c C_LEN const(10);"),
            ("0003.00", "dcl-c C_DIM const(4);"),
            ("0004.00", "dcl-ds dsHdr qualified;"),
            ("0005.00", "  fldA char(C_LEN);"),
            ("0006.00", "  fldAlt char(5) samepos(fldA);"),
            ("0007.00", "  fldUcs2 ucs2(6);"),
            ("0008.00", "  fldArr packed(7:2) dim(C_DIM);"),
            ("0009.00", "end-ds;"),
            ("0010.00", "dcl-ds dsExt extname('MYLIB/MYPF':'MYFMT');"),
            ("0011.00", "end-ds;"),
        ]
        store = DSSpecStore()
        store.pf_fields_by_name[("MYLIB", "MYPF")] = [
            {"name": "COL1", "data_type": "A", "length": 8, "scale": 0, "desc": "Col 1"}
        ]
        ram_c = {}
        pre = preprocess_source_for_ds_ram(src_l, "QRPGLESRC", ["MYLIB"], None, ram_c)
        prs = MiniDSParser(pre, ["MYLIB"], store, ram_cache=ram_c)
        prs.parse_local_only()
        ds_hdr = prs.ds_defs["DSHDR"]
        prs.ensure_ds_resolved_on_demand(ds_hdr)
        rows = {r["field"]: r for r in prs.get_clean_rows(ds_hdr)}
        self.assertEqual(rows["FLDA"]["start"], 1)
        self.assertEqual(rows["FLDALT"]["start"], 1)
        self.assertEqual(rows["FLDUCS2"]["length"], 12)
        self.assertEqual(rows["FLDARR[]"]["length"], 16)
        ds_ext = prs.ds_defs["DSEXT"]
        needs_files, _, _ = prs._collect_ds_external_needs(ds_ext)
        self.assertIn(("MYLIB", "MYPF", "MYFMT"), needs_files)
        self.assertEqual(calc_ibmi_byte_size("B", 18), 8)

    def test_54_v90_ds_store_missing_cols_and_nested_likeds(self):
        src_l = [
            ("0001.00", "**FREE"),
            ("0002.00", "dcl-ds parent qualified;"),
            ("0003.00", "  dcl-ds child;"),
            ("0004.00", "    subf char(5);"),
            ("0005.00", "  end-ds;"),
            ("0006.00", "end-ds;"),
            ("0007.00", "dcl-ds copyChild likeds(parent.child);"),
        ]
        store = DSSpecStore()
        store.missing_cols.add("NOSUCHCOL")
        ram_c = {"sentinel": 1}
        pre = preprocess_source_for_ds_ram(src_l, "QRPGLESRC", ["USRLIB"], None, ram_c)
        prs = MiniDSParser(pre, ["USRLIB"], store, ram_cache=ram_c)
        prs.parse_local_only()
        self.assertIs(prs.ram_cache, ram_c)
        self.assertEqual(prs.ds_defs["COPYCHILD"]["total_length"], 5)

    def test_55_v90_exporter_sanitization_csv_xlsx_mermaid_drawio(self):
        store = DSSpecStore()
        prs = MiniDSParser([], ["LIB"], store)
        ds_obj = prs._make_ds("DS_INJ", "", "0001.00")
        ds_obj["fields"].append({
            "name": "FLD1", "dtype": "A", "length": 5, "dec": 0,
            "from_pos": 0, "to_pos": 0, "is_from_to": False,
            "explicit_byte_len": 0, "len_adj": 0, "raw_kw": "",
            "desc": "=CMD|'/C calc'!A0",
        })
        prs._resolve_ds(ds_obj)
        items = [{"prog_label": "LIB/PGM", "ds_key": "DS_INJ", "ds_obj": ds_obj, "parser": prs}]
        csv_txt = build_ds_spec_csv(items)
        self.assertIn("'=CMD|'/C calc'!A0", csv_txt)
        xlsx_b = build_ds_spec_xlsx_bytes(items)
        with zipfile.ZipFile(io.BytesIO(xlsx_b), "r") as zf:
            s_xml = zf.read("xl/worksheets/sheet1.xml").decode("utf-8")
        self.assertIn("'=CMD|'/C calc'!A0", s_xml)
        m_lbl = _sanitize_mermaid_label("A < B && C [1] | " + ("X" * 60), max_len=30)
        self.assertIn("&lt;", m_lbl)
        self.assertTrue(m_lbl.endswith("..."))
        an = RPGDeadCodeAnalyzer([("0001.00", "**FREE"), ("0002.00", "if a < b; return; endif; return;")])
        an.run()
        d_xml = build_drawio_xml(an.to_ui_payload(), mode="flowchart")
        self.assertIn("html=0;", d_xml)

    def test_56_v90_shared_cache_lru_and_filemeta_eviction(self):
        lru = ThreadSafeLRUCache(max_size=2)
        lru["A"] = 1
        lru["B"] = 2
        self.assertEqual(lru.get("A"), 1)  # B is now LRU
        lru["C"] = 3
        self.assertIsNone(lru.get("B"))
        self.assertEqual(len(lru), 2)

        sc = SharedServerSourceCache()
        proxy = sc.get_raw_proxy("H1")
        proxy[("FILEMETA_V5", "LIB1", "MYPGM")] = {"meta": 1}
        proxy[("SRC", "LIB1", "QRPGLESRC", "MYPGM")] = [("0001.00", "**FREE")]
        self.assertEqual(len(proxy), 2)
        self.assertIn(("FILEMETA_V5", "LIB1", "MYPGM"), proxy.keys())
        sc.evict_analysis("H1", ["LIB1"], "", "MYPGM")
        self.assertNotIn(("FILEMETA_V5", "LIB1", "MYPGM"), proxy)

    def test_57_v90_clean_text_seu_and_config_bool_guard(self):
        import tempfile
        self.assertEqual(clean_text("AB\x1cCD\x00EF"), "AB CD EF")
        self.assertEqual(clean_val("  my#fld\x1f  "), "MY#FLD")
        with tempfile.TemporaryDirectory() as td:
            cfg_p = get_config_path(td)
            with open(cfg_p, "w", encoding="utf-8") as f:
                json.dump({"port": True, "idle_timeout": False}, f)
            loaded = load_app_config(td)
            self.assertEqual(loaded["port"], DEFAULT_PORT)
            self.assertIs(type(loaded["port"]), int)
            self.assertEqual(loaded["idle_timeout"], DEFAULT_CONFIG["idle_timeout"])
            # Bare relative filename inside save_app_config should not fail with FileNotFoundError
            old_cwd = os.getcwd()
            try:
                os.chdir(td)
                ok_cfg = save_app_config(loaded, base_dir=td)
                self.assertTrue(ok_cfg)
                self.assertTrue(os.path.exists(cfg_p))
            finally:
                os.chdir(old_cwd)

    def test_58_v90_check_conn_error_and_runtime_prefixes(self):
        class NonCommSqlErr(Exception):
            pass
        # SQL42S02 (table not found) should NOT trigger AS400ConnectionLost
        _check_conn_error(NonCommSqlErr("42S02 Object not found in library"))
        # 08S01 communication link failure MUST raise AS400ConnectionLost
        with self.assertRaises(AS400ConnectionLost):
            _check_conn_error(NonCommSqlErr("('08S01', '[08S01] Communication link failure')"))
        self.assertFalse("QSNDDTAQ".startswith(IBM_PGM_RUNTIME_PREFIXES))
        self.assertTrue("QRNXUTIL".startswith(IBM_PGM_RUNTIME_PREFIXES))
        self.assertTrue("QSNAPI".startswith(IBM_SRVPGM_RUNTIME_PREFIXES))

    def test_59_v90_download_source_equation_priority_and_l3_isolation(self):
        class Cur59:
            def __init__(self):
                self._r = []
                self.queries = []
                self.description = None
                self._alias_sql = ""
            def execute(self, sql, params=None):
                self.queries.append(sql)
                su = sql.upper()
                self.description = None
                if "SYSPARTITIONSTAT" in su and "'EXPLIB'" in su:
                    self._r = [("EXPLIB", "EQCPYLESRC", "DSPS_A"), ("EXPLIB", "QRPGLESRC", "DSPS_A")]
                elif "SYSPARTITIONSTAT" in su:
                    self._r = [("OTHERLIB", "QRPGLESRC", "DSPS_A")]
                elif "CREATE OR REPLACE ALIAS" in su:
                    self._alias_sql = su
                    self._r = []
                elif "TMP_CLNSRC" in su and "EXPLIB" in self._alias_sql and "QRPGLESRC" in self._alias_sql:
                    self.description = [("SRCSEQ",), ("SRCDTA",)]
                    self._r = [(1.0, "**FREE"), (2.0, "return;")]
                else:
                    self._r = []
            def fetchall(self): return self._r
            def close(self): pass
        class Conn59:
            def cursor(self): return Cur59()
        ram = {}
        lines, plbl, src_id = download_source_3layer_ram(Conn59(), "DSPS_A", ["KFIL", "USRLIB"], ram, explicit_lib="EXPLIB")
        self.assertIsNotNone(lines)
        self.assertEqual(plbl, "EXPLIB/DSPS_A")
        self.assertEqual(src_id, "EXPLIB/QRPGLESRC(DSPS_A)")

    def test_60_v90_lookup_file_metadata_arcad_exclusion(self):
        sqls_seen = []
        class Cur60:
            def __init__(self):
                self._r = []
                self.description = None
            def execute(self, sql, params=None):
                sqls_seen.append(sql)
                self.description = None
                if "QSYS2.SYSTABLES" in sql:
                    self._r = [("KFILDM3",)] if "NOT LIKE 'EQ1A%'" in sql else []
                elif "QTEMP.TMPFMT" in sql:
                    self.description = [("RFLIB",), ("RFNAME",)]
                    self._r = [("KFILDM3", "GZH731R")]
                elif "QSYS2.SYSCOLUMNS" in sql:
                    self._r = [("FIELD1", "FIELD1")]
                else:
                    self._r = []
            def fetchall(self): return self._r
            def close(self): pass
        class Conn60:
            def cursor(self): return Cur60()
        meta = lookup_file_metadata_ram(Conn60(), "GZH731", ["EQ1A001", "KFILDM3"], {})
        self.assertTrue(meta["found"])
        self.assertEqual(meta["lib"], "KFILDM3")
        self.assertTrue(any("NOT LIKE 'EQ1A%'" in s for s in sqls_seen))

    def test_61_v90_sqlite_wal_indexes_and_status_snapshot(self):
        import tempfile
        
        with tempfile.TemporaryDirectory() as td:
            relasi.REL_CACHE_DIR_OVERRIDE = td
            init_rel_sqlite_db()
            with _DB_LOCK:
                db = _open_rel_db()
                try:
                    idxs = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='index'").fetchall()}
                    self.assertNotIn("idx_stamps_lib", idxs)
                    self.assertNotIn("idx_desc_lib", idxs)
                    self.assertNotIn("idx_dbr_pflib", idxs)
                    self.assertNotIn("idx_rel_src", idxs)
                    self.assertIn("idx_rel_tgt", idxs)
                    self.assertIn("idx_var_src", idxs)
                    with db:
                        db.execute("INSERT INTO impact_rel VALUES ('L1', 'P1', '', '*LIBL', '*VARIABLE', '', '*PGM', 'Call')")
                        db.execute("INSERT INTO var_trace (source_lib, source_pgm, src_location, detection_method, var_name, resolved_obj, resolution_type, evidence_line) VALUES ('L1','P1','L1/S(P1)','M','W','TGT','RESOLVED_LITERAL','W=''TGT''')")
                finally:
                    db.close()
            rebuild_all_memory_indexes()
            snap = get_rel_status_snapshot()
            self.assertEqual(snap["total_rel_count"], 1)
            self.assertEqual(snap["status"][0]["var_total"], 1)
            self.assertEqual(snap["status"][0]["var_done"], 1)

    def test_62_v90_relasi_delta_auth_preserve_and_full_prune_dbr(self):
        import tempfile
        
        with tempfile.TemporaryDirectory() as td:
            relasi.REL_CACHE_DIR_OVERRIDE = td
            init_rel_sqlite_db()
            with _DB_LOCK:
                db = _open_rel_db()
                with db:
                    for i in range(6):
                        db.execute("INSERT INTO obj_stamps VALUES ('L62', ?, '*PGM', 'RPGLE', 1000, '2026-01-01', '2026-01-01', '', 'D')", (f"P{i}",))
                        db.execute("INSERT INTO impact_rel VALUES ('L62', ?, 'D', '*LIBL', 'PF1', '', '*FILE', 'Input')", (f"P{i}",))
                    db.execute("INSERT INTO lib_meta (library, has_desc, has_dbr, has_rel, pgm_count, pgm_max_created, pgm_max_changed, pgm_sum_size) VALUES ('L62', 1, 1, 1, 6, '2026-01-01', '2026-01-01', 6000)")
                    db.execute("INSERT INTO dbr_rel VALUES ('OTHERPF', 'PFX', 'L62', 'STALE_LF')")
                db.close()

            class Cur62:
                def __init__(self): self._r = []
                def execute(self, sql):
                    su = sql.upper()
                    if "COUNT(*)" in su and "*PGM" in su:
                        self._r = [(1, "2026-01-01", "2026-01-01", "", 1000)]
                    elif "COUNT(*)" in su and "*FILE" in su:
                        self._r = [(0, "")]
                    elif "*ALL" in su:
                        # Restricted user sees only 1 of 6 PGMs -> triggers authority_warning (>10%)
                        self._r = [("P0", "*PGM", "RPGLE", 1000, "2026-01-01", "2026-01-01", "", "D")]
                    else:
                        self._r = []
                def fetchone(self): return self._r[0] if self._r else None
                def fetchall(self): return self._r
                def close(self): pass
            class Conn62:
                def cursor(self): return Cur62()

            sync_delta_library_sqlite(Conn62(), "L62", ["L62"])
            meta_after, _ = _load_cached_lib_stamps("L62")
            self.assertEqual(meta_after["pgm_count"], 6)
            self.assertEqual(meta_after["last_sync_mode"], "DELTA_AUTH_SAFE")

            sync_full_library_sqlite(Conn62(), "L62", ["L62"])
            rebuild_all_memory_indexes()
            self.assertNotIn(("OTHERPF", "PFX"), DBR_CACHE)

    def test_63_v90_var_trace_anchored_assign_and_cl_nested_parens(self):
        rpg_l = [
            ("0001.00", "**FREE"),
            ("0002.00", "dcl-s wPgm char(10);"),
            ("0003.00", "dcl-pr Run extpgm(wPgm); end-pr;"),
            ("0004.00", "wPgm = 'PFX' + suffix;"),
            ("0005.00", "Run();"),
        ]
        res = _parse_source_for_dynamic_calls_rel(rpg_l, "QRPGLESRC")
        self.assertEqual(res[0][2], "DYNAMIC_PATTERN")
        cl_l = [
            ("0001.00", "             PGM"),
            ("0002.00", "             DCL VAR(&P) TYPE(*CHAR) LEN(10)"),
            ("0003.00", "             CHGVAR VAR(&P) VALUE('MY' *CAT %SST(&X 1 4))"),
            ("0004.00", "             CALL PGM(&P)"),
            ("0005.00", "             ENDPGM"),
        ]
        res_cl = _parse_source_for_dynamic_calls_rel(cl_l, "QCLLESRC")
        self.assertTrue(any(v == "&P" and rt == "DYNAMIC_PATTERN" for v, _, rt, _ in res_cl))

    def test_64_v90_impact_tree_max_nodes_and_c_desc_table_row(self):
        with _REL_INDEX_LOCK:
            OBJ_HOME_LIBS["ROOT"] = ["L1"]
            callee_index[("L1", "ROOT")] = [
                {"source_lib": "L1", "source_pgm": "ROOT", "target_lib": "*LIBL", "target_obj": "*VARIABLE", "target_desc": "", "object_type": "*PGM", "file_usage": "Call"},
                {"source_lib": "L1", "source_pgm": "ROOT", "target_lib": "L1", "target_obj": "A", "target_desc": "", "object_type": "*PGM", "file_usage": "Call"},
                {"source_lib": "L1", "source_pgm": "ROOT", "target_lib": "L1", "target_obj": "B", "target_desc": "", "object_type": "*PGM", "file_usage": "Call"},
            ]
            VAR_CACHE[("L1", "ROOT")] = [
                {"source_lib": "L1", "source_pgm": "ROOT", "src_location": "L1/S(ROOT)", "detection_method": "M", "var_name": "WPGM", "resolved_obj": "TGT1", "resolution_type": "RESOLVED_LITERAL", "evidence_line": "WPGM='TGT1'"}
            ]
        res = analyze_full_impact_local(["L1"], ["L1/ROOT"])
        var_rows = [r for r in res["table_rows"] if r[5] == "*VARIABLE"]
        self.assertTrue(var_rows and "WPGM" in var_rows[0][6])
        tr = build_multilevel_impact_tree(["L1"], ["L1/ROOT"], max_depth=3, direction="downstream", max_nodes=2)
        self.assertTrue(tr["truncated"])
        self.assertLessEqual(tr["total_nodes"], 2)
        self.assertLessEqual(len(tr["edges"]), 2)

    def test_65_v90_rpg_diff_ctdata_and_inline_block_comment_slash2(self):
        a = [
            ("0001.00", "**free"),
            ("0002.00", "x = 1; /* note // ok */"),
            ("0003.00", "return;"),
            ("0004.00", "**"),
            ("0005.00", "DATA1"),
        ]
        b = [
            ("0001.00", "**free"),
            ("0002.00", "x = 1; /* changed // ok */"),
            ("0003.00", "return;"),
            ("0004.00", "**"),
            ("0005.00", "DATA2"),
        ]
        diff = compute_rpg_diff(a, b, ignore_comments=True)
        # x = 1; is equal even with // inside /* ... */, and **CTDATA data diff DATA1 vs DATA2 is preserved!
        self.assertEqual(diff["stats"]["replace"], 1)
        self.assertEqual(diff["stats"]["equal"], 4)
        self.assertIn("@@", diff["unified_txt"])

    def test_66_v90_render_web_ui_html_single_pass_and_escaping(self):
        fake_payload = {
            "meta": {"program": "LIB/PGM<script>alert(1)</script>"},
            "stats": {"total": 1, "active": 1, "deleted": 0},
        }
        poisoned_clean = 'marker __OFFLINE_MARKED_TXT__ and </script> & \u2028 end'
        html = render_web_ui_html(
            offline=True,
            payload=fake_payload,
            clean_txt=poisoned_clean,
            marked_txt="REAL_MARKED",
        )
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("__OFFLINE_MARKED_TXT__", html)
        self.assertNotIn("REAL_MARKED", html.split("EMBEDDED_CLEAN_TXT = ")[1].split(";")[0])

    def test_67_v90_frontend_spa_structural_checks(self):
        html = render_web_ui_html(offline=False, session_token="TOK_XYZ")
        self.assertIn(r"cache\\relasi_cache.db", html)
        self.assertIn('id="btn-diag-process"', html)
        self.assertIn("lineSearchText", html)
        self.assertIn("stopRelSyncPolling", html)
        self.assertIn("activeSyncPromise", html)
        self.assertIn("THEME_STORAGE_KEY", html)
        self.assertIn("&#39;", html)
        self.assertIn('class="vbtn vbtn-impact online-only"', html)

    def test_68_v90_session_manager_inflight_and_ip_cap(self):
        mgr = SessionManager()
        s0 = mgr.create_session("10.0.0.99")
        with s0.lock:
            s0.last_active = 0.0
            s0.in_flight = 1
        mgr.reap_idle()
        self.assertIsNotNone(mgr.get_session(s0.token))
        with s0.lock:
            s0.in_flight = 0
        for _ in range(MAX_SESSIONS_PER_IP + 5):
            mgr.create_session("10.0.0.99")
        with mgr._lock:
            cnt_ip = sum(1 for s in mgr._sessions.values() if s.client_ip == "10.0.0.99")
        self.assertLessEqual(cnt_ip, MAX_SESSIONS_PER_IP)

    def test_69_v90_http_server_loopback_gzip_security_and_400_403(self):
        import urllib.request
        import urllib.error
        srv = _bind_server_with_fallback("127.0.0.1", 0)
        port = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            # 1. GET / -> 200, security headers, gzip when Accept-Encoding: gzip
            req = urllib.request.Request(f"http://127.0.0.1:{port}/", headers={"Accept-Encoding": "gzip"})
            with urllib.request.urlopen(req, timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                self.assertEqual(resp.headers.get("X-Frame-Options"), "DENY")
                self.assertEqual(resp.headers.get("Referrer-Policy"), "no-referrer")
                self.assertEqual(resp.headers.get("Content-Encoding"), "gzip")
                raw_html = gzip.decompress(resp.read()).decode("utf-8")
                m_tok = re.search(r'const SESSION_TOKEN = "([^"]+)"', raw_html)
                self.assertIsNotNone(m_tok)
                tok = m_tok.group(1)

            # 2. Missing token -> 403
            with self.assertRaises(urllib.error.HTTPError) as ctx_403:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/api/drivers", timeout=5)
            self.assertEqual(ctx_403.exception.code, 403)

            # 3. Valid token -> 200
            req_ok = urllib.request.Request(f"http://127.0.0.1:{port}/api/drivers", headers={"X-Session-Token": tok})
            with urllib.request.urlopen(req_ok, timeout=5) as r_ok:
                self.assertEqual(r_ok.status, 200)
                d = json.loads(r_ok.read().decode("utf-8"))
                self.assertTrue(d["ok"])

            # 4. Non-dict JSON body -> 400
            req_bad = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/analyze",
                data=b'["not-a-dict"]',
                headers={"X-Session-Token": tok, "Content-Type": "application/json"},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx_400:
                urllib.request.urlopen(req_bad, timeout=5)
            self.assertEqual(ctx_400.exception.code, 400)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_70_v90_internal_ywmic01r_style_end_to_end(self):
        src_l = [
            ("0001.00", "     <*š YWMIC01R — Gateway WSV Internal Equation Pattern"),
            ("0002.00", "     FGZH731   IF   E             DISK"),
            ("0003.00", "     D W#PGM           S             10A   INZ('YPGM123R')"),
            ("0004.00", "     D CallDyn         PR                  EXTPGM(W#PGM)"),
            ("0005.00", "     D pInpDS        E DS                  EXTNAME(GZH731)"),
            ("0006.00", "     D pAlt                          10A   SAMEPOS(F1)"),
            ("0007.00", "       data-into pInpDS %data(wJson) %parser('YAJLINTO');"),
            ("0008.00", "       exec sql select F1 into :pAlt from GZH731;"),
            ("0009.00", "       CallDyn();"),
            ("0010.00", "       data-gen pInpDS %data(wJson) %gen('YAJLDTAGEN');"),
            ("0011.00", "       return;"),
        ]
        an = RPGDeadCodeAnalyzer(src_l, src_label="HENDRALIB/YWMIC01R")
        an.run()
        by_seq = {r["seq"]: r for r in an.records}
        self.assertEqual(by_seq["0001.00"]["delete_reason"], "COMMENT / REMARK")
        self.assertEqual(by_seq["0007.00"]["delete_reason"], "")
        self.assertEqual(by_seq["0011.00"]["delete_reason"], "")
        call_pgms = {c["program"] for c in an.impact_calls}
        self.assertIn("YAJLINTO", call_pgms)
        self.assertIn("YAJLDTAGEN", call_pgms)
        self.assertTrue(any(c.get("var_name") == "W#PGM" for c in an.impact_calls))
        store = DSSpecStore()
        store.pf_fields_by_name[("KFIL", "GZH731")] = [
            {"name": "F1", "data_type": "A", "length": 15, "scale": 0, "desc": "Gateway Key"}
        ]
        pre = preprocess_source_for_ds_ram(src_l, "QRPGLESRC", ["KFIL"], None, {})
        prs = MiniDSParser(pre, ["KFIL"], store)
        prs.parse_local_only()
        prs.ensure_ds_resolved_on_demand(prs.ds_defs["PINPDS"])
        rows = {r["field"]: r for r in prs.get_clean_rows(prs.ds_defs["PINPDS"])}
        self.assertEqual(rows["F1"]["start"], 1)
        self.assertEqual(rows["PALT"]["start"], 1)

    def test_71_v90_download_source_pf_lf_and_miss_eviction(self):
        # A. PF KFILBFQ/GFPF resolved directly via OBJECT_STATISTICS source columns (0 DSPOBJD calls)
        dspobjd_calls = []
        class Cur71PF:
            def __init__(self):
                self._r = []
                self.description = None
                self._alias = ""
            def execute(self, sql, params=None):
                su = sql.upper()
                self.description = None
                if "BOUND_MODULE_INFO" in su:
                    self._r = []
                elif "OBJECT_STATISTICS" in su:
                    self.description = [("OBJLONGSCHEMA",), ("OBJTYPE",), ("SOURCE_FILE_LIBRARY",), ("SOURCE_FILE_NAME",), ("SOURCE_FILE_MEMBER",)]
                    self._r = [("KFILBFQ", "*FILE", "KSRCBFQ", "QDDSSRC", "GFPF")]
                elif "DSPOBJD" in su:
                    dspobjd_calls.append(su)
                    self._r = []
                elif "CREATE OR REPLACE ALIAS" in su:
                    self._alias = su
                    self._r = []
                elif "TMP_CLNSRC" in su and "KSRCBFQ" in self._alias and "QDDSSRC" in self._alias:
                    self.description = [("SRCSEQ",), ("SRCDTA",)]
                    self._r = [(1.0, "     A          R GFREC"), (2.0, "     A            GFCUS         6A")]
                else:
                    self._r = []
            def fetchall(self): return self._r
            def close(self): pass
        class Conn71PF:
            def cursor(self): return Cur71PF()

        ram = {}
        lines, plbl, sid = download_source_3layer_ram(Conn71PF(), "GFPF", ["KFILBFQ"], ram)
        self.assertIsNotNone(lines)
        self.assertEqual(plbl, "KFILBFQ/GFPF")
        self.assertEqual(sid, "KSRCBFQ/QDDSSRC(GFPF)")
        self.assertEqual(dspobjd_calls, [])

        # B. LF KFILBFQ/GF10LF when OBJECT_STATISTICS omits source cols -> targeted DSPOBJD
        class Cur71LF:
            def __init__(self):
                self._r = []
                self.description = None
                self._alias = ""
            def execute(self, sql, params=None):
                su = sql.upper()
                self.description = None
                if "BOUND_MODULE_INFO" in su:
                    self._r = []
                elif "OBJECT_STATISTICS" in su:
                    self.description = [("OBJLONGSCHEMA",), ("OBJTYPE",)]
                    self._r = [("KFILBFQ", "*FILE")]
                elif "QTEMP.OBJSRV" in su:
                    self.description = [("ODSRCL",), ("ODSRCF",), ("ODSRCM",), ("ODOBTP",)]
                    self._r = [("KSRCBFQ", "QDDSSRC", "GF10LF", "*FILE")]
                elif "CREATE OR REPLACE ALIAS" in su:
                    self._alias = su
                    self._r = []
                elif "TMP_CLNSRC" in su and "KSRCBFQ" in self._alias and "GF10LF" in self._alias:
                    self.description = [("SRCSEQ",), ("SRCDTA",)]
                    self._r = [(1.0, "     A          R GFREC                     PFILE(GFPF)")]
                else:
                    self._r = []
            def fetchall(self): return self._r
            def close(self): pass
        class Conn71LF:
            def cursor(self): return Cur71LF()

        lines_lf, plbl_lf, sid_lf = download_source_3layer_ram(Conn71LF(), "GF10LF", ["KFILBFQ"], {})
        self.assertIsNotNone(lines_lf)
        self.assertEqual(plbl_lf, "KFILBFQ/GF10LF")
        self.assertEqual(sid_lf, "KSRCBFQ/QDDSSRC(GF10LF)")

        # C. Negative cache SRC_MISS is recorded and cleanly evicted on force refresh
        class Cur71Miss:
            def __init__(self):
                self._r = []
                self.description = None
            def execute(self, sql, params=None):
                self.description = [("C1",)]
                self._r = []
            def fetchall(self): return self._r
            def close(self): pass
        class Conn71Miss:
            def cursor(self): return Cur71Miss()

        sess = ClientSession("TOK71", "127.0.0.1")
        ram_m = sess.shared_ram_cache
        l_miss, _, _ = download_source_3layer_ram(Conn71Miss(), "NOOBJ", ["KFILBFQ"], ram_m)
        self.assertIsNone(l_miss)
        self.assertIn(("SRC_MISS", ("KFILBFQ",), "NOOBJ"), ram_m)
        sess.evict_cached_analysis(["KFILBFQ"], "", "NOOBJ")
        self.assertNotIn(("SRC_MISS", ("KFILBFQ",), "NOOBJ"), ram_m)

    def test_72_v90_direct_src_file_and_mbr_syntax(self):
        m1 = re.match(rf"^(?:({IBMI_IDENT})/)?({IBMI_IDENT})\(({IBMI_IDENT})\)$", "KSRCBFQ/QDDSSRC(GFPF)")
        self.assertIsNotNone(m1)
        self.assertEqual((m1.group(1), m1.group(2), m1.group(3)), ("KSRCBFQ", "QDDSSRC", "GFPF"))
        m2 = re.match(rf"^(?:({IBMI_IDENT})/)?({IBMI_IDENT})\(({IBMI_IDENT})\)$", "QRPGLESRC(MYPGM)")
        self.assertIsNotNone(m2)
        self.assertEqual((m2.group(1), m2.group(2), m2.group(3)), (None, "QRPGLESRC", "MYPGM"))

    def test_73_v90_rel_lf_relasi_pf_lf_and_select_omit(self):
        with _REL_INDEX_LOCK:
            old_dbr = dict(DBR_CACHE)
            old_home = dict(OBJ_HOME_LIBS)
            old_desc = dict(DESC_CACHE)
            old_lfk = dict(LF_KEYS_CACHE)
            DBR_CACHE[("KFILBFQ", "GFPF")] = [("KFILBFQ", "GF01LF"), ("KFILBFQ", "GF10LF")]
            OBJ_HOME_LIBS["GFPF"] = ["KFILBFQ"]
            OBJ_HOME_LIBS["GF10LF"] = ["KFILBFQ"]
            DESC_CACHE[("KFILBFQ", "GF10LF")] = "Customer by Name"
            LF_KEYS_CACHE.pop(("KFILBFQ", "GF10LF"), None)
            LF_KEYS_CACHE.pop(("KFILBFQ", "GF01LF"), None)
        try:
            res_pf = analyze_full_impact_local(["KFILBFQ"], ["GFPF"])
            lfs_fast = _collect_pf_lf_details_rel(None, res_pf, ["KFILBFQ"], fetch_keys=False)
            self.assertEqual(len(lfs_fast), 2)
            self.assertFalse(lfs_fast[0]["keys_loaded"])

            class Cur73:
                def __init__(self):
                    self._r = []
                    self.description = None
                def execute(self, sql, params=None):
                    su = sql.upper()
                    self.description = None
                    if "SYSCOLUMNS" in su:
                        self._r = [("GF10LF", "GFCUN", "CHAR", 35, 0, "Cust Name")]
                    elif "TMPACCP" in su:
                        self.description = [("APKEYF",), ("APKEYN",), ("APKSEQ",), ("APUNIQ",)]
                        self._r = [("GFCUN", 1, "A", "N")]
                    elif "TMPSEL" in su:
                        self.description = [("SORULE",), ("SOFLD",), ("SOCOMP",), ("SOVAL",)]
                        self._r = [("O", "GFDEL", "EQ", "'Y'"), ("S", "", "", "*ALL")]
                    else:
                        self._r = []
                def fetchall(self): return self._r
                def close(self): pass
            class Conn73:
                def cursor(self): return Cur73()

            res_lf = analyze_full_impact_local(["KFILBFQ"], ["GF10LF"])
            lfs_full = _collect_pf_lf_details_rel(Conn73(), res_lf, ["KFILBFQ"], fetch_keys=True)
            self.assertEqual(len(lfs_full), 2)
            self.assertEqual(lfs_full[0]["lf_name"], "GF10LF")
            self.assertTrue(lfs_full[0]["is_target"])
            self.assertTrue(lfs_full[0]["keys_loaded"])
            self.assertEqual(lfs_full[0]["keys"][0]["field"], "GFCUN")
            self.assertEqual(lfs_full[0]["select_omit"][0]["rule"], "OMIT")
        finally:
            with _REL_INDEX_LOCK:
                DBR_CACHE.clear(); DBR_CACHE.update(old_dbr)
                OBJ_HOME_LIBS.clear(); OBJ_HOME_LIBS.update(old_home)
                DESC_CACHE.clear(); DESC_CACHE.update(old_desc)
                LF_KEYS_CACHE.clear(); LF_KEYS_CACHE.update(old_lfk)

    def test_74_v90_drawio_column_wrap_forward_gutter(self):
        src_l = [("0001.00", "**FREE")]
        seq = 2
        for i in range(18):
            src_l.append((f"{seq:04d}.00", f"if x = {i};"))
            seq += 1
            src_l.append((f"{seq:04d}.00", f"  exsr s{i};"))
            seq += 1
            src_l.append((f"{seq:04d}.00", "endif;"))
            seq += 1
        src_l.append((f"{seq:04d}.00", "return;"))
        seq += 1
        for i in range(18):
            src_l.append((f"{seq:04d}.00", f"begsr s{i}; return; endsr;"))
            seq += 1
        an = RPGDeadCodeAnalyzer(src_l, src_label="LIB/T74")
        an.run()
        d_xml = build_drawio_xml(an.to_ui_payload(), mode="flowchart")
        self.assertIn("entryX=0;entryY=0.5;", d_xml)

    def test_76_v90_refresh_keeps_session_via_cookie(self):
        import urllib.request
        srv = _bind_server_with_fallback("127.0.0.1", 0)
        port = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as r1:
                self.assertEqual(r1.status, 200)
                ck = r1.headers.get("Set-Cookie", "")
                tok1 = re.search(r'const SESSION_TOKEN = "([^"]+)"', r1.read().decode("utf-8")).group(1)
            self.assertIn(f"RPGFLOW_SID={tok1}", ck)
            req2 = urllib.request.Request(f"http://127.0.0.1:{port}/", headers={"Cookie": f"RPGFLOW_SID={tok1}"})
            with urllib.request.urlopen(req2, timeout=5) as r2:
                self.assertEqual(r2.status, 200)
                tok2 = re.search(r'const SESSION_TOKEN = "([^"]+)"', r2.read().decode("utf-8")).group(1)
            self.assertEqual(tok1, tok2)
            req3 = urllib.request.Request(f"http://127.0.0.1:{port}/", headers={"Cookie": "RPGFLOW_SID=bogus"})
            with urllib.request.urlopen(req3, timeout=5) as r3:
                tok3 = re.search(r'const SESSION_TOKEN = "([^"]+)"', r3.read().decode("utf-8")).group(1)
            self.assertNotEqual(tok3, tok1)
        finally:
            srv.shutdown()
            srv.server_close()
        html = render_web_ui_html(offline=False, session_token="TOK76")
        self.assertNotIn("close_session: true", html)

    def test_75_v90_preset_admin_local_only_and_srcf_ui(self):
        html = render_web_ui_html(offline=False, session_token="TOK75")
        self.assertIn('id="btn-preset-save" type="button" class="btn btn-sm local-only"', html)
        self.assertIn("preset-chip-del local-only", html)
        self.assertIn('id="inp-srcf"', html)
        self.assertIn('id="reltab-lfkeys"', html)
        self.assertIn("/api/rel/lf-keys", html)

    def test_77_v90_shared_cache_raw_keys_and_srcf_eviction(self):
        sc = SharedServerSourceCache()
        p_a = sc.get_raw_proxy("HOSTA")
        p_b = sc.get_raw_proxy("HOSTB")
        p_a[("SRC", "LIB1", "QRPGLESRC", "PGM77")] = [(1, "**FREE")]
        p_b[("SRC", "LIB2", "QRPGLESRC", "PGM77")] = [(1, "**FREE")]
        self.assertEqual(sc.raw_keys("HOSTA"), [("SRC", "LIB1", "QRPGLESRC", "PGM77")])
        self.assertEqual(sc.raw_keys("HOSTB"), [("SRC", "LIB2", "QRPGLESRC", "PGM77")])
        self.assertEqual(len(sc.raw_keys()), 2)

        entry = {"prog_label": "LIB1/PGM77", "obj_name": "PGM77", "payload": {}}
        sc.put_analysis("HOSTA", ["LIB1"], "LIB1:QRPGLESRC", "PGM77", entry)
        # Evict with different scope but matching LIB:SRCF
        sc.evict_analysis("HOSTA", ["OTHERLIB"], "LIB1:QRPGLESRC", "PGM77")
        self.assertEqual(sc.count(), 0)
        self.assertEqual(sc.raw_keys("HOSTA"), [])

        sess = ClientSession("TOK77", "127.0.0.1")
        sess.put_cached_analysis(["LIB1"], "LIB1:QRPGLESRC", "PGM77", entry)
        sess.evict_cached_analysis(["OTHERLIB"], "LIB1:QRPGLESRC", "PGM77")
        self.assertEqual(len(sess.analysis_cache), 0)

    def test_78_v90_rel_export_includes_lf_relasi_sheet_and_txt(self):
        lf_details = [
            {
                "pf_lib": "KFILPRD",
                "pf_name": "GFPF",
                "lf_lib": "KFILPRD",
                "lf_name": "GFLF1",
                "desc": "Customer Master By CIF",
                "unique": True,
                "keys": ["GFCPNC (ASC)", "GFBRNM (ASC)"],
                "select_omit": ["S GFDEL=' '"],
            }
        ]
        x_bytes = build_rel_xlsx_bytes([["GFPF", "PGMLIB", "MYPGM", "", "KFILPRD", "GFPF", "", "*FILE", "Input", "Caller"]], [], lf_details=lf_details)
        with zipfile.ZipFile(io.BytesIO(x_bytes), "r") as zf:
            wb = zf.read("xl/workbook.xml").decode("utf-8")
            self.assertIn("LF Relations", wb)
            s3 = zf.read("xl/worksheets/sheet3.xml").decode("utf-8")
            self.assertIn("GFLF1", s3)
            self.assertIn("GFCPNC", s3)
            self.assertIn("GFDEL", s3)

        txt = build_rel_report_txt({"targets": ["KFILPRD/GFPF"], "data": [], "lf_details": lf_details, "elapsed_ms": 1.2}, ["KFILPRD"])
        self.assertIn("[LF RELATIONS]", txt)
        self.assertIn("KFILPRD/GFLF1", txt)
        self.assertIn("GFCPNC", txt)

    def test_79_v90_diff_compare_direct_mbr_syntax_and_empty_lib_guard(self):
        srv = LANThreadingHTTPServer(("127.0.0.1", 0), RPGFlowHTTPHandler)
        port = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", "/")
            r0 = conn.getresponse()
            html0 = r0.read().decode("utf-8")
            tok = re.search(r'const SESSION_TOKEN = "([^"]+)"', html0).group(1)

            # Empty libraries without LIB/ prefix should return HTTP 400 clearly
            payload = json.dumps({"lib_a": "", "obj_a": "PGMA", "lib_b": "", "obj_b": "PGMB"}).encode("utf-8")
            conn.request("POST", "/api/diff/compare", body=payload, headers={
                "Content-Type": "application/json",
                "X-Session-Token": tok,
            })
            r1 = conn.getresponse()
            body1 = json.loads(r1.read().decode("utf-8"))
            self.assertEqual(r1.status, 400)
            self.assertFalse(body1["ok"])
            self.assertIn("Lib A", body1["error"])
            conn.close()
        finally:
            srv.shutdown()
            srv.server_close()

    def test_80_v90_modular_package_and_web_assets_integrity(self):
        html = render_web_ui_html(offline=False, session_token="TOK80")
        self.assertIn("AS/400 RPG FLOW READER", html)
        self.assertIn("const SESSION_TOKEN = \"TOK80\"", html)
        self.assertNotIn("__INLINE_CSS__", html)
        self.assertNotIn("__INLINE_JS__", html)
        self.assertEqual(config.APP_VERSION, "1.0")
        scripts = "\n".join(re.findall(r'<script[^>]*>(.*?)</script>', html, re.S))
        html_no_script = re.sub(r'<script[^>]*>.*?</script>', '', html, flags=re.S)
        static_ids = set(re.findall(r'\bid=[\'"]([A-Za-z0-9_\-]+)[\'"]', html_no_script))
        dyn_ids = set(re.findall(r'\bid=[\'"\\]+([A-Za-z0-9_\-]+)[\'"\\]+', scripts))
        ref_ids = set(re.findall(r'getElementById\([\'"]([A-Za-z0-9_\-]+)[\'"]\)', scripts)) | set(re.findall(r'\$\([\'"]([A-Za-z0-9_\-]+)[\'"]\)', scripts))
        self.assertEqual(sorted(ref_ids - (static_ids | dyn_ids)), [])

    def test_81_v10_main_startup_and_shutdown(self):
        import subprocess, sys
        with tempfile.TemporaryDirectory() as td:
            old_cwd = os.getcwd()
            old_argv = sys.argv[:]
            try:
                sys.argv = ["main.py", "--local-only", "--port", "0", "--no-dialog", "--no-browser"]
                with mock.patch("rpg_flow_reader.server.get_app_base_dir", return_value=td), \
                     mock.patch("rpg_flow_reader.server.install_exit_handlers"):
                    def _stop_soon():
                        for _ in range(50):
                            if config.HTTP_SERVER_REF is not None:
                                time.sleep(0.08)
                                try:
                                    config.HTTP_SERVER_REF.shutdown()
                                except Exception:
                                    pass
                                return
                            time.sleep(0.05)
                    th = threading.Thread(target=_stop_soon, daemon=True)
                    th.start()
                    server.main()
                    th.join(timeout=3)
                self.assertIsNotNone(config.HTTP_SERVER_REF)
            finally:
                sys.argv = old_argv
                os.chdir(old_cwd)

    def test_82_v10_layer3_direct_probe_fallback(self):
        from rpg_flow_reader.ibmi_odbc import download_source_3layer_ram

        class _ProbeCursor:
            description = [("SRCSEQ",), ("SRCDTA",)]
            def __init__(self):
                self._rows = []
                self._ok_alias = False
            def execute(self, sql, params=()):
                s = sql.upper()
                self._rows = []
                if "CREATE OR REPLACE ALIAS" in s:
                    self._ok_alias = ('"HENDRALIB"."QRPGLESRC"("YWANX01R")' in s)
                elif "SELECT SRCSEQ" in s and self._ok_alias:
                    self._rows = [(1.0, "**FREE"), (2.0, "Return;")]
            def fetchall(self):
                return list(self._rows)
            def close(self):
                pass

        class _ProbeConn:
            def cursor(self):
                return _ProbeCursor()

        ram = {}
        lines, plabel, src_id = download_source_3layer_ram(_ProbeConn(), "YWANX01R", ["HENDRALIB"], ram)
        self.assertIsNotNone(lines)
        self.assertEqual(plabel, "HENDRALIB/YWANX01R")
        self.assertEqual(src_id, "HENDRALIB/QRPGLESRC(YWANX01R)")
        self.assertEqual(len(lines), 2)

def run_unit_tests():
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestRPGFlowWebV8)
    runner = unittest.TextTestRunner(verbosity=2)
    res = runner.run(suite)
    return 0 if res.wasSuccessful() else 1


