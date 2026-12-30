"""4-Pass + Pass-3B RPG & CL Dead-Code, Unused Symbol & Impact Analyzer."""

import re
from collections import OrderedDict

from ..config import *  # noqa: F401,F403
from ..ibmi_odbc import (
    _match_record_format_pattern,
    _parse_copy_directive,
    fetch_copybook_ram,
    lookup_file_metadata_ram,
)
from ..utils import _strip_rpg_string_literals, clean_text, clean_val, is_valid_ibmi_sysname, sanitize_sysname
from .helpers import *  # noqa: F401,F403
from .helpers import (
    _apply_rpg_prefix,
    _cl_extract_param,
    _cl_extract_vars,
    _cl_split_lib_obj,
    _classify_free_statement,
    _compact_block_label,
    _detect_implicit_col1_full_free,
    _detect_is_cl_source,
    _detect_is_rpg3_source,
    _extract_fixed_spec_and_body,
    _extract_identifiers,
    _extract_indicators_from_col,
    _extract_lhs_write_and_read,
    _extract_sql_from_tables,
    _is_ctdata_marker,
    _is_fixed_comment,
    _is_fixed_static_false,
    _is_free_directive_col1,
    _is_static_false_expr,
    _looks_like_non_free_mod_remark_prefix,
    _parse_file_keywords,
    _parse_fixed_c_line_full,
    _split_assignment_lhs_rhs,
    _split_first_rpg_arg,
    _split_free_statements,
    _split_inline_comment,
    _strip_block_comments_inline,
)

class RPGDeadCodeAnalyzer:
    def __init__(self, raw_lines, scope_libs=None, conn=None, ram_cache=None, src_label="", src_id="", job_libl=None, pgmref=None, obj_desc="", obj_attr=""):
        self.raw_lines = [(seq, clean_text(raw)) for seq, raw in raw_lines]
        self.scope_libs = scope_libs or []
        self.job_libl = list(job_libl or [])
        self.conn = conn
        self.ram_cache = ram_cache if ram_cache is not None else {}
        self.src_label = src_label
        self.src_id = src_id
        self.pgmref = pgmref if isinstance(pgmref, dict) else {}
        self.obj_desc = str(obj_desc or "").strip()
        self.obj_attr = str(obj_attr or "").strip()
        self.extpgm_proto_map = {}

        self.is_cl = _detect_is_cl_source(self.raw_lines, src_id=self.src_id, obj_attr=self.obj_attr)
        self.is_rpg3 = False if self.is_cl else _detect_is_rpg3_source(self.raw_lines)
        self.dialect = "CL / CLLE" if self.is_cl else ("FIXED RPG III" if self.is_rpg3 else "FIXED RPG IV")
        self.records = []
        self.copy_directives = []
        self.copybook_tokens = set()
        self.stats = defaultdict(int)
        self.delete_breakdown = defaultdict(int)
        self.soft_unused_breakdown = defaultdict(int)
        self.warning_breakdown = defaultdict(int)
        self.clean_rows = []
        self.blocks = {}
        self.root_blocks = []
        self.outline_srs = []
        self.outline_procs = []
        self.outline_soft_unused = []
        self.outline_warnings = []
        self.impact_crud = []
        self.impact_calls = []
        self.impact_dtaaras = []
        self.impact_srvpgms = []
        self.sr_callers = defaultdict(list)
        self.proc_callers = defaultdict(list)
        self.max_depth = 0
        self.has_fixed_rows = False
        self.process_flow = {}

    def run(self):
        if self.is_cl:
            self._run_cl_analysis()
            self._pass4_compute_clean_flow_tree_and_ast()
            self._pass5_build_process_flow()
            self._compute_stats()
            return
        self._pass1_tokenize()
        self._pass2_mark_static_dead_and_unreachable()
        self._pass3_mark_unused_routines()
        self._pass3b_analyze_declarations_and_impact()
        self._pass4_compute_clean_flow_tree_and_ast()
        self._pass5_build_process_flow()
        self._compute_stats()

    def _run_cl_analysis(self):
        """
        v8.4: Analyzer khusus CL / CLLE (CLP/CLLE):
        - Sanitasi komentar blok /* ... */ & baris kosong (Audit vs Clean Flow).
        - Gabung statement multi-baris berakhiran '+' atau '-' agar parsing CALL/OVRDBF/IF/DCL akurat.
        - Struktur blok DO/DOWHILE/DOUNTIL/DOFOR..ENDDO, SELECT/WHEN/OTHERWISE..ENDSELECT, SUBR..ENDSUBR.
        - Deteksi Unused SUBR (CALLSUBR reachability), Unused &VAR / DCLF, Write-Only &VAR, Orphaned LABEL.
        - Matriks Dampak penuh: CALL PGM(LIB/PGM) + Drill-Down, CALL PGM(&VAR) *VARIABLE trace,
          CALLPRC, OVRDBF/OPNQRYF/RCVF/SNDF/CPYF/CLRPFM/RUNSQL, serta RTVDTAARA/CHGDTAARA.
        """
        in_block_comment = False
        self.records = []

        logical_stmts = []
        cur_stmt = None

        for idx, (seq_str, raw) in enumerate(self.raw_lines):
            rec = {
                "idx": idx,
                "seq": seq_str,
                "raw": raw,
                "is_free": True,
                "spec": "",
                "delete_reason": "",
                "soft_unused_reason": "",
                "soft_unused_kind": "",
                "warning_reason": "",
                "warning_kind": "",
                "is_decl_line": False,
                "role": "NORMAL",
                "kind": "",
                "op": "",
                "name": "",
                "is_export": False,
                "is_static_false": False,
                "is_uncond_jump": False,
                "is_tag": False,
                "is_cont": False,
                "is_fixed_ds_subf": False,
                "calls_sr": [],
                "calls_proc": [],
                "calls_ext": [],
                "infsr_refs": [],
                "main_proc_ref": "",
                "code_upper_for_call_scan": "",
                "c_parsed": None,
                "free_code_up": "",
                "reads": [],
                "writes": [],
                "routine_label": "MAINLINE",
            }
            self.records.append(rec)

            if not raw.strip():
                rec["delete_reason"] = "BARIS KOSONG"
                continue

            cleaned, in_block_comment, _ = _strip_block_comments_inline(raw, in_block_comment)
            code_strip = cleaned.strip()
            if not code_strip:
                rec["delete_reason"] = "KOMENTAR / REMARK"
                continue

            has_cont_next = False
            cont_body = code_strip
            if len(code_strip) >= 1 and code_strip[-1] in ("+", "-"):
                has_cont_next = True
                cont_body = code_strip[:-1].rstrip()

            rec["free_code_up"] = cont_body.upper()

            if cur_stmt is None:
                lbl_nm = ""
                body_part = cont_body.upper()
                m_lbl = re.match(rf"^({IBMI_IDENT})\s*:(.*)$", body_part)
                if m_lbl:
                    lbl_nm = m_lbl.group(1)
                    rec["is_tag"] = True
                    rec["name"] = lbl_nm
                    body_part = m_lbl.group(2).strip()
                cur_stmt = {
                    "first_idx": idx,
                    "indices": [idx],
                    "label": lbl_nm,
                    "parts": [body_part] if body_part else [],
                }
            else:
                rec["is_cont"] = True
                cur_stmt["indices"].append(idx)
                if cont_body:
                    cur_stmt["parts"].append(cont_body.upper())

            if not has_cont_next:
                full_up = " ".join(cur_stmt["parts"]).strip()
                cmd = full_up.split()[0] if full_up else ""
                cur_stmt["full_up"] = full_up
                cur_stmt["cmd"] = cmd
                logical_stmts.append(cur_stmt)
                cur_stmt = None

        if cur_stmt is not None:
            full_up = " ".join(cur_stmt["parts"]).strip()
            cur_stmt["full_up"] = full_up
            cur_stmt["cmd"] = full_up.split()[0] if full_up else ""
            logical_stmts.append(cur_stmt)

        cur_subr = ""
        subrs = {}
        stmt_scope = {}
        protected_vars = set()
        var_decls = []
        file_decls = []
        tag_decls = []
        used_tags = set()
        usage_vars = defaultdict(lambda: {"r": 0, "w": 0})
        io_used_files = set()
        rpg_io_ops = defaultdict(lambda: {"ops": set(), "refs": []})
        sql_table_ops = defaultdict(lambda: {"ops": set(), "refs": []})
        ext_calls_map = defaultdict(list)
        ext_call_vars = {}
        ext_lib_map = {}
        static_dtaaras = defaultdict(list)
        adj = defaultdict(set)
        self.sr_callers = defaultdict(list)
        self.proc_callers = defaultdict(list)

        def _rec_cl_rw(rec_obj, r_vs, w_vs):
            r_seen = set(rec_obj["reads"])
            w_seen = set(rec_obj["writes"])
            for v in r_vs:
                usage_vars[v]["r"] += 1
                if v not in r_seen:
                    r_seen.add(v)
                    rec_obj["reads"].append(v)
            for v in w_vs:
                usage_vars[v]["w"] += 1
                if v not in w_seen:
                    w_seen.add(v)
                    rec_obj["writes"].append(v)

        def _add_cl_io(file_nm, crud_cat, op_lbl, rec_obj):
            fn = clean_val(file_nm)
            if not fn or fn.startswith(("*", "&")):
                return
            io_used_files.add(fn)
            for c in crud_cat.split("/"):
                rpg_io_ops[fn]["ops"].add(c)
            rpg_io_ops[fn]["refs"].append({
                "idx": rec_obj["idx"], "seq": rec_obj["seq"],
                "routine": rec_obj["routine_label"], "op": op_lbl,
            })

        def _handle_cl_call(cmd_text, rec_obj, op_tag="CALL"):
            if op_tag == "CALLPRC":
                prc_arg = _cl_extract_param(cmd_text, "PRC")
                if not prc_arg:
                    m_pos = re.match(r"^CALLPRC\s+([^\s(]+)", cmd_text)
                    prc_arg = m_pos.group(1) if m_pos else ""
                _, prc_nm = _cl_split_lib_obj(prc_arg)
                if prc_nm:
                    if prc_nm.startswith("&"):
                        mk = f"*VAR:{prc_nm}"
                        ext_call_vars[mk] = prc_nm
                        ext_calls_map[mk].append({
                            "idx": rec_obj["idx"], "seq": rec_obj["seq"],
                            "routine": rec_obj["routine_label"], "op": "CALLPRC",
                        })
                    else:
                        ext_calls_map[prc_nm].append({
                            "idx": rec_obj["idx"], "seq": rec_obj["seq"],
                            "routine": rec_obj["routine_label"], "op": "CALLPRC",
                        })
                        if is_valid_ibmi_sysname(prc_nm) and prc_nm not in rec_obj["calls_ext"]:
                            rec_obj["calls_ext"].append(prc_nm)
                rtn_v = _cl_extract_param(cmd_text, "RTNVAL")
                parm_v = _cl_extract_param(cmd_text, "PARM")
                p_vars = _cl_extract_vars(parm_v)
                r_vars = _cl_extract_vars(rtn_v)
                for pv in p_vars:
                    protected_vars.add(pv)
                _rec_cl_rw(rec_obj, p_vars + _cl_extract_vars(prc_arg), p_vars + r_vars)
                return

            pgm_arg = _cl_extract_param(cmd_text, "PGM")
            if not pgm_arg:
                m_pos = re.match(r"^CALL\s+([^\s(]+)", cmd_text)
                pgm_arg = m_pos.group(1) if m_pos else ""
            lb, pgm = _cl_split_lib_obj(pgm_arg)
            if pgm:
                if pgm.startswith("&"):
                    mk = f"*VAR:{pgm}"
                    ext_call_vars[mk] = pgm
                    ext_calls_map[mk].append({
                        "idx": rec_obj["idx"], "seq": rec_obj["seq"],
                        "routine": rec_obj["routine_label"], "op": "CALL",
                    })
                else:
                    ext_calls_map[pgm].append({
                        "idx": rec_obj["idx"], "seq": rec_obj["seq"],
                        "routine": rec_obj["routine_label"], "op": "CALL",
                    })
                    if lb and not lb.startswith(("*", "&")):
                        ext_lib_map[pgm] = f"{lb}/{pgm}"
                    if is_valid_ibmi_sysname(pgm) and pgm not in rec_obj["calls_ext"]:
                        rec_obj["calls_ext"].append(pgm)
            parm_v = _cl_extract_param(cmd_text, "PARM")
            if not parm_v:
                m_pos_tail = re.match(r"^CALL\s+(?:'[^']*'|[^\s(]+)\s*(.*)$", cmd_text)
                if m_pos_tail and m_pos_tail.group(1):
                    parm_v = m_pos_tail.group(1)
            p_vars = _cl_extract_vars(parm_v)
            for pv in p_vars:
                protected_vars.add(pv)
            _rec_cl_rw(rec_obj, p_vars + _cl_extract_vars(pgm_arg), p_vars)

        def _handle_cl_inline_action(inner_cmd, rec_obj, cond_vars):
            ic = inner_cmd.split()[0] if inner_cmd.split() else ""
            if ic == "DO":
                rec_obj["role"] = "OPEN"
                rec_obj["kind"] = "DO_GRP"
                return True
            if ic in ("CALL", "CALLPRC"):
                _rec_cl_rw(rec_obj, cond_vars, [])
                _handle_cl_call(inner_cmd, rec_obj, ic)
                return True
            if ic == "CALLSUBR":
                _rec_cl_rw(rec_obj, cond_vars, [])
                sn = _cl_extract_param(inner_cmd, "SUBR").strip("'\"") or (inner_cmd.split()[1] if len(inner_cmd.split()) > 1 else "")
                if sn:
                    rec_obj["calls_sr"].append(sn)
                return True
            if ic == "GOTO":
                _rec_cl_rw(rec_obj, cond_vars, [])
                gn = _cl_extract_param(inner_cmd, "CMDLBL").strip("'\"") or (inner_cmd.split()[1] if len(inner_cmd.split()) > 1 else "")
                if gn:
                    used_tags.add(gn)
                return True
            if ic == "CHGVAR":
                w_v = _cl_extract_vars(_cl_extract_param(inner_cmd, "VAR"))
                r_v = _cl_extract_vars(_cl_extract_param(inner_cmd, "VALUE"))
                if not w_v:
                    all_v = _cl_extract_vars(inner_cmd)
                    if all_v:
                        w_v = [all_v[0]]
                        r_v = all_v[1:]
                _rec_cl_rw(rec_obj, cond_vars + r_v, w_v)
                return True
            if ic == "OVRDBF":
                _, f1 = _cl_split_lib_obj(_cl_extract_param(inner_cmd, "FILE"))
                _, f2 = _cl_split_lib_obj(_cl_extract_param(inner_cmd, "TOFILE"))
                if f1:
                    _add_cl_io(f1, "READ", "OVRDBF", rec_obj)
                if f2 and f2 != f1:
                    _add_cl_io(f2, "READ", "OVRDBF TOFILE", rec_obj)
                _rec_cl_rw(rec_obj, cond_vars + _cl_extract_vars(inner_cmd), [])
                return True
            if ic in ("CLRPFM", "DLTF"):
                _, f1 = _cl_split_lib_obj(_cl_extract_param(inner_cmd, "FILE"))
                if f1:
                    _add_cl_io(f1, "DELETE", ic, rec_obj)
                _rec_cl_rw(rec_obj, cond_vars + _cl_extract_vars(inner_cmd), [])
                return True
            if ic == "CPYF":
                _, f_from = _cl_split_lib_obj(_cl_extract_param(inner_cmd, "FROMFILE"))
                _, f_to = _cl_split_lib_obj(_cl_extract_param(inner_cmd, "TOFILE"))
                if f_from:
                    _add_cl_io(f_from, "READ", "CPYF FROM", rec_obj)
                if f_to:
                    _add_cl_io(f_to, "WRITE", "CPYF TO", rec_obj)
                _rec_cl_rw(rec_obj, cond_vars + _cl_extract_vars(inner_cmd), [])
                return True
            if ic == "SBMJOB":
                sbm_c = _cl_extract_param(inner_cmd, "CMD")
                if sbm_c and sbm_c.split()[0] in ("CALL", "CALLPRC"):
                    _rec_cl_rw(rec_obj, cond_vars, [])
                    _handle_cl_call(sbm_c, rec_obj, sbm_c.split()[0])
                    return True
            if ic == "CHGDTAARA":
                _, da_nm = _cl_split_lib_obj(_cl_extract_param(inner_cmd, "DTAARA"))
                if da_nm and not da_nm.startswith(("*", "&")):
                    static_dtaaras[da_nm].append({"idx": rec_obj["idx"], "seq": rec_obj["seq"], "op": "CHGDTAARA"})
                _rec_cl_rw(rec_obj, cond_vars + _cl_extract_vars(inner_cmd), [])
                return True
            if ic == "RTVDTAARA":
                _, da_nm = _cl_split_lib_obj(_cl_extract_param(inner_cmd, "DTAARA"))
                if da_nm and not da_nm.startswith(("*", "&")):
                    static_dtaaras[da_nm].append({"idx": rec_obj["idx"], "seq": rec_obj["seq"], "op": "RTVDTAARA"})
                w_v = _cl_extract_vars(_cl_extract_param(inner_cmd, "RTNVAR"))
                r_v = [v for v in _cl_extract_vars(inner_cmd) if v not in w_v]
                _rec_cl_rw(rec_obj, cond_vars + r_v, w_v)
                return True
            return False

        for st in logical_stmts:
            idx = st["first_idx"]
            rec = self.records[idx]
            full_up = st["full_up"]
            cmd = st["cmd"]
            rec["op"] = cmd

            if st["label"]:
                tag_decls.append({"name": st["label"], "idx": idx, "seq": rec["seq"]})

            if cmd == "SUBR":
                sname = _cl_extract_param(full_up, "SUBR").strip("'\"")
                if not sname:
                    parts_s = full_up.split()
                    sname = parts_s[1].strip("'\"") if len(parts_s) > 1 else f"SUBR_{rec['seq']}"
                cur_subr = sname
                subrs[cur_subr] = {"start": idx, "end": idx, "name": cur_subr}
                rec["role"] = "OPEN"
                rec["kind"] = "SR"
                rec["name"] = cur_subr
                for li in st["indices"]:
                    self.records[li]["routine_label"] = cur_subr
                    stmt_scope[li] = ("SR", "", cur_subr)
                continue

            if cmd == "ENDSUBR":
                rec["role"] = "CLOSE"
                rec["kind"] = "SR"
                for li in st["indices"]:
                    self.records[li]["routine_label"] = cur_subr or "MAINLINE"
                    stmt_scope[li] = ("SR", "", cur_subr) if cur_subr else ("MAINLINE",)
                if cur_subr and cur_subr in subrs:
                    subrs[cur_subr]["end"] = st["indices"][-1]
                cur_subr = ""
                continue

            sc_now = ("SR", "", cur_subr) if cur_subr else ("MAINLINE",)
            rlbl_now = cur_subr if cur_subr else "MAINLINE"
            for li in st["indices"]:
                self.records[li]["routine_label"] = rlbl_now
                stmt_scope[li] = sc_now

            if cmd == "PGM":
                rec["is_decl_line"] = True
                for li in st["indices"]:
                    self.records[li]["is_decl_line"] = True
                for pv in _cl_extract_vars(_cl_extract_param(full_up, "PARM")):
                    protected_vars.add(pv)
                continue

            if cmd == "ENDPGM":
                rec["op"] = "RETURN"
                continue

            if cmd == "DCL":
                for li in st["indices"]:
                    self.records[li]["is_decl_line"] = True
                vnm = _cl_extract_param(full_up, "VAR")
                if not vnm:
                    vs = _cl_extract_vars(full_up)
                    vnm = vs[0] if vs else ""
                if vnm and vnm.startswith("&"):
                    var_decls.append({
                        "name": vnm, "indices": list(st["indices"]),
                        "start_idx": idx, "seq": rec["seq"],
                    })
                    val_arg = _cl_extract_param(full_up, "VALUE")
                    r_init = [v for v in _cl_extract_vars(val_arg) if v != vnm]
                    if r_init:
                        _rec_cl_rw(rec, r_init, [])
                continue

            if cmd == "DCLF":
                for li in st["indices"]:
                    self.records[li]["is_decl_line"] = True
                f_arg = _cl_extract_param(full_up, "FILE")
                _, fnm = _cl_split_lib_obj(f_arg)
                opnid = _cl_extract_param(full_up, "OPNID").strip("'\"")
                if fnm:
                    file_decls.append({
                        "name": fnm, "opnid": opnid,
                        "indices": list(st["indices"]), "start_idx": idx, "seq": rec["seq"],
                    })
                continue

            if cmd in CL_BLOCK_OPEN_CMDS:
                rec["role"] = "OPEN"
                rec["kind"] = "DO_GRP" if cmd == "DO" else "DO"
                _rec_cl_rw(rec, _cl_extract_vars(full_up), [])
                continue

            if cmd == "ENDDO":
                rec["role"] = "CLOSE"
                rec["kind"] = "DO_ANY"
                continue

            if cmd == "SELECT":
                rec["role"] = "OPEN"
                rec["kind"] = "SELECT"
                continue

            if cmd in ("WHEN", "OTHERWISE"):
                rec["role"] = "MID"
                rec["kind"] = "SELECT"
                _rec_cl_rw(rec, _cl_extract_vars(full_up), [])
                inner_cmd = _cl_extract_param(full_up, "THEN") or _cl_extract_param(full_up, "CMD")
                if inner_cmd:
                    ic = inner_cmd.split()[0] if inner_cmd.split() else ""
                    if ic == "DO":
                        rec["role"] = "OPEN"
                        rec["kind"] = "DO_GRP"
                    else:
                        _handle_cl_inline_action(inner_cmd, rec, [])
                continue

            if cmd == "ENDSELECT":
                rec["role"] = "CLOSE"
                rec["kind"] = "SELECT"
                continue

            if cmd in ("IF", "ELSE", "MONMSG"):
                cond_vars = _cl_extract_vars(_cl_extract_param(full_up, "COND")) if cmd == "IF" else []
                inner_cmd = ""
                if cmd == "IF":
                    inner_cmd = _cl_extract_param(full_up, "THEN")
                elif cmd == "ELSE":
                    inner_cmd = _cl_extract_param(full_up, "CMD")
                    if not inner_cmd:
                        inner_cmd = full_up[4:].strip()
                elif cmd == "MONMSG":
                    inner_cmd = _cl_extract_param(full_up, "EXEC")

                if inner_cmd:
                    if not _handle_cl_inline_action(inner_cmd, rec, cond_vars):
                        _rec_cl_rw(rec, _cl_extract_vars(full_up), [])
                    elif rec["kind"] == "DO_GRP":
                        rec["op"] = f"{cmd}..DO"
                        _rec_cl_rw(rec, cond_vars, [])
                else:
                    _rec_cl_rw(rec, _cl_extract_vars(full_up), [])
                continue

            if cmd in ("CALL", "CALLPRC"):
                _handle_cl_call(full_up, rec, cmd)
                continue

            if cmd == "CALLSUBR":
                sn = _cl_extract_param(full_up, "SUBR").strip("'\"")
                if not sn:
                    parts_c = full_up.split()
                    sn = parts_c[1].strip("'\"") if len(parts_c) > 1 else ""
                if sn:
                    rec["calls_sr"].append(sn)
                rtn_v = _cl_extract_vars(_cl_extract_param(full_up, "RTNVAL"))
                if rtn_v:
                    _rec_cl_rw(rec, [], rtn_v)
                continue

            if cmd == "GOTO":
                gn = _cl_extract_param(full_up, "CMDLBL").strip("'\"")
                if not gn:
                    parts_g = full_up.split()
                    gn = parts_g[1].strip("'\"") if len(parts_g) > 1 else ""
                if gn:
                    used_tags.add(gn)
                continue

            if cmd == "CHGVAR":
                w_vs = _cl_extract_vars(_cl_extract_param(full_up, "VAR"))
                r_vs = _cl_extract_vars(_cl_extract_param(full_up, "VALUE"))
                if not w_vs:
                    all_v = _cl_extract_vars(full_up)
                    if all_v:
                        w_vs = [all_v[0]]
                        r_vs = all_v[1:]
                _rec_cl_rw(rec, r_vs, w_vs)
                continue

            if cmd == "OVRDBF":
                _, f1 = _cl_split_lib_obj(_cl_extract_param(full_up, "FILE"))
                _, f2 = _cl_split_lib_obj(_cl_extract_param(full_up, "TOFILE"))
                if f1:
                    _add_cl_io(f1, "READ", "OVRDBF", rec)
                if f2 and f2 != f1:
                    _add_cl_io(f2, "READ", "OVRDBF TOFILE", rec)
                _rec_cl_rw(rec, _cl_extract_vars(full_up), [])
                continue

            if cmd == "OPNQRYF":
                _, f1 = _cl_split_lib_obj(_cl_extract_param(full_up, "FILE"))
                if f1:
                    _add_cl_io(f1, "READ", "OPNQRYF", rec)
                _rec_cl_rw(rec, _cl_extract_vars(full_up), [])
                continue

            if cmd in ("RCVF", "SNDF", "SNDRCVF"):
                opnid = _cl_extract_param(full_up, "OPNID").strip("'\"")
                tgt_f = ""
                if not opnid:
                    for fd in file_decls:
                        if not fd["opnid"]:
                            tgt_f = fd["name"]
                            break
                if not tgt_f:
                    for fd in file_decls:
                        if not opnid or fd["opnid"] == opnid:
                            tgt_f = fd["name"]
                            break
                if tgt_f:
                    cat = "READ" if cmd == "RCVF" else ("WRITE" if cmd == "SNDF" else "READ/WRITE")
                    _add_cl_io(tgt_f, cat, cmd, rec)
                continue

            if cmd == "CPYF":
                _, f_from = _cl_split_lib_obj(_cl_extract_param(full_up, "FROMFILE"))
                _, f_to = _cl_split_lib_obj(_cl_extract_param(full_up, "TOFILE"))
                if f_from:
                    _add_cl_io(f_from, "READ", "CPYF FROM", rec)
                if f_to:
                    _add_cl_io(f_to, "WRITE", "CPYF TO", rec)
                _rec_cl_rw(rec, _cl_extract_vars(full_up), [])
                continue

            if cmd in ("CLRPFM", "DLTF"):
                _, f1 = _cl_split_lib_obj(_cl_extract_param(full_up, "FILE"))
                if f1:
                    _add_cl_io(f1, "DELETE", cmd, rec)
                _rec_cl_rw(rec, _cl_extract_vars(full_up), [])
                continue

            if cmd == "RUNSQL":
                sql_arg = _cl_extract_param(full_up, "SQL").strip("'")
                sql_up = sql_arg.upper()
                if sql_up:
                    for tbl in _extract_sql_from_tables(sql_up):
                        sql_table_ops[tbl]["ops"].add("READ")
                        sql_table_ops[tbl]["refs"].append({"idx": idx, "seq": rec["seq"], "routine": rlbl_now, "op": "RUNSQL"})
                    for rx, op_c in (
                        (rf"\bINSERT\s+INTO\s+(?:{IBMI_IDENT}[/.])?({IBMI_IDENT}){IBMI_B_R}", "WRITE"),
                        (rf"\bUPDATE\s+(?:{IBMI_IDENT}[/.])?({IBMI_IDENT})\b", "UPDATE"),
                        (rf"\bDELETE\s+FROM\s+(?:{IBMI_IDENT}[/.])?({IBMI_IDENT}){IBMI_B_R}", "DELETE"),
                    ):
                        for m_s in re.finditer(rx, sql_up):
                            sql_table_ops[m_s.group(1)]["ops"].add(op_c)
                            sql_table_ops[m_s.group(1)]["refs"].append({"idx": idx, "seq": rec["seq"], "routine": rlbl_now, "op": f"RUNSQL {op_c}"})
                _rec_cl_rw(rec, _cl_extract_vars(full_up), [])
                continue

            if cmd in ("RTVDTAARA", "CHGDTAARA"):
                da_raw = _cl_extract_param(full_up, "DTAARA")
                _, da_nm = _cl_split_lib_obj(da_raw)
                if da_nm and not da_nm.startswith(("*", "&")):
                    static_dtaaras[da_nm].append({"idx": idx, "seq": rec["seq"], "op": cmd})
                if cmd == "RTVDTAARA":
                    w_v = _cl_extract_vars(_cl_extract_param(full_up, "RTNVAR"))
                    r_v = [v for v in _cl_extract_vars(full_up) if v not in w_v]
                    _rec_cl_rw(rec, r_v, w_v)
                else:
                    _rec_cl_rw(rec, _cl_extract_vars(full_up), [])
                continue

            if cmd.startswith("RTV"):
                in_vs = set()
                for in_kw in ("FILE", "LIB", "MBR", "DTAARA", "SYSVAL", "MSGID", "MSGF", "OBJ", "OBJTYPE"):
                    in_vs.update(_cl_extract_vars(_cl_extract_param(full_up, in_kw)))
                all_v = _cl_extract_vars(full_up)
                w_v = [v for v in all_v if v not in in_vs]
                _rec_cl_rw(rec, list(in_vs), w_v)
                continue

            if cmd == "SBMJOB":
                sbm_cmd = _cl_extract_param(full_up, "CMD")
                if sbm_cmd and sbm_cmd.split()[0] in ("CALL", "CALLPRC"):
                    _handle_cl_call(sbm_cmd, rec, sbm_cmd.split()[0])
                else:
                    _rec_cl_rw(rec, _cl_extract_vars(full_up), [])
                continue

            _rec_cl_rw(rec, _cl_extract_vars(full_up), [])

        for rec in self.records:
            if rec["delete_reason"]:
                continue
            sc = stmt_scope.get(rec["idx"], ("MAINLINE",))
            for tgt_sr in rec["calls_sr"]:
                if tgt_sr in subrs:
                    adj[sc].add(("SR", "", tgt_sr))
                    self.sr_callers[("", tgt_sr)].append({
                        "idx": rec["idx"], "seq": rec["seq"],
                        "caller": rec["routine_label"], "op": "CALLSUBR",
                    })

        reachable = {("MAINLINE",)}
        q = deque(reachable)
        while q:
            cur = q.popleft()
            for nxt in adj.get(cur, ()):
                if nxt not in reachable:
                    reachable.add(nxt)
                    q.append(nxt)

        dead_idxs = set()
        self.outline_srs = []
        for snm, sinfo in subrs.items():
            is_alive = ("SR", "", snm) in reachable
            if not is_alive:
                reason = f"UNUSED SUBROUTINE (CL SUBR): {snm}"
                for j in range(sinfo["start"], sinfo["end"] + 1):
                    dead_idxs.add(j)
                    if not self.records[j]["delete_reason"]:
                        self.records[j]["delete_reason"] = reason
            self.outline_srs.append({
                "name": snm, "label": snm, "owner_proc": "",
                "idx": sinfo["start"], "seq": self.records[sinfo["start"]]["seq"],
                "status": "aktif" if is_alive else "mati", "alive": is_alive,
                "callers": [c for c in self.sr_callers.get(("", snm), []) if c["idx"] not in dead_idxs],
            })
        self.outline_procs = []

        self.outline_soft_unused = []
        self.outline_warnings = []

        def _cl_soft_unused(indices, kind, reason, name, seq):
            for li in indices:
                if not self.records[li]["delete_reason"] and not self.records[li]["soft_unused_reason"]:
                    self.records[li]["soft_unused_reason"] = reason
                    self.records[li]["soft_unused_kind"] = kind
            self.outline_soft_unused.append({
                "name": name, "kind": kind, "reason": reason,
                "idx": indices[0], "seq": seq, "line_count": len(indices),
            })

        def _cl_warn(idx_t, kind, reason, name, seq):
            if not self.records[idx_t]["delete_reason"] and not self.records[idx_t]["warning_reason"]:
                self.records[idx_t]["warning_reason"] = reason
                self.records[idx_t]["warning_kind"] = kind
            self.outline_warnings.append({
                "name": name, "kind": kind, "reason": reason, "idx": idx_t, "seq": seq,
            })

        for vd in var_decls:
            nm = vd["name"]
            if nm in protected_vars:
                continue
            u = usage_vars[nm]
            if (u["r"] + u["w"]) == 0:
                _cl_soft_unused(vd["indices"], "UNUSED_VAR", f"UNUSED CL VARIABLE: {nm}", nm, vd["seq"])
            elif u["w"] > 0 and u["r"] == 0:
                _cl_warn(vd["start_idx"], "WRITE_ONLY_VAR", f"WRITE-ONLY CL VARIABLE (DIISI {u['w']}x, TIDAK PERNAH DIBACA): {nm}", nm, vd["seq"])

        for fd in file_decls:
            if fd["name"] not in io_used_files:
                _cl_soft_unused(fd["indices"], "UNUSED_FILE", f"UNUSED DCLF FILE: {fd['name']}", fd["name"], fd["seq"])

        for tg in tag_decls:
            if tg["name"] not in used_tags:
                _cl_soft_unused([tg["idx"]], "ORPHANED_TAG", f"ORPHANED CL LABEL: {tg['name']}", tg["name"], tg["seq"])

        crud_merged = {}
        crud_merged_full = {}
        for target, data in rpg_io_ops.items():
            all_refs = list(data["refs"])
            e_full = crud_merged_full.setdefault(target, {"name": target, "formats": set(), "sources": set(), "ops": set(), "refs": []})
            e_full["sources"].add("CL CMD")
            e_full["ops"].update(data["ops"])
            e_full["refs"].extend(all_refs)
            alive_refs = [rf for rf in all_refs if rf.get("idx", -1) not in dead_idxs]
            if not alive_refs:
                continue
            e = crud_merged.setdefault(target, {"name": target, "formats": set(), "sources": set(), "ops": set(), "refs": []})
            e["sources"].add("CL CMD")
            e["ops"].update(data["ops"])
            e["refs"].extend(alive_refs)
        for tbl, data in sql_table_ops.items():
            all_refs = list(data["refs"])
            e_full = crud_merged_full.setdefault(tbl, {"name": tbl, "formats": set(), "sources": set(), "ops": set(), "refs": []})
            e_full["sources"].add("RUNSQL")
            e_full["ops"].update(data["ops"])
            e_full["refs"].extend(all_refs)
            alive_refs = [rf for rf in all_refs if rf.get("idx", -1) not in dead_idxs]
            if not alive_refs:
                continue
            e = crud_merged.setdefault(tbl, {"name": tbl, "formats": set(), "sources": set(), "ops": set(), "refs": []})
            e["sources"].add("RUNSQL")
            e["ops"].update(data["ops"])
            e["refs"].extend(alive_refs)

        self._full_impact_crud = []
        for nm in sorted(crud_merged_full.keys()):
            e_f = crud_merged_full[nm]
            refs_f_sorted = sorted(e_f["refs"], key=lambda x: x["idx"])
            self._full_impact_crud.append({
                "name": nm, "formats": sorted(e_f["formats"]), "sources": sorted(e_f["sources"]),
                "ops": [op for op in ("READ", "WRITE", "UPDATE", "DELETE") if op in e_f["ops"]],
                "count": len(refs_f_sorted), "refs": refs_f_sorted,
            })

        self.impact_crud = []
        for nm in sorted(crud_merged.keys()):
            e = crud_merged[nm]
            refs_sorted = sorted(e["refs"], key=lambda x: x["idx"])
            self.impact_crud.append({
                "name": nm, "formats": sorted(e["formats"]), "sources": sorted(e["sources"]),
                "ops": [op for op in ("READ", "WRITE", "UPDATE", "DELETE") if op in e["ops"]],
                "count": len(refs_sorted), "refs": refs_sorted[:100],
            })

        pgmref_pgms = self.pgmref.get("programs") or []
        pgmref_pgm_libs = {p["name"]: p.get("lib", "*LIBL") for p in pgmref_pgms}
        for pp in pgmref_pgms:
            pnm = pp["name"]
            if pnm not in ext_calls_map:
                ext_calls_map[pnm].append({
                    "idx": -1, "seq": "DSPPGMREF", "routine": f"LIB: {pp.get('lib', '*LIBL')}", "op": "OBJ REF",
                })

        self.extpgm_proto_map = dict(ext_lib_map)
        self.impact_var_traces = []
        var_trace_summary_by_var = defaultdict(list)
        if ext_call_vars:
            from ..relasi import _parse_source_for_dynamic_calls_rel
            parsed_vt = _parse_source_for_dynamic_calls_rel(self.raw_lines, "QCLSRC")
            s_lib_lbl, s_pgm_lbl = self.src_label.split("/", 1) if "/" in self.src_label else ("*LIBL", self.src_label)
            for vnm, res_obj, res_typ, ev_ln in parsed_vt:
                if res_typ == "NO_VAR_CALL_IN_SOURCE":
                    continue
                self.impact_var_traces.append({
                    "source_lib": s_lib_lbl, "source_pgm": s_pgm_lbl,
                    "src_location": self.src_id or self.src_label,
                    "detection_method": "SESSION_RAM_ANALYSIS",
                    "var_name": vnm, "resolved_obj": res_obj,
                    "resolution_type": res_typ, "evidence_line": ev_ln,
                })
                if res_obj:
                    var_trace_summary_by_var[vnm].append(f"'{res_obj}'")
                else:
                    var_trace_summary_by_var[vnm].append(f"{res_typ} ({ev_ln[:48]})")

        self._full_impact_calls = []
        self.impact_calls = []
        for pgm_k in sorted(ext_calls_map.keys()):
            all_refs = sorted(ext_calls_map[pgm_k], key=lambda x: x["idx"])
            refs = [rf for rf in all_refs if rf.get("idx", -1) not in dead_idxs]
            is_v = pgm_k in ext_call_vars
            v_nm = ext_call_vars.get(pgm_k, "")
            disp_pgm = "*VARIABLE" if is_v else pgm_k
            v_hints = list(dict.fromkeys(var_trace_summary_by_var.get(v_nm, [])))[:3] if is_v else []
            lib_val = "*LIBL" if is_v else (ext_lib_map.get(pgm_k, "").split("/")[0] if "/" in ext_lib_map.get(pgm_k, "") else pgmref_pgm_libs.get(pgm_k, ""))
            if all_refs:
                self._full_impact_calls.append({
                    "program": disp_pgm, "is_var": is_v, "var_name": v_nm, "var_hints": v_hints,
                    "lib": lib_val, "count": len(all_refs), "refs": all_refs,
                })
            if not refs:
                continue
            self.impact_calls.append({
                "program": disp_pgm, "is_var": is_v, "var_name": v_nm, "var_hints": v_hints,
                "lib": lib_val, "count": len(refs), "refs": refs[:100],
            })

        dta_merged = {}
        for da in (self.pgmref.get("dtaaras") or []):
            dta_merged[da["name"]] = {"name": da["name"], "lib": da.get("lib", "*LIBL"), "source": "DSPPGMREF", "refs": []}
        for da_nm, d_refs in static_dtaaras.items():
            entry = dta_merged.setdefault(da_nm, {"name": da_nm, "lib": "*LIBL", "source": "SOURCE", "refs": []})
            if entry["source"] == "DSPPGMREF":
                entry["source"] = "DSPPGMREF + SOURCE"
            entry["refs"].extend(d_refs)
        self.impact_dtaaras = [dta_merged[k] for k in sorted(dta_merged.keys())]

        self.impact_srvpgms = sorted(
            [{"name": s["name"], "lib": s.get("lib", "*LIBL"), "source": "DSPPGMREF"} for s in (self.pgmref.get("srvpgms") or [])],
            key=lambda x: x["name"],
        )

    def _pass1_tokenize(self):
        is_fully_free = _detect_implicit_col1_full_free(self.raw_lines)
        in_free_block = False
        in_block_comment = False
        in_ctdata = False
        in_free_stmt_cont = False
        in_ctl_opt = False
        in_dcl_f = False
        pending_p_longname = ""
        in_fixed_cas = False
        in_fixed_ds = False
        saw_free_block = is_fully_free
        saw_fixed_code = False

        # Pre-compute indeks baris terakhir yang mengandung '*/' agar '/*' tak tertutup di RPGLE
        # tidak pernah membunuh sisa program sebagai KOMENTAR / REMARK!
        last_bc_close_idx = -1
        for i_bc, (_, r_bc) in enumerate(self.raw_lines):
            if "*/" in r_bc:
                last_bc_close_idx = i_bc

        for idx, (seq_str, raw) in enumerate(self.raw_lines):
            rec = {
                "idx": idx,
                "seq": seq_str,
                "raw": raw,
                "is_free": False,
                "spec": "",
                "delete_reason": "",
                "soft_unused_reason": "",
                "soft_unused_kind": "",
                "warning_reason": "",
                "warning_kind": "",
                "is_decl_line": False,
                "role": "NORMAL",
                "kind": "",
                "op": "",
                "name": "",
                "is_export": False,
                "is_static_false": False,
                "is_uncond_jump": False,
                "is_tag": False,
                "is_cont": False,
                "is_fixed_ds_subf": False,
                "calls_sr": [],
                "calls_proc": [],
                "calls_ext": [],
                "infsr_refs": [],
                "main_proc_ref": "",
                "code_upper_for_call_scan": "",
                "c_parsed": None,
                "free_code_up": "",
                "reads": [],
                "writes": [],
                "routine_label": "MAINLINE",
            }

            if in_ctdata:
                rec["role"] = "CTDATA"
                self.records.append(rec)
                continue

            st_all = raw.strip()
            up_all = st_all.upper()

            if not st_all:
                rec["delete_reason"] = "BARIS KOSONG"
                self.records.append(rec)
                continue

            if _is_free_directive_col1(raw):
                is_fully_free = True
                rec["is_free"] = True
                rec["role"] = "DIRECTIVE"
                rec["is_decl_line"] = True
                self.records.append(rec)
                continue

            if _is_ctdata_marker(raw):
                in_ctdata = True
                rec["role"] = "CTDATA"
                self.records.append(rec)
                continue

            if in_block_comment:
                cleaned_bc, in_block_comment, _ = _strip_block_comments_inline(raw, True)
                if not cleaned_bc.strip():
                    rec["delete_reason"] = "KOMENTAR / REMARK"
                    self.records.append(rec)
                    continue
                raw_eff = cleaned_bc
            else:
                raw_eff = raw

            cur_free = is_fully_free or in_free_block

            if not cur_free and _is_fixed_comment(raw_eff):
                rec["delete_reason"] = "KOMENTAR / REMARK"
                self.records.append(rec)
                continue

            col7_up = raw_eff[6:].strip().upper() if (not is_fully_free and len(raw_eff) > 6) else raw_eff.strip().upper()
            dir_cand = col7_up if col7_up.startswith("/") else raw_eff.strip().upper()
            is_sql_fixed = (not is_fully_free and len(raw_eff) >= 7 and raw_eff[5].upper() == "C" and raw_eff[6] == "/")

            if not is_sql_fixed and dir_cand.startswith("/") and not dir_cand.startswith("//") and not dir_cand.startswith("/*"):
                if dir_cand == "/FREE":
                    in_free_block = True
                    saw_free_block = True
                    in_fixed_cas = False
                    in_fixed_ds = False
                    rec["role"] = "DIRECTIVE"
                    rec["op"] = "/FREE"
                    self.records.append(rec)
                    continue
                if dir_cand == "/END-FREE":
                    in_free_block = False
                    in_free_stmt_cont = False
                    rec["role"] = "DIRECTIVE"
                    rec["op"] = "/END-FREE"
                    self.records.append(rec)
                    continue
                if dir_cand.startswith("/COPY") or dir_cand.startswith("/INCLUDE"):
                    parsed_cpy = _parse_copy_directive(dir_cand)
                    if parsed_cpy:
                        self.copy_directives.append(parsed_cpy)
                    rec["role"] = "DIRECTIVE"
                    rec["op"] = "/COPY"
                    rec["is_decl_line"] = True
                    self.records.append(rec)
                    continue
                if dir_cand.startswith(("/EJECT", "/SPACE")):
                    rec["delete_reason"] = "COSMETIC DIRECTIVE (/EJECT atau /SPACE)"
                    self.records.append(rec)
                    continue
                rec["role"] = "DIRECTIVE"
                rec["op"] = dir_cand.split()[0]
                self.records.append(rec)
                continue

            if not cur_free:
                if len(raw_eff) <= 5 or raw_eff[5:].strip() == "":
                    rec["delete_reason"] = "BARIS KOSONG / REMARK MODIF"
                    self.records.append(rec)
                    continue

                ch6_chk = raw_eff[5].upper()
                after6_chk = raw_eff[6:].strip()
                if ch6_chk in ("H", "F", "D", "I", "C", "O", "P", "E", "L") and not after6_chk:
                    rec["delete_reason"] = "BARIS KOSONG / SPACER"
                    self.records.append(rec)
                    continue

                if after6_chk.startswith(("//", "--")):
                    rec["delete_reason"] = "KOMENTAR / REMARK"
                    self.records.append(rec)
                    continue

                if ch6_chk == " " and after6_chk.startswith("**"):
                    rec["delete_reason"] = "KOMENTAR / REMARK"
                    self.records.append(rec)
                    continue

                if raw_eff.strip().startswith("/*") or after6_chk.startswith("/*"):
                    cleaned_bc, bc_open, _ = _strip_block_comments_inline(raw_eff, False, stop_at_line_comment=True)
                    in_block_comment = bool(bc_open and last_bc_close_idx > idx)
                    if not cleaned_bc.strip() or (len(cleaned_bc) > 5 and not cleaned_bc[5:].strip()):
                        rec["delete_reason"] = "KOMENTAR / REMARK"
                        self.records.append(rec)
                        continue
                    raw_eff = cleaned_bc

            if cur_free or raw_eff.strip().startswith(("//", "/*")):
                # PENTING (v8.7): Di RPGLE Free-Format, pisahkan '//' LEBIH DULU!
                # Karakter '/*' di dalam komentar '//' (cth: '// path /ifs/*') TIDAK BOLEH memicu block comment!
                code_no_lc_first, _ = _split_inline_comment(raw_eff)
                if not code_no_lc_first.strip():
                    rec["delete_reason"] = "KOMENTAR / REMARK"
                    self.records.append(rec)
                    continue
                if "/*" in code_no_lc_first:
                    code_no_bc, bc_open, _ = _strip_block_comments_inline(code_no_lc_first, False, stop_at_line_comment=True)
                    # Di RPGLE, hanya buka multi-line block comment jika memang ada penutup '*/' di baris berikutnya
                    in_block_comment = bool(bc_open and last_bc_close_idx > idx)
                    code_no_lc = code_no_bc
                else:
                    code_no_lc = code_no_lc_first
                st_code = code_no_lc.strip()
                if not st_code:
                    rec["delete_reason"] = "KOMENTAR / REMARK"
                    self.records.append(rec)
                    continue
                if st_code.startswith("**") and not in_free_stmt_cont and not st_code.endswith(";"):
                    rec["delete_reason"] = "KOMENTAR / REMARK"
                    self.records.append(rec)
                    continue
                raw_eff = code_no_lc

            is_fixed_line = False
            spec_ch = ""
            if not cur_free and len(raw_eff) >= 6:
                ch6 = raw_eff[5].upper()
                code_no_inline, _ = _split_inline_comment(raw_eff)
                s_up = code_no_inline.strip().upper()
                if ch6 in ("H", "F", "D", "I", "C", "O", "P", "E", "L"):
                    is_free_kw_col6 = bool(RE_FREE_LEADING_KW.match(s_up))
                    is_free_assign_col6 = (
                        "=" in code_no_inline[5:25]
                        and not (ch6 == "D" and code_no_inline[23:25].strip().upper() in ("DS", "S", "C", "PI", "PR"))
                        and not (ch6 == "C" and code_no_inline[25:35].strip().upper().split("(")[0] in ALL_KNOWN_FIXED_C_OPS)
                    )
                    if not is_free_kw_col6 and not is_free_assign_col6:
                        is_fixed_line = True
                        spec_ch = ch6

            if is_fixed_line:
                saw_fixed_code = True
                rec["is_free"] = False
                rec["spec"] = spec_ch
                code_no_inline, _ = _split_inline_comment(raw_eff)
                padded = code_no_inline[:80].ljust(80)

                if spec_ch in ("H", "F", "D", "E", "L"):
                    rec["is_decl_line"] = True

                if spec_ch != "D":
                    in_fixed_ds = False
                if spec_ch != "P":
                    pending_p_longname = ""

                if spec_ch == "H":
                    in_fixed_cas = False
                    m_main = re.search(rf"{IBMI_B_L}MAIN\s*\(\s*({IBMI_IDENT})\s*\)", padded[6:80].upper())
                    if m_main:
                        rec["main_proc_ref"] = m_main.group(1)
                elif spec_ch == "F":
                    in_fixed_cas = False
                    for m_inf in re.finditer(rf"{IBMI_B_L}INFSR\s*\(\s*({IBMI_IDENT}|\*PSSR)\s*\)", padded[6:80].upper()):
                        rec["infsr_refs"].append(m_inf.group(1))
                elif spec_ch == "D":
                    in_fixed_cas = False
                    decl_type = padded[23:25].strip().upper()
                    if decl_type == "DS":
                        in_fixed_ds = True
                    elif decl_type in ("S", "C", "PI", "PR"):
                        in_fixed_ds = False
                    elif decl_type == "" and in_fixed_ds:
                        rec["is_fixed_ds_subf"] = True
                elif spec_ch == "P":
                    in_fixed_cas = False
                    full_p_span = padded[6:80].strip().upper()
                    p_be = padded[23:24].strip().upper()
                    if not p_be and full_p_span.endswith("..."):
                        pending_p_longname += re.sub(r"\s+", "", full_p_span[:-3])
                        self.records.append(rec)
                        continue
                    p_name = re.sub(r"\s+", "", padded[6:21]).upper()
                    if pending_p_longname:
                        p_name = pending_p_longname + p_name
                        pending_p_longname = ""
                    p_kw = padded[42:80].upper()
                    if p_be == "B":
                        rec["role"] = "OPEN"
                        rec["kind"] = "PROC"
                        rec["op"] = "P-BEGIN"
                        rec["name"] = p_name
                        rec["is_export"] = bool(re.search(rf"{IBMI_B_L}EXPORT{IBMI_B_R}", p_kw))
                    elif p_be == "E":
                        rec["role"] = "CLOSE"
                        rec["kind"] = "PROC"
                        rec["op"] = "P-END"
                elif spec_ch == "C":
                    cp = _parse_fixed_c_line_full(raw_eff, prefer_rpg3=self.is_rpg3)
                    rec["c_parsed"] = cp
                    has_ind = cp["has_ind"]
                    f1, op, f2, res, ext_f2 = cp["f1"], cp["op"], cp["f2"], cp["res"], cp["ext_f2"]
                    rec["op"] = op
                    rec["code_upper_for_call_scan"] = f"{f1} {op} {ext_f2}"

                    if op == "SQL_CONT" or (not op and not f1 and ext_f2):
                        rec["is_cont"] = True

                    if op in FIXED_CAS_OPS:
                        if res:
                            rec["calls_sr"].append(res)
                        if not in_fixed_cas:
                            rec["role"] = "OPEN"
                            rec["kind"] = "CAS"
                            in_fixed_cas = True
                        else:
                            rec["role"] = "MID"
                            rec["kind"] = "CAS"
                    else:
                        if op == "ENDCS":
                            rec["role"] = "CLOSE"
                            rec["kind"] = "CAS"
                            in_fixed_cas = False
                        else:
                            in_fixed_cas = False
                            if op == "BEGSR":
                                rec["role"] = "OPEN"
                                rec["kind"] = "SR"
                                rec["name"] = f1
                            elif op == "ENDSR":
                                rec["role"] = "CLOSE"
                                rec["kind"] = "SR"
                                if f1:
                                    rec["is_tag"] = True
                                    rec["name"] = f1
                            elif op == "EXSR":
                                if f2:
                                    rec["calls_sr"].append(f2)
                            elif op in FIXED_IF_OPS:
                                rec["role"] = "OPEN"
                                rec["kind"] = "IF"
                                rec["is_static_false"] = (not has_ind) and _is_fixed_static_false(op, f1, f2, ext_f2)
                            elif op in ("ELSE", "ELSEIF"):
                                rec["role"] = "MID"
                                rec["kind"] = "IF"
                            elif op == "ENDIF":
                                rec["role"] = "CLOSE"
                                rec["kind"] = "IF"
                            elif op in FIXED_DO_OPS:
                                rec["role"] = "OPEN"
                                rec["kind"] = "DO"
                                rec["is_static_false"] = (not has_ind) and _is_fixed_static_false(op, f1, f2, ext_f2)
                            elif op == "ENDDO":
                                rec["role"] = "CLOSE"
                                rec["kind"] = "DO"
                            elif op in FIXED_FOR_OPS:
                                rec["role"] = "OPEN"
                                rec["kind"] = "FOR"
                            elif op == "ENDFOR":
                                rec["role"] = "CLOSE"
                                rec["kind"] = "FOR"
                            elif op in FIXED_SELECT_OPS:
                                rec["role"] = "OPEN"
                                rec["kind"] = "SELECT"
                            elif op in FIXED_WHEN_OPS or op == "OTHER":
                                rec["role"] = "MID"
                                rec["kind"] = "SELECT"
                            elif op == "ENDSL":
                                rec["role"] = "CLOSE"
                                rec["kind"] = "SELECT"
                            elif op == "MONITOR":
                                rec["role"] = "OPEN"
                                rec["kind"] = "MONITOR"
                            elif op in ("ON-ERROR", "ON-EXCP"):
                                rec["role"] = "MID"
                                rec["kind"] = "MONITOR"
                            elif op == "ENDMON":
                                rec["role"] = "CLOSE"
                                rec["kind"] = "MONITOR"
                            elif op == "END":
                                rec["role"] = "CLOSE"
                                rec["kind"] = "ANY"
                            elif op == "TAG":
                                rec["is_tag"] = True
                                rec["name"] = f1
                            elif op in FIXED_UNCOND_JUMP_OPS and not has_ind:
                                rec["is_uncond_jump"] = True
                self.records.append(rec)
                continue

            # Free-Format line (v8.1: potong tag remark modif col 1-5 jika bukan **FREE & col 6 kosong)
            rec["is_free"] = True
            in_fixed_cas = False
            in_fixed_ds = False
            saw_free_block = True

            raw_free_eff = raw_eff[5:] if (not is_fully_free and _looks_like_non_free_mod_remark_prefix(raw_eff)) else raw_eff
            code_no_lc, _ = _split_inline_comment(raw_free_eff)
            code_clean = code_no_lc.strip()
            code_up = code_clean.upper()
            rec["free_code_up"] = code_up

            if not code_up:
                rec["delete_reason"] = "KOMENTAR / REMARK"
                self.records.append(rec)
                continue

            if re.match(rf"^(?:CTL-OPT|DCL-F|DCL-S|DCL-C|DCL-DS|END-DS|DCL-PR|END-PR|DCL-PI|END-PI){IBMI_B_R}", code_up):
                rec["is_decl_line"] = True

            if re.match(rf"^CTL-OPT{IBMI_B_R}", code_up):
                in_ctl_opt = True
            if in_ctl_opt:
                rec["is_decl_line"] = True
                m_main = re.search(rf"{IBMI_B_L}MAIN\s*\(\s*({IBMI_IDENT})\s*\)", code_up)
                if m_main:
                    rec["main_proc_ref"] = m_main.group(1)
                if ";" in code_up:
                    in_ctl_opt = False

            if re.match(rf"^DCL-F{IBMI_B_R}", code_up):
                in_dcl_f = True
            if in_dcl_f:
                rec["is_decl_line"] = True
                for m_inf in re.finditer(rf"{IBMI_B_L}INFSR\s*\(\s*({IBMI_IDENT}|\*PSSR)\s*\)", code_up):
                    rec["infsr_refs"].append(m_inf.group(1))
                if ";" in code_up:
                    in_dcl_f = False

            if not rec["is_decl_line"] and not re.match(rf"^(?:DCL-PR|DCL-PI|DCL-S|DCL-C|DCL-F|CTL-OPT|END-PROC){IBMI_B_R}", code_up):
                rec["code_upper_for_call_scan"] = code_up

            stmts = _split_free_statements(code_up)
            if in_free_stmt_cont:
                rec["is_cont"] = True
                if stmts and stmts[0][1]:
                    in_free_stmt_cont = False
                    if len(stmts) > 1:
                        stmts = stmts[1:]
                    else:
                        self.records.append(rec)
                        continue
                else:
                    self.records.append(rec)
                    continue

            if len(stmts) == 1:
                st_text, has_semi = stmts[0]
                info = _classify_free_statement(st_text)
                rec["role"] = info.get("role", "NORMAL")
                rec["kind"] = info.get("kind", "")
                rec["op"] = info.get("op", "")
                rec["name"] = info.get("name", "")
                rec["is_export"] = info.get("is_export", False)
                rec["is_static_false"] = bool(info.get("is_static_false", False) and has_semi)
                rec["is_uncond_jump"] = info.get("is_uncond_jump", False)
                if info.get("calls_sr"):
                    rec["calls_sr"].append(info["calls_sr"])
                in_free_stmt_cont = not has_semi
            else:
                net_opens = []
                leading_close = None
                trailing_jump = False
                for st_text, has_semi in stmts:
                    info = _classify_free_statement(st_text)
                    if info.get("calls_sr"):
                        rec["calls_sr"].append(info["calls_sr"])
                    r_type = info.get("role", "NORMAL")
                    if r_type == "OPEN":
                        net_opens.append(info)
                    elif r_type == "CLOSE":
                        if net_opens:
                            net_opens.pop()
                        elif leading_close is None:
                            leading_close = info
                    if info.get("is_uncond_jump"):
                        trailing_jump = True
                    elif r_type in ("MID", "CLOSE", "OPEN"):
                        trailing_jump = False
                if leading_close is not None and not net_opens:
                    rec["role"] = "CLOSE"
                    rec["kind"] = leading_close.get("kind", "")
                    rec["op"] = leading_close.get("op", "")
                    rec["name"] = leading_close.get("name", "")
                elif len(net_opens) == 1:
                    rec["role"] = "OPEN"
                    rec["kind"] = net_opens[0].get("kind", "")
                    rec["op"] = net_opens[0].get("op", "")
                    rec["name"] = net_opens[0].get("name", "")
                rec["is_uncond_jump"] = trailing_jump
                in_free_stmt_cont = not stmts[-1][1]

            self.records.append(rec)

        if is_fully_free:
            self.dialect = "FULL FREE-FORMAT (**FREE)"
        elif saw_free_block and saw_fixed_code:
            self.dialect = "HYBRID (FIXED + /FREE)"
        elif saw_free_block and not saw_fixed_code:
            self.dialect = "FREE-FORMAT"
        elif self.is_rpg3:
            self.dialect = "FIXED RPG III"
        else:
            self.dialect = "FIXED RPG IV"

    def _pass2_mark_static_dead_and_unreachable(self):
        open_stack = []
        block_info = {}

        for rec in self.records:
            if rec["delete_reason"] or rec["role"] in ("DIRECTIVE", "CTDATA"):
                continue
            r = rec["role"]
            k = rec["kind"]
            if r == "OPEN":
                frame = {"open_idx": rec["idx"], "kind": k, "mids": [], "close_idx": -1}
                open_stack.append(frame)
            elif r == "MID":
                for fr in reversed(open_stack):
                    if fr["kind"] == k:
                        fr["mids"].append(rec["idx"])
                        break
            elif r == "CLOSE":
                if not open_stack:
                    continue
                if k == "ANY":
                    for pos in range(len(open_stack) - 1, -1, -1):
                        if open_stack[pos]["kind"] in ("IF", "DO", "FOR", "SELECT", "CAS", "MONITOR"):
                            fr = open_stack.pop(pos)
                            fr["close_idx"] = rec["idx"]
                            block_info[fr["open_idx"]] = fr
                            break
                else:
                    for pos in range(len(open_stack) - 1, -1, -1):
                        if open_stack[pos]["kind"] == k:
                            fr = open_stack.pop(pos)
                            fr["close_idx"] = rec["idx"]
                            block_info[fr["open_idx"]] = fr
                            if k in ("SR", "PROC"):
                                del open_stack[pos:]
                            break

        active_recs_p2 = [r for r in self.records if not r["delete_reason"] and r["role"] not in ("DIRECTIVE", "CTDATA")]
        next_active_map = {}
        for pos_a, r_a in enumerate(active_recs_p2):
            if pos_a + 1 < len(active_recs_p2):
                next_active_map[r_a["idx"]] = active_recs_p2[pos_a + 1]

        for open_idx, binfo in block_info.items():
            open_rec = self.records[open_idx]
            close_idx = binfo["close_idx"]
            if close_idx < 0 or not open_rec["is_static_false"]:
                continue
            nxt_r = next_active_map.get(open_idx)
            if nxt_r is not None and (nxt_r.get("is_cont") or nxt_r.get("op") in FIXED_ANDOR_OPS):
                open_rec["is_static_false"] = False
                continue
            if open_rec["kind"] == "DO":
                reason = f"LOOP MATI ({open_rec['op']} SELALU FALSE)"
                for j in range(open_idx, close_idx + 1):
                    if not self.records[j]["delete_reason"]:
                        self.records[j]["delete_reason"] = reason
            elif open_rec["kind"] == "IF":
                if not binfo["mids"]:
                    reason = "KONDISI MATI (IF SELALU FALSE)"
                    for j in range(open_idx, close_idx + 1):
                        if not self.records[j]["delete_reason"]:
                            self.records[j]["delete_reason"] = reason
                else:
                    first_mid = binfo["mids"][0]
                    reason = "CABANG KONDISI MATI (IF SELALU FALSE)"
                    for j in range(open_idx + 1, first_mid):
                        if not self.records[j]["delete_reason"]:
                            self.records[j]["delete_reason"] = reason

        flow_stack = [{"kind": "ROOT", "unreachable": False, "unreach_reason": "", "dead_nested": False, "in_jump_cont": False}]

        for rec in self.records:
            if rec["delete_reason"] or rec["role"] in ("DIRECTIVE", "CTDATA"):
                continue

            if not rec["is_cont"]:
                flow_stack[-1]["in_jump_cont"] = False

            if rec["is_tag"]:
                flow_stack[-1]["unreachable"] = False
                flow_stack[-1]["unreach_reason"] = ""
                flow_stack[-1]["dead_nested"] = False
                flow_stack[-1]["in_jump_cont"] = False
                if rec["role"] != "CLOSE":
                    continue

            r = rec["role"]
            k = rec["kind"]

            if rec["spec"] in ("H", "F", "D", "I", "O") or (rec["is_free"] and k in ("DS", "PI", "PR")):
                if r == "OPEN":
                    flow_stack.append({"kind": k, "unreachable": False, "unreach_reason": "", "dead_nested": False, "in_jump_cont": False})
                elif r == "CLOSE" and len(flow_stack) > 1 and flow_stack[-1]["kind"] == k:
                    flow_stack.pop()
                continue

            if r == "OPEN" and k in ("SR", "PROC"):
                flow_stack[-1]["unreachable"] = False
                flow_stack[-1]["unreach_reason"] = ""
                flow_stack[-1]["in_jump_cont"] = False
                flow_stack.append({"kind": k, "unreachable": False, "unreach_reason": "", "dead_nested": False, "in_jump_cont": False})
                continue

            top = flow_stack[-1]

            # Baris lanjutan dari statement RETURN / LEAVE / ITER multi-baris TIDAK boleh dihapus sebagai unreachable
            if rec["is_cont"] and top.get("in_jump_cont"):
                continue

            if r == "MID" and not top["dead_nested"] and top["kind"] == k:
                top["unreachable"] = False
                top["unreach_reason"] = ""
                top["in_jump_cont"] = False
                continue

            if r == "CLOSE" and not top["dead_nested"]:
                if len(flow_stack) > 1 and (k == "ANY" or top["kind"] == k):
                    flow_stack.pop()
                    continue
                for pos in range(len(flow_stack) - 1, 0, -1):
                    if flow_stack[pos]["kind"] == k:
                        del flow_stack[pos:]
                        break
                continue

            if top["unreachable"]:
                reason = top["unreach_reason"] or "UNREACHABLE CODE"
                rec["delete_reason"] = reason
                if r == "OPEN":
                    flow_stack.append({
                        "kind": k, "unreachable": True, "unreach_reason": reason, "dead_nested": True, "in_jump_cont": False
                    })
                elif r == "CLOSE" and top["dead_nested"]:
                    if len(flow_stack) > 1 and (k == "ANY" or top["kind"] == k):
                        flow_stack.pop()
                continue

            if r == "OPEN":
                flow_stack.append({"kind": k, "unreachable": False, "unreach_reason": "", "dead_nested": False, "in_jump_cont": False})
            elif rec["is_uncond_jump"] and not rec["is_cont"]:
                top["unreachable"] = True
                top["unreach_reason"] = f"UNREACHABLE SETELAH {rec['op']}"
                top["in_jump_cont"] = True

    def _scan_copybooks_for_calls(self):
        ext_sr_calls = set()
        ext_tokens = set()
        if not self.copy_directives or self.conn is None:
            return ext_sr_calls, ext_tokens

        visited = {self.src_id}
        queue = deque(self.copy_directives)

        while queue:
            cl, cf, cm = queue.popleft()
            cpy_lines, cpy_id = fetch_copybook_ram(
                cl, cf, cm, self.scope_libs, self.conn, self.ram_cache, job_libl=self.job_libl
            )
            if not cpy_lines or cpy_id in visited:
                continue
            visited.add(cpy_id)

            is_free_cpy = _detect_implicit_col1_full_free(cpy_lines)
            in_bc = False
            for _, raw in cpy_lines:
                raw = clean_text(raw)
                st = raw.strip()
                if not st:
                    continue
                up = st.upper()
                if _is_free_directive_col1(raw):
                    is_free_cpy = True
                    continue
                if in_bc:
                    raw, in_bc, _ = _strip_block_comments_inline(raw, True)
                    if not raw.strip():
                        continue
                if not is_free_cpy and _is_fixed_comment(raw):
                    continue
                if up.startswith("//"):
                    continue
                code_no_lc0, _ = _split_inline_comment(raw)
                if not code_no_lc0.strip():
                    continue
                code_part, in_bc, _ = _strip_block_comments_inline(code_no_lc0, False, stop_at_line_comment=True)
                cu = code_part.strip().upper()
                if not cu:
                    continue

                if cu.startswith(("/COPY", "/INCLUDE")):
                    p = _parse_copy_directive(cu)
                    if p:
                        queue.append(p)
                    continue

                for m in re.finditer(rf"{IBMI_B_L}EXSR\s+({IBMI_IDENT}|\*INZSR|\*PSSR){IBMI_B_R}", cu):
                    ext_sr_calls.add(m.group(1))
                for m in re.finditer(rf"{IBMI_B_L}CAS(?:EQ|NE|GT|LT|GE|LE)?\s+({IBMI_IDENT}){IBMI_B_R}", cu):
                    ext_sr_calls.add(m.group(1))
                for m in re.finditer(rf"{IBMI_B_L}INFSR\s*\(\s*({IBMI_IDENT}|\*PSSR)\s*\)", cu):
                    ext_sr_calls.add(m.group(1))
                for m in re.finditer(rf"%PADDR\s*\(\s*'({IBMI_IDENT})'\s*\)", cu):
                    ext_tokens.add(m.group(1))
                for m in re.finditer(rf"{IBMI_B_L}({IBMI_IDENT}){IBMI_B_R}", _strip_rpg_string_literals(cu)):
                    ext_tokens.add(m.group(1))

        self.copybook_tokens = ext_tokens
        return ext_sr_calls, ext_tokens

    def _pass3_mark_unused_routines(self):
        procs = {}
        srs = {}
        line_scope = {}

        cur_proc = None
        cur_sr = None
        protected_srs = set(SYSTEM_PROTECTED_SR)
        infsr_set = set()
        main_procs = set()

        for rec in self.records:
            if rec["delete_reason"] or rec["role"] in ("DIRECTIVE", "CTDATA"):
                continue

            if rec["main_proc_ref"]:
                main_procs.add(rec["main_proc_ref"])
            for inf in rec["infsr_refs"]:
                protected_srs.add(inf)
                infsr_set.add(inf)

            idx = rec["idx"]
            if rec["role"] == "OPEN" and rec["kind"] == "PROC" and rec["name"]:
                cur_proc = rec["name"]
                procs[cur_proc] = {"start": idx, "end": idx, "is_export": rec["is_export"]}
                line_scope[idx] = ("PROC", cur_proc)
                rec["routine_label"] = cur_proc
                continue

            if rec["role"] == "CLOSE" and rec["kind"] == "PROC" and cur_proc is not None:
                procs[cur_proc]["end"] = idx
                line_scope[idx] = ("PROC", cur_proc)
                rec["routine_label"] = cur_proc
                cur_proc = None
                cur_sr = None
                continue

            if rec["role"] == "OPEN" and rec["kind"] == "SR" and rec["name"]:
                sr_key = (cur_proc or "", rec["name"])
                cur_sr = sr_key
                srs[sr_key] = {"start": idx, "end": idx, "name": rec["name"]}
                line_scope[idx] = ("SR", sr_key[0], sr_key[1])
                rec["routine_label"] = f"{sr_key[0]}.{sr_key[1]}" if sr_key[0] else sr_key[1]
                continue

            if rec["role"] == "CLOSE" and rec["kind"] == "SR" and cur_sr is not None:
                srs[cur_sr]["end"] = idx
                line_scope[idx] = ("SR", cur_sr[0], cur_sr[1])
                rec["routine_label"] = f"{cur_sr[0]}.{cur_sr[1]}" if cur_sr[0] else cur_sr[1]
                cur_sr = None
                continue

            if cur_sr is not None:
                line_scope[idx] = ("SR", cur_sr[0], cur_sr[1])
                rec["routine_label"] = f"{cur_sr[0]}.{cur_sr[1]}" if cur_sr[0] else cur_sr[1]
            elif cur_proc is not None:
                line_scope[idx] = ("PROC", cur_proc)
                rec["routine_label"] = cur_proc
            else:
                line_scope[idx] = ("MAINLINE",)
                rec["routine_label"] = "MAINLINE"

        cpy_srs, cpy_tokens = self._scan_copybooks_for_calls()
        protected_srs.update(cpy_srs)

        if not srs and not procs:
            return

        adj = defaultdict(set)
        all_proc_names = set(procs.keys())

        self.sr_callers = defaultdict(list)
        self.proc_callers = defaultdict(list)

        for rec in self.records:
            if rec["delete_reason"] or rec["role"] in ("DIRECTIVE", "CTDATA"):
                continue
            sc = line_scope.get(rec["idx"], ("MAINLINE",))
            owner_proc = sc[1] if sc[0] in ("PROC", "SR") else ""
            caller_lbl = rec["routine_label"]

            for target_sr in rec["calls_sr"]:
                if (owner_proc, target_sr) in srs:
                    adj[sc].add(("SR", owner_proc, target_sr))
                    self.sr_callers[(owner_proc, target_sr)].append({
                        "idx": rec["idx"], "seq": rec["seq"],
                        "caller": caller_lbl, "op": rec["op"] or "EXSR",
                    })
                elif not owner_proc and ("", target_sr) in srs:
                    adj[sc].add(("SR", "", target_sr))
                    self.sr_callers[("", target_sr)].append({
                        "idx": rec["idx"], "seq": rec["seq"],
                        "caller": caller_lbl, "op": rec["op"] or "EXSR",
                    })

            if all_proc_names and rec["code_upper_for_call_scan"] and not (rec["role"] in ("OPEN", "CLOSE") and rec["kind"] == "PROC"):
                cu_scan = rec["code_upper_for_call_scan"]
                called_in_line = set()
                if "%PADDR" in cu_scan:
                    for m_pa in re.finditer(rf"%PADDR\s*\(\s*'({IBMI_IDENT})'\s*\)", cu_scan):
                        called_p = m_pa.group(1)
                        if called_p in procs and called_p not in called_in_line:
                            called_in_line.add(called_p)
                            adj[sc].add(("PROC", called_p))
                            if called_p not in rec["calls_proc"]:
                                rec["calls_proc"].append(called_p)
                            self.proc_callers[called_p].append({
                                "idx": rec["idx"], "seq": rec["seq"],
                                "caller": caller_lbl, "op": "%PADDR",
                            })
                stripped_scan = _strip_rpg_string_literals(cu_scan)
                for m in RE_IDENT_SCAN.finditer(stripped_scan):
                    called_p = m.group(1)
                    if called_p in all_proc_names and called_p not in called_in_line:
                        called_in_line.add(called_p)
                        adj[sc].add(("PROC", called_p))
                        if called_p not in rec["calls_proc"]:
                            rec["calls_proc"].append(called_p)
                        self.proc_callers[called_p].append({
                            "idx": rec["idx"], "seq": rec["seq"],
                            "caller": caller_lbl, "op": rec["op"] or "CALLP",
                        })

        roots = {("MAINLINE",)}
        for p_nm, p_info in procs.items():
            if p_info["is_export"] or p_nm in main_procs or p_nm in cpy_tokens:
                roots.add(("PROC", p_nm))
        for (owner_p, sr_nm) in srs:
            if sr_nm in protected_srs:
                roots.add(("SR", owner_p, sr_nm))

        reachable = set(roots)
        q = deque(roots)
        while q:
            cur = q.popleft()
            for nxt in adj.get(cur, ()):
                if nxt not in reachable:
                    reachable.add(nxt)
                    q.append(nxt)

        # Saring daftar callers agar hanya menampilkan pemanggil yang masih hidup
        dead_line_indices = set()
        self.outline_srs = []
        for (owner_p, sr_nm), sr_info in srs.items():
            is_alive = ("SR", owner_p, sr_nm) in reachable
            label = f"{owner_p}.{sr_nm}" if owner_p else sr_nm
            tag = "aktif"
            if not is_alive:
                tag = "mati"
                reason = f"UNUSED SUBROUTINE: {label}"
                for j in range(sr_info["start"], sr_info["end"] + 1):
                    dead_line_indices.add(j)
                    if not self.records[j]["delete_reason"]:
                        self.records[j]["delete_reason"] = reason
            elif sr_nm in infsr_set:
                tag = "INFSR"
            elif sr_nm in SYSTEM_PROTECTED_SR:
                tag = "system"
            self.outline_srs.append({
                "name": sr_nm,
                "label": label,
                "owner_proc": owner_p,
                "idx": sr_info["start"],
                "seq": self.records[sr_info["start"]]["seq"],
                "status": tag,
                "alive": is_alive,
                "callers": [],
            })

        self.outline_procs = []
        for p_nm, p_info in procs.items():
            is_alive = ("PROC", p_nm) in reachable
            tag = "aktif"
            if not is_alive:
                tag = "mati"
                reason = f"UNUSED PROCEDURE: {p_nm}"
                for j in range(p_info["start"], p_info["end"] + 1):
                    dead_line_indices.add(j)
                    if not self.records[j]["delete_reason"]:
                        self.records[j]["delete_reason"] = reason
            elif p_nm in main_procs:
                tag = "MAIN"
            elif p_info["is_export"]:
                tag = "EXPORT"
            self.outline_procs.append({
                "name": p_nm,
                "idx": p_info["start"],
                "seq": self.records[p_info["start"]]["seq"],
                "status": tag,
                "alive": is_alive,
                "callers": [],
            })

        # Bersihkan callers yang berasal dari routine mati
        for sr_item in self.outline_srs:
            key = (sr_item["owner_proc"], sr_item["name"])
            sr_item["callers"] = [c for c in self.sr_callers.get(key, []) if c["idx"] not in dead_line_indices]
        for pr_item in self.outline_procs:
            pr_item["callers"] = [c for c in self.proc_callers.get(pr_item["name"], []) if c["idx"] not in dead_line_indices]

    # ------------------------------------------------------------------
    # PASS 3B: UNUSED VAR / DS / PF-LF (3-LAYER) / KLIST / PLIST / PR / TAG,
    #          WRITE-ONLY VAR & IND, WHERE-USED R/W, CRUD & CALL MATRIX
    # ------------------------------------------------------------------
    def _pass3b_analyze_declarations_and_impact(self):
        active_recs = [r for r in self.records if not r["delete_reason"] and r["role"] not in ("DIRECTIVE", "CTDATA")]
        if not active_recs:
            return

        # 1. Tentukan scope procedure untuk setiap baris aktif
        cur_proc = ""
        rec_proc_scope = {}
        active_proc_names = set()
        for rec in active_recs:
            if rec["role"] == "OPEN" and rec["kind"] == "PROC" and rec["name"]:
                cur_proc = rec["name"]
                active_proc_names.add(cur_proc)
                rec_proc_scope[rec["idx"]] = cur_proc
                continue
            if rec["role"] == "CLOSE" and rec["kind"] == "PROC":
                rec_proc_scope[rec["idx"]] = cur_proc
                cur_proc = ""
                continue
            rec_proc_scope[rec["idx"]] = cur_proc

        # 2. Kumpulkan semua deklarasi: Files (F/DCL-F), Vars/Consts/DS/PR (D/DCL-*), KLIST, PLIST, TAG
        file_decls = []         # {name, start_idx, indices, kw_text, is_cycle, ...}
        var_decls = []          # {name, kind ('VAR'|'CONST'|'DS'|'PR'), scope, start_idx, indices, subfields, protected, extpgm, ...}
        klist_decls = []        # {name, scope, start_idx, indices}
        plist_decls = []        # {name, scope, start_idx, indices, is_entry}
        tag_decls = []          # {name, scope, idx, seq}

        protected_vars = set(self.copybook_tokens)
        pr_extpgm_map = {}      # pr_name -> extpgm_target
        pr_extpgm_is_var = {}   # pr_name -> bool (True jika EXTPGM(varName) tanpa kutip)
        static_dtaaras = defaultdict(list)  # dtaara_name -> [{idx, seq, op}]
        decl_keyword_refs = defaultdict(set)  # scope -> set of tokens referenced in keywords (LIKE, OVERLAY, BASED, DIM, INFDS, etc.)
        ospec_file_refs = set()
        ospec_except_names = set()
        ispec_refs = set()

        # Helper parsing Fixed F-spec & D-spec & Free DCL-*
        cur_f_decl = None
        cur_d_decl = None
        ds_block_stack = []
        cur_pr_block = None
        cur_pi_block = False
        cur_pi_is_free = False
        cur_klist = None
        cur_plist = None
        pending_d_longname = ""
        pending_d_longname_indices = []
        in_free_dcl_stmt = None  # {"type": "F"|"S"|"C"|"DS"|"PR"|"PI", "obj": dict}
        const_val_map = {}       # const_name -> literal value (untuk EXTPGM(CONST_PGM))

        def _flush_f():
            nonlocal cur_f_decl
            if cur_f_decl is not None:
                kw_info = _parse_file_keywords(cur_f_decl["kw_text"])
                cur_f_decl.update(kw_info)
                for tok in kw_info["infds"] + kw_info["indds"]:
                    decl_keyword_refs[""].add(tok)
                    protected_vars.add(tok)
                if kw_info.get("extfile_dynamic"):
                    m_ef = re.search(rf"{IBMI_B_L}EXTFILE\s*\(\s*([^)]+)\s*\)", cur_f_decl["kw_text"].upper())
                    if m_ef:
                        for tok in _extract_identifiers(m_ef.group(1)):
                            decl_keyword_refs[""].add(tok)
                m_em = re.search(rf"{IBMI_B_L}EXTMBR\s*\(\s*([^)]+)\s*\)", cur_f_decl["kw_text"].upper())
                if m_em and not (m_em.group(1).strip().startswith("'")):
                    for tok in _extract_identifiers(m_em.group(1)):
                        decl_keyword_refs[""].add(tok)
                file_decls.append(cur_f_decl)
                cur_f_decl = None

        def _flush_d_scalar():
            nonlocal cur_d_decl
            if cur_d_decl is not None:
                _finalize_var_decl(cur_d_decl)
                var_decls.append(cur_d_decl)
                cur_d_decl = None

        def _flush_ds_stack():
            while ds_block_stack:
                d_top = ds_block_stack.pop()
                _finalize_var_decl(d_top)
                var_decls.append(d_top)

        def _finalize_var_decl(dobj):
            kw = dobj.get("kw_text", "").upper()
            sc = dobj["scope"]
            if dobj["kind"] == "CONST":
                m_cv = re.search(rf"{IBMI_B_L}CONST\s*\(\s*'([^']+)'\s*\)", kw)
                if not m_cv and dobj.get("is_free_const"):
                    m_cv = re.search(r"^\s*'([^']+)'", kw)
                if m_cv:
                    const_val_map[dobj["name"]] = m_cv.group(1).strip().upper()
            # Cari referensi ke variabel/DS lain pada keyword (LIKE, OVERLAY, BASED, DIM, LIKEDS, LIKEREC, EXTNAME)
            for m_kw in re.finditer(rf"{IBMI_B_L}(?:LIKE|LIKEDS|LIKEREC|OVERLAY|BASED|EXTNAME|DTAARA|SAMEPOS)\s*\(\s*([^)]+)\s*\)", kw):
                for tok in _extract_identifiers(m_kw.group(1)):
                    if tok != dobj["name"]:
                        decl_keyword_refs[sc].add(tok)
                        decl_keyword_refs[""].add(tok)
                        if m_kw.group(0).startswith(("OVERLAY", "BASED", "SAMEPOS")):
                            protected_vars.add(tok)
            for m_dim in re.finditer(rf"{IBMI_B_L}DIM\s*\(\s*([^)]+)\s*\)", kw):
                for tok in _extract_identifiers(m_dim.group(1)):
                    decl_keyword_refs[sc].add(tok)
                    decl_keyword_refs[""].add(tok)
            for m_inz in re.finditer(rf"{IBMI_B_L}INZ\s*\(\s*([^)]+)\s*\)", kw):
                for tok in _extract_identifiers(m_inz.group(1)):
                    decl_keyword_refs[sc].add(tok)
                    decl_keyword_refs[""].add(tok)
            if re.search(rf"{IBMI_B_L}(?:EXPORT|IMPORT|BASED|TEMPLATE|PSDS|SDS|EXTNAME|EXT|DTAARA|OVERLAY){IBMI_B_R}", kw):
                dobj["protected_write_only"] = True
            if re.search(rf"{IBMI_B_L}(?:EXPORT|IMPORT|PSDS|SDS|DTAARA){IBMI_B_R}", kw):
                dobj["protected_unused"] = True
            if dobj["kind"] == "DS" and not re.search(rf"{IBMI_B_L}QUALIFIED{IBMI_B_R}", kw):
                if dobj.get("is_ext_ds") or re.search(rf"{IBMI_B_L}(?:EXT|EXTNAME){IBMI_B_R}", kw):
                    dobj["protected_unused"] = True
            m_da = re.search(rf"{IBMI_B_L}DTAARA\s*(?:\(\s*([^)]+)\s*\))?", kw)
            if m_da:
                da_arg = (m_da.group(1) or "").strip()
                if da_arg:
                    da_nm = da_arg.strip("'\"").split("/")[-1].strip().upper()
                else:
                    da_nm = dobj["name"]
                if da_nm and not da_nm.startswith("*"):
                    static_dtaaras[da_nm].append({"idx": dobj["start_idx"], "seq": dobj["seq"], "op": "DTAARA"})
            if dobj["kind"] == "PR":
                m_ep = re.search(rf"{IBMI_B_L}(EXTPGM|EXTPROC)\s*(?:\(\s*([^)]+)\s*\))?", kw)
                if m_ep:
                    ep_kind = m_ep.group(1)
                    arg = (m_ep.group(2) or "").strip()
                    if ep_kind == "EXTPROC":
                        # EXTPROC bisa memakai '*CL:PROC' atau nama C/RPG
                        if arg and arg.startswith("'") and arg.endswith("'"):
                            tgt_nm = arg[1:-1].strip().split(":")[-1].strip().upper()
                            if tgt_nm:
                                pr_extpgm_map[dobj["name"]] = tgt_nm
                                pr_extpgm_is_var[dobj["name"]] = False
                    elif arg:
                        if arg.startswith("'") and arg.endswith("'"):
                            inner_ep = arg[1:-1].strip().upper()
                            pr_extpgm_map[dobj["name"]] = inner_ep
                            pr_extpgm_is_var[dobj["name"]] = False
                        elif arg.upper() in const_val_map:
                            pr_extpgm_map[dobj["name"]] = const_val_map[arg.upper()]
                            pr_extpgm_is_var[dobj["name"]] = False
                            decl_keyword_refs[sc].add(arg.upper())
                            decl_keyword_refs[""].add(arg.upper())
                        else:
                            pr_extpgm_map[dobj["name"]] = arg.upper()
                            pr_extpgm_is_var[dobj["name"]] = True
                            for tok in _extract_identifiers(arg):
                                decl_keyword_refs[sc].add(tok)
                                decl_keyword_refs[""].add(tok)
                    else:
                        pr_extpgm_map[dobj["name"]] = dobj["name"]
                        pr_extpgm_is_var[dobj["name"]] = False

        for rec in active_recs:
            idx = rec["idx"]
            sc = rec_proc_scope.get(idx, "")
            spec = rec["spec"]

            # Tutup blok KLIST/PLIST saat ketemu baris non-KFLD / non-PARM
            if cur_klist is not None and not (spec == "C" and rec["op"] == "KFLD"):
                cur_klist = None
            if cur_plist is not None and not (spec == "C" and rec["op"] == "PARM"):
                cur_plist = None

            if not rec["is_free"]:
                # Akhiri Free DCL jika sempat terbuka
                in_free_dcl_stmt = None
                if cur_pi_block and cur_pi_is_free:
                    cur_pi_block = False
                    cur_pi_is_free = False
                if ds_block_stack and ds_block_stack[-1].get("is_free_block"):
                    _flush_ds_stack()
                if cur_pr_block is not None and cur_pr_block.get("is_free_block"):
                    _finalize_var_decl(cur_pr_block)
                    var_decls.append(cur_pr_block)
                    cur_pr_block = None
                code_no_in, _ = _split_inline_comment(rec["raw"])
                padded = code_no_in[:80].ljust(80)

                if spec != "F":
                    _flush_f()
                if spec != "D":
                    _flush_d_scalar()
                    _flush_ds_stack()
                    if cur_pr_block is not None:
                        _finalize_var_decl(cur_pr_block)
                        var_decls.append(cur_pr_block)
                        cur_pr_block = None
                    cur_pi_block = False
                    cur_pi_is_free = False
                    pending_d_longname = ""
                    pending_d_longname_indices = []

                if spec == "F":
                    if self.is_rpg3:
                        fname = padded[6:14].strip().upper()
                        fdesig = padded[15:16].strip().upper()
                        fkw = padded[52:80].strip().upper()
                        is_cont_f = (not fname and padded[52:53].upper() == "K")
                    else:
                        fname = padded[6:16].strip().upper()
                        fdesig = padded[17:18].strip().upper()
                        fkw = padded[43:80].strip().upper()
                        is_cont_f = (not fname and padded[6:43].strip() == "")

                    if is_cont_f and cur_f_decl is not None:
                        cur_f_decl["indices"].append(idx)
                        cur_f_decl["kw_text"] += " " + fkw
                    elif fname:
                        _flush_f()
                        cur_f_decl = {
                            "name": fname,
                            "start_idx": idx,
                            "seq": rec["seq"],
                            "indices": [idx],
                            "kw_text": fkw,
                            "is_cycle": fdesig in ("P", "S"),
                            "device": padded[35:42].strip().upper() if not self.is_rpg3 else padded[39:46].strip().upper(),
                        }
                elif spec == "D":
                    full_d_span = padded[6:80].strip().upper()
                    decl_t = padded[23:25].strip().upper()    # DS, S, C, PI, PR, or ''
                    ds_type = padded[22:23].strip().upper()   # 'S' = PSDS/SDS, 'U' = Data Area DS
                    dkw = padded[43:80].strip().upper()

                    # Nama panjang dengan akhiran '...' (bisa melewati kolom 21 hingga kolom 80!)
                    if full_d_span.endswith("...") and "'" not in full_d_span and "(" not in full_d_span and not decl_t:
                        pending_d_longname += re.sub(r"\s+", "", full_d_span[:-3])
                        pending_d_longname_indices.append(idx)
                        continue

                    raw_nm = padded[6:21].strip().upper()
                    eff_nm = (pending_d_longname + raw_nm).strip() if pending_d_longname else raw_nm
                    extra_idxs = list(pending_d_longname_indices)
                    pending_d_longname = ""
                    pending_d_longname_indices = []

                    is_kw_cont = (not eff_nm and not decl_t and padded[6:43].strip() == "")
                    if is_kw_cont:
                        if cur_d_decl is not None:
                            cur_d_decl["indices"].append(idx)
                            cur_d_decl["kw_text"] += " " + dkw
                        elif ds_block_stack:
                            ds_block_stack[-1]["indices"].append(idx)
                            ds_block_stack[-1]["kw_text"] += " " + dkw
                        elif cur_pr_block is not None:
                            cur_pr_block["indices"].append(idx)
                            cur_pr_block["kw_text"] += " " + dkw
                        continue

                    if decl_t in ("S", "C", "DS", "PR", "PI"):
                        _flush_d_scalar()
                        _flush_ds_stack()
                        if cur_pr_block is not None:
                            _finalize_var_decl(cur_pr_block)
                            var_decls.append(cur_pr_block)
                            cur_pr_block = None
                        cur_pi_block = (decl_t == "PI")
                        cur_pi_is_free = False

                        if decl_t == "S" and eff_nm:
                            cur_d_decl = {
                                "name": eff_nm, "kind": "VAR", "scope": sc,
                                "start_idx": extra_idxs[0] if extra_idxs else idx,
                                "seq": self.records[extra_idxs[0]]["seq"] if extra_idxs else rec["seq"],
                                "indices": extra_idxs + [idx], "kw_text": dkw,
                                "subfields": [], "protected_unused": False, "protected_write_only": False,
                            }
                        elif decl_t == "C" and eff_nm:
                            cur_d_decl = {
                                "name": eff_nm, "kind": "CONST", "scope": sc,
                                "start_idx": extra_idxs[0] if extra_idxs else idx,
                                "seq": self.records[extra_idxs[0]]["seq"] if extra_idxs else rec["seq"],
                                "indices": extra_idxs + [idx], "kw_text": dkw,
                                "subfields": [], "protected_unused": False, "protected_write_only": True,
                            }
                        elif decl_t == "DS":
                            is_ext_ds_f = (padded[21].upper() == "E")
                            is_sds_or_unnamed = (not eff_nm) or (ds_type in ("S", "U"))
                            ds_block_stack.append({
                                "name": eff_nm or "*UNNAMED_DS", "kind": "DS", "scope": sc,
                                "start_idx": extra_idxs[0] if extra_idxs else idx,
                                "seq": self.records[extra_idxs[0]]["seq"] if extra_idxs else rec["seq"],
                                "indices": extra_idxs + [idx], "kw_text": dkw,
                                "subfields": [], "is_ext_ds": is_ext_ds_f,
                                "protected_unused": is_sds_or_unnamed or is_ext_ds_f,
                                "protected_write_only": True,
                            })
                        elif decl_t == "PR" and eff_nm:
                            cur_pr_block = {
                                "name": eff_nm, "kind": "PR", "scope": sc,
                                "start_idx": extra_idxs[0] if extra_idxs else idx,
                                "seq": self.records[extra_idxs[0]]["seq"] if extra_idxs else rec["seq"],
                                "indices": extra_idxs + [idx], "kw_text": dkw,
                                "subfields": [],
                                "protected_unused": (eff_nm in active_proc_names),
                                "protected_write_only": True,
                            }
                    else:
                        # Subfield DS atau parameter PI/PR
                        if cur_pi_block:
                            if eff_nm:
                                protected_vars.add(eff_nm)
                            for tok in _extract_identifiers(dkw):
                                decl_keyword_refs[sc].add(tok)
                        elif ds_block_stack:
                            ds_block_stack[-1]["indices"].extend(extra_idxs + [idx])
                            ds_block_stack[-1]["kw_text"] += " " + dkw
                            if eff_nm:
                                ds_block_stack[-1]["subfields"].append(eff_nm)
                        elif cur_pr_block is not None:
                            cur_pr_block["indices"].extend(extra_idxs + [idx])
                            cur_pr_block["kw_text"] += " " + dkw
                elif spec == "I":
                    i_body = padded[6:80].upper()
                    for tok in _extract_identifiers(i_body):
                        ispec_refs.add(tok)
                    for ind_t in _extract_indicators_from_col(padded[20:22] + " " + padded[68:74]):
                        ispec_refs.add(ind_t)
                elif spec == "O":
                    o_fn = padded[6:16].strip().upper() if not self.is_rpg3 else padded[6:14].strip().upper()
                    o_exc = padded[29:39].strip().upper() if not self.is_rpg3 else padded[31:37].strip().upper()
                    if o_fn:
                        ospec_file_refs.add(o_fn)
                    if o_exc:
                        ospec_except_names.add(o_exc)
                    for tok in _extract_identifiers(padded[29:80].upper()):
                        ispec_refs.add(tok)
                    for ind_t in _extract_indicators_from_col(padded[20:29]):
                        ispec_refs.add(ind_t)
                elif spec == "C" and rec["c_parsed"]:
                    cp = rec["c_parsed"]
                    op, f1, f2, res = cp["op"], cp["f1"], cp["f2"], cp["res"]
                    if op == "KLIST" and f1:
                        cur_klist = {
                            "name": f1, "scope": sc, "start_idx": idx,
                            "seq": rec["seq"], "indices": [idx],
                        }
                        klist_decls.append(cur_klist)
                    elif op == "KFLD" and cur_klist is not None:
                        cur_klist["indices"].append(idx)
                    elif op == "PLIST" and f1:
                        is_entry = (f1 == "*ENTRY")
                        cur_plist = {
                            "name": f1, "scope": sc, "start_idx": idx,
                            "seq": rec["seq"], "indices": [idx], "is_entry": is_entry,
                        }
                        if not is_entry:
                            plist_decls.append(cur_plist)
                    elif op == "PARM" and cur_plist is not None:
                        cur_plist["indices"].append(idx)
                        if cur_plist["is_entry"]:
                            for p_fld in (f1, f2, res):
                                for tok in _extract_identifiers(p_fld):
                                    protected_vars.add(tok)
                    elif op == "TAG" and f1:
                        tag_decls.append({
                            "name": f1, "scope": sc, "idx": idx, "seq": rec["seq"],
                        })
                continue

            # Free-Format Declarations (DCL-F, DCL-S, DCL-C, DCL-DS..END-DS, DCL-PR..END-PR, DCL-PI..END-PI)
            # PENTING: Tutup seluruh blok Fixed-format (F, D scalar, DS, PR, PI) saat transisi ke /FREE!
            _flush_f()
            _flush_d_scalar()
            if cur_pi_block and not cur_pi_is_free:
                cur_pi_block = False
            if ds_block_stack and not ds_block_stack[-1].get("is_free_block"):
                _flush_ds_stack()
            if cur_pr_block is not None and not cur_pr_block.get("is_free_block"):
                _finalize_var_decl(cur_pr_block)
                var_decls.append(cur_pr_block)
                cur_pr_block = None
            pending_d_longname = ""
            pending_d_longname_indices = []

            code_up = rec["free_code_up"]

            if cur_pi_block and cur_pi_is_free:
                rec["is_decl_line"] = True
                if re.match(rf"^END-PI{IBMI_B_R}", code_up):
                    cur_pi_block = False
                    cur_pi_is_free = False
                else:
                    m_pnm = re.match(rf"^({IBMI_IDENT}){IBMI_B_R}", code_up)
                    if m_pnm and m_pnm.group(1) not in RPG_KEYWORDS_NON_VAR:
                        protected_vars.add(m_pnm.group(1))
                    for tok in _extract_identifiers(code_up):
                        decl_keyword_refs[sc].add(tok)
                continue

            # Tangani nested DCL-DS ... END-DS maupun multi-line header DCL-DS
            if in_free_dcl_stmt is not None:
                rec["is_decl_line"] = True
                in_free_dcl_stmt["obj"]["indices"].append(idx)
                in_free_dcl_stmt["obj"]["kw_text"] += " " + code_up
                if ";" in _strip_rpg_string_literals(code_up):
                    dtype = in_free_dcl_stmt["type"]
                    obj = in_free_dcl_stmt["obj"]
                    in_free_dcl_stmt = None
                    if dtype == "F":
                        kw_info = _parse_file_keywords(obj["kw_text"])
                        obj.update(kw_info)
                        for tok in kw_info["infds"] + kw_info["indds"]:
                            decl_keyword_refs[""].add(tok)
                            protected_vars.add(tok)
                        file_decls.append(obj)
                    elif dtype == "DS":
                        full_kw_u = obj["kw_text"].upper()
                        self_close = bool(re.search(rf"{IBMI_B_L}(?:LIKEDS|LIKEREC|END-DS){IBMI_B_R}", full_kw_u))
                        if re.search(rf"{IBMI_B_L}(?:PSDS|SDS){IBMI_B_R}", full_kw_u):
                            obj["protected_unused"] = True
                        if self_close:
                            obj["is_free_block"] = False
                            if ds_block_stack:
                                ds_block_stack[-1]["indices"].extend(obj["indices"])
                                ds_block_stack[-1]["kw_text"] += " " + full_kw_u
                                if obj["name"] != "*N":
                                    ds_block_stack[-1]["subfields"].append(obj["name"])
                            else:
                                _finalize_var_decl(obj)
                                var_decls.append(obj)
                        else:
                            obj["is_free_block"] = True
                            ds_block_stack.append(obj)
                    else:
                        _finalize_var_decl(obj)
                        var_decls.append(obj)
                continue

            if ds_block_stack and ds_block_stack[-1].get("is_free_block"):
                m_nested_ds = re.match(rf"^DCL-DS\s+(\*N|{IBMI_IDENT}){IBMI_B_R}(.*)$", code_up)
                if m_nested_ds:
                    rec["is_decl_line"] = True
                    dnm = m_nested_ds.group(1)
                    dkw = m_nested_ds.group(2)
                    dsobj = {
                        "name": dnm, "kind": "DS", "scope": sc,
                        "start_idx": idx, "seq": rec["seq"],
                        "indices": [idx], "kw_text": dkw, "subfields": [],
                        "protected_unused": True, "protected_write_only": True,
                        "is_free_block": True,
                    }
                    if ";" in _strip_rpg_string_literals(code_up):
                        self_close = bool(re.search(rf"{IBMI_B_L}(?:LIKEDS|LIKEREC|END-DS){IBMI_B_R}", dkw))
                        if self_close:
                            ds_block_stack[-1]["indices"].append(idx)
                            ds_block_stack[-1]["kw_text"] += " " + code_up
                            if dnm != "*N":
                                ds_block_stack[-1]["subfields"].append(dnm)
                        else:
                            ds_block_stack.append(dsobj)
                    else:
                        in_free_dcl_stmt = {"type": "DS", "obj": dsobj}
                    continue

                rec["is_decl_line"] = True
                cur_ds_top = ds_block_stack[-1]
                cur_ds_top["indices"].append(idx)
                cur_ds_top["kw_text"] += " " + code_up
                if re.match(rf"^END-DS{IBMI_B_R}", code_up):
                    done_ds = ds_block_stack.pop()
                    if ds_block_stack:
                        ds_block_stack[-1]["indices"].extend(done_ds["indices"])
                        ds_block_stack[-1]["kw_text"] += " " + done_ds["kw_text"]
                        if done_ds["name"] != "*N":
                            ds_block_stack[-1]["subfields"].append(done_ds["name"])
                        ds_block_stack[-1]["subfields"].extend(done_ds["subfields"])
                    else:
                        _finalize_var_decl(done_ds)
                        var_decls.append(done_ds)
                else:
                    m_sf = re.match(rf"^(?:DCL-SUBF\s+)?({IBMI_IDENT}){IBMI_B_R}", code_up)
                    if m_sf and m_sf.group(1) not in RPG_KEYWORDS_NON_VAR:
                        cur_ds_top["subfields"].append(m_sf.group(1))
                continue

            if cur_pr_block is not None and cur_pr_block.get("is_free_block"):
                rec["is_decl_line"] = True
                cur_pr_block["indices"].append(idx)
                cur_pr_block["kw_text"] += " " + code_up
                if re.match(rf"^END-PR{IBMI_B_R}", code_up):
                    _finalize_var_decl(cur_pr_block)
                    var_decls.append(cur_pr_block)
                    cur_pr_block = None
                continue

            m_df = re.match(rf"^DCL-F\s+({IBMI_IDENT}){IBMI_B_R}(.*)$", code_up)
            if m_df:
                fobj = {
                    "name": m_df.group(1), "start_idx": idx, "seq": rec["seq"],
                    "indices": [idx], "kw_text": m_df.group(2), "is_cycle": False,
                    "device": "WORKSTN" if re.search(rf"{IBMI_B_L}WORKSTN{IBMI_B_R}", m_df.group(2)) else ("PRINTER" if re.search(rf"{IBMI_B_L}PRINTER{IBMI_B_R}", m_df.group(2)) else "DISK"),
                }
                if ";" in _strip_rpg_string_literals(code_up):
                    kw_info = _parse_file_keywords(fobj["kw_text"])
                    fobj.update(kw_info)
                    for tok in kw_info["infds"] + kw_info["indds"]:
                        decl_keyword_refs[""].add(tok)
                        protected_vars.add(tok)
                    file_decls.append(fobj)
                else:
                    in_free_dcl_stmt = {"type": "F", "obj": fobj}
                continue

            m_ds_s = re.match(rf"^DCL-S\s+({IBMI_IDENT}){IBMI_B_R}(.*)$", code_up)
            if m_ds_s:
                vobj = {
                    "name": m_ds_s.group(1), "kind": "VAR", "scope": sc,
                    "start_idx": idx, "seq": rec["seq"],
                    "indices": [idx], "kw_text": m_ds_s.group(2),
                    "subfields": [], "protected_unused": False, "protected_write_only": False,
                }
                if ";" in _strip_rpg_string_literals(code_up):
                    _finalize_var_decl(vobj)
                    var_decls.append(vobj)
                else:
                    in_free_dcl_stmt = {"type": "S", "obj": vobj}
                continue

            m_dc = re.match(rf"^DCL-C\s+({IBMI_IDENT}){IBMI_B_R}(.*)$", code_up)
            if m_dc:
                cobj = {
                    "name": m_dc.group(1), "kind": "CONST", "scope": sc,
                    "start_idx": idx, "seq": rec["seq"],
                    "indices": [idx], "kw_text": m_dc.group(2),
                    "subfields": [], "protected_unused": False, "protected_write_only": True,
                    "is_free_const": True,
                }
                if ";" in _strip_rpg_string_literals(code_up):
                    _finalize_var_decl(cobj)
                    var_decls.append(cobj)
                else:
                    in_free_dcl_stmt = {"type": "C", "obj": cobj}
                continue

            m_dds = re.match(rf"^DCL-DS\s+(\*N|{IBMI_IDENT}){IBMI_B_R}(.*)$", code_up)
            if m_dds:
                dnm = m_dds.group(1)
                dkw = m_dds.group(2)
                dsobj = {
                    "name": dnm, "kind": "DS", "scope": sc,
                    "start_idx": idx, "seq": rec["seq"],
                    "indices": [idx], "kw_text": dkw, "subfields": [],
                    "protected_unused": (dnm == "*N" or bool(re.search(rf"{IBMI_B_L}(?:PSDS|SDS|EXT|EXTNAME){IBMI_B_R}", dkw))),
                    "protected_write_only": True,
                    "is_free_block": True,
                }
                if ";" in _strip_rpg_string_literals(code_up):
                    self_close = bool(re.search(rf"{IBMI_B_L}(?:LIKEDS|LIKEREC|END-DS){IBMI_B_R}", dkw))
                    if self_close:
                        dsobj["is_free_block"] = False
                        _finalize_var_decl(dsobj)
                        var_decls.append(dsobj)
                    else:
                        ds_block_stack.append(dsobj)
                else:
                    in_free_dcl_stmt = {"type": "DS", "obj": dsobj}
                continue

            m_dpr = re.match(rf"^DCL-PR\s+({IBMI_IDENT}){IBMI_B_R}(.*)$", code_up)
            if m_dpr:
                pnm = m_dpr.group(1)
                pkw = m_dpr.group(2)
                self_close = bool(re.search(rf"{IBMI_B_L}END-PR{IBMI_B_R}", pkw))
                probj = {
                    "name": pnm, "kind": "PR", "scope": sc,
                    "start_idx": idx, "seq": rec["seq"],
                    "indices": [idx], "kw_text": pkw, "subfields": [],
                    "protected_unused": (pnm in active_proc_names),
                    "protected_write_only": True,
                    "is_free_block": not self_close,
                }
                if self_close:
                    _finalize_var_decl(probj)
                    var_decls.append(probj)
                else:
                    cur_pr_block = probj
                continue

            if re.match(rf"^DCL-PI{IBMI_B_R}", code_up):
                if not re.search(rf"{IBMI_B_L}END-PI{IBMI_B_R}", code_up):
                    cur_pi_block = True
                    cur_pi_is_free = True
                continue

        _flush_f()
        _flush_d_scalar()
        _flush_ds_stack()
        if cur_pr_block is not None:
            _finalize_var_decl(cur_pr_block)
            var_decls.append(cur_pr_block)

        # 3. Single-Pass O(N) Pemindaian Penggunaan (Reads/Writes, I/O, SQL, CALL, KLIST, PLIST, TAG, Indicators)
        # Indeks pemakaian per scope: (scope, token) -> {"r": int, "w": int}
        usage_by_scope = defaultdict(lambda: {"r": 0, "w": 0})
        usage_any_scope = defaultdict(lambda: {"r": 0, "w": 0})
        ind_usage = defaultdict(lambda: {"r": 0, "w": 0, "first_idx": -1, "first_seq": ""})

        # Token yang muncul di konteks khusus
        io_target_tokens = set()          # Target langsung CHAIN/READ/WRITE/UPDATE/DELETE/EXFMT/OPEN/CLOSE/BIF(%EOF..)
        sql_table_ops = defaultdict(lambda: {"ops": set(), "refs": []})
        rpg_io_ops = defaultdict(lambda: {"ops": set(), "refs": []})
        ext_calls_map = defaultdict(list)  # pgm_name -> [{idx, seq, routine, op, is_var?, var_name?}]
        ext_call_vars = {}                 # ext_calls_map key -> var_name (untuk CALL variabel)
        used_tags = set()
        used_klists = set()
        used_plists = set()
        addr_protected = set()
        parm_protected = set()

        def _record_rw(rec_obj, sc_name, r_list, w_list):
            # Deduplikasi per baris sambil menjaga urutan
            r_seen = set(rec_obj["reads"])
            w_seen = set(rec_obj["writes"])
            for tok in r_list:
                if not tok:
                    continue
                if tok.startswith("*IN") and len(tok) == 5 and tok[3:].isdigit():
                    iu = ind_usage[tok]
                    iu["r"] += 1
                    if iu["first_idx"] < 0:
                        iu["first_idx"] = rec_obj["idx"]
                        iu["first_seq"] = rec_obj["seq"]
                    if tok not in r_seen:
                        r_seen.add(tok)
                        rec_obj["reads"].append(tok)
                elif tok not in RPG_KEYWORDS_NON_VAR:
                    usage_by_scope[(sc_name, tok)]["r"] += 1
                    usage_any_scope[tok]["r"] += 1
                    if tok not in r_seen:
                        r_seen.add(tok)
                        rec_obj["reads"].append(tok)
            for tok in w_list:
                if not tok:
                    continue
                if tok.startswith("*IN") and len(tok) == 5 and tok[3:].isdigit():
                    iu = ind_usage[tok]
                    iu["w"] += 1
                    if iu["first_idx"] < 0:
                        iu["first_idx"] = rec_obj["idx"]
                        iu["first_seq"] = rec_obj["seq"]
                    if tok not in w_seen:
                        w_seen.add(tok)
                        rec_obj["writes"].append(tok)
                elif tok not in RPG_KEYWORDS_NON_VAR:
                    usage_by_scope[(sc_name, tok)]["w"] += 1
                    usage_any_scope[tok]["w"] += 1
                    if tok not in w_seen:
                        w_seen.add(tok)
                        rec_obj["writes"].append(tok)

        def _record_io_op(target_nm, op_name, rec_obj):
            if not target_nm or target_nm.startswith("*"):
                return
            tn = target_nm.strip().upper()
            io_target_tokens.add(tn)
            crud_cat = ""
            if op_name in IO_READ_OPS:
                crud_cat = "READ"
            if op_name in IO_WRITE_OPS:
                crud_cat = "WRITE" if not crud_cat else "READ/WRITE"
            if op_name in IO_UPDATE_OPS:
                crud_cat = "UPDATE"
            if op_name in IO_DELETE_OPS:
                crud_cat = "DELETE"
            if crud_cat:
                for c in crud_cat.split("/"):
                    rpg_io_ops[tn]["ops"].add(c)
                rpg_io_ops[tn]["refs"].append({
                    "idx": rec_obj["idx"], "seq": rec_obj["seq"],
                    "routine": rec_obj["routine_label"], "op": op_name,
                })

        # Buffer untuk menggabungkan statement EXEC SQL multi-baris agar parsing tabel & :hostvar akurat
        sql_buf_recs = []
        sql_buf_text = []

        def _flush_sql_buf():
            if not sql_buf_recs:
                return
            full_sql = " ".join(sql_buf_text).upper()
            full_sql_nostr = _strip_rpg_string_literals(full_sql)
            first_rec = sql_buf_recs[0]
            sc_sql = rec_proc_scope.get(first_rec["idx"], "")

            # Host variables :VAR / :DS.SUB.FLD (bedakan INTO / SET / GET DIAGNOSTICS sebagai write, lainnya read)
            into_vars = set()
            hv_pat = rf":({IBMI_IDENT}(?:\.{IBMI_IDENT})*)"
            for m_into in re.finditer(
                rf"{IBMI_B_L}INTO\s+((?:{hv_pat}(?:\s*:\s*{IBMI_IDENT})?(?:\s*,\s*)?)+)",
                full_sql_nostr,
            ):
                for m_hv in re.finditer(hv_pat, m_into.group(1)):
                    full_hv = m_hv.group(1)
                    into_vars.add(full_hv)
                    for part_hv in full_hv.split("."):
                        into_vars.add(part_hv)
            for m_set in re.finditer(rf"{IBMI_B_L}SET\s+{hv_pat}\s*=", full_sql_nostr):
                full_hv = m_set.group(1)
                into_vars.add(full_hv)
                for part_hv in full_hv.split("."):
                    into_vars.add(part_hv)
            for m_gd in re.finditer(rf"{IBMI_B_L}GET\s+(?:CURRENT\s+)?DIAGNOSTICS\s+{hv_pat}\s*=", full_sql_nostr):
                full_hv = m_gd.group(1)
                into_vars.add(full_hv)
                for part_hv in full_hv.split("."):
                    into_vars.add(part_hv)

            for r_obj, line_sql in zip(sql_buf_recs, sql_buf_text):
                lu = _strip_rpg_string_literals(line_sql.upper())
                r_vs, w_vs = [], []
                for m_hv in re.finditer(hv_pat, lu):
                    full_hv = m_hv.group(1)
                    parts_hv = full_hv.split(".")
                    is_write_hv = full_hv in into_vars or (len(parts_hv) == 1 and parts_hv[0] in into_vars)
                    if is_write_hv:
                        if len(parts_hv) > 1:
                            w_vs.append(full_hv)
                        for p_hv in parts_hv:
                            w_vs.append(p_hv)
                    else:
                        if len(parts_hv) > 1:
                            r_vs.append(full_hv)
                        for p_hv in parts_hv:
                            r_vs.append(p_hv)
                _record_rw(r_obj, sc_sql, r_vs, w_vs)

            # Deteksi EXEC SQL CALL storedProc(...)
            m_sql_call = re.match(rf"^(?:EXEC\s+SQL\s+)?CALL\s+(?:{IBMI_IDENT}[/.])?({IBMI_IDENT}){IBMI_B_R}", full_sql_nostr.strip())
            if m_sql_call:
                sp_nm = m_sql_call.group(1)
                if is_valid_ibmi_sysname(sp_nm):
                    ext_calls_map[sp_nm].append({
                        "idx": first_rec["idx"], "seq": first_rec["seq"],
                        "routine": first_rec["routine_label"], "op": "SQL CALL",
                    })
                    if sp_nm not in first_rec["calls_ext"]:
                        first_rec["calls_ext"].append(sp_nm)

            # Deteksi tabel SQL untuk CRUD Matrix
            sql_no_str = full_sql_nostr
            # INSERT INTO tbl
            for m_ins in re.finditer(rf"\bINSERT\s+INTO\s+(?:{IBMI_IDENT}[/.])?({IBMI_IDENT}){IBMI_B_R}", sql_no_str):
                tbl = m_ins.group(1)
                if tbl not in ("SELECT", "VALUES"):
                    sql_table_ops[tbl]["ops"].add("WRITE")
                    sql_table_ops[tbl]["refs"].append({
                        "idx": first_rec["idx"], "seq": first_rec["seq"],
                        "routine": first_rec["routine_label"], "op": "SQL INSERT",
                    })
            # MERGE INTO tbl
            for m_mrg in re.finditer(rf"\bMERGE\s+INTO\s+(?:{IBMI_IDENT}[/.])?({IBMI_IDENT}){IBMI_B_R}", sql_no_str):
                tbl = m_mrg.group(1)
                sql_table_ops[tbl]["ops"].update(("WRITE", "UPDATE"))
                sql_table_ops[tbl]["refs"].append({
                    "idx": first_rec["idx"], "seq": first_rec["seq"],
                    "routine": first_rec["routine_label"], "op": "SQL MERGE",
                })
            # UPDATE tbl SET (hindari 'FOR UPDATE OF col' / 'FOR UPDATE WITH NC')
            for m_upd in re.finditer(rf"\bUPDATE\s+(?:{IBMI_IDENT}[/.])?({IBMI_IDENT})\s+(?:SET\b|AS\b|[A-Z#@$])", sql_no_str):
                tbl = m_upd.group(1)
                if tbl not in ("SET", "WHERE", "OF", "WITH", "READ", "ONLY"):
                    sql_table_ops[tbl]["ops"].add("UPDATE")
                    sql_table_ops[tbl]["refs"].append({
                        "idx": first_rec["idx"], "seq": first_rec["seq"],
                        "routine": first_rec["routine_label"], "op": "SQL UPDATE",
                    })
            # DELETE FROM tbl
            for m_del in re.finditer(rf"\bDELETE\s+FROM\s+(?:{IBMI_IDENT}[/.])?({IBMI_IDENT}){IBMI_B_R}", sql_no_str):
                tbl = m_del.group(1)
                sql_table_ops[tbl]["ops"].add("DELETE")
                sql_table_ops[tbl]["refs"].append({
                    "idx": first_rec["idx"], "seq": first_rec["seq"],
                    "routine": first_rec["routine_label"], "op": "SQL DELETE",
                })
            # SELECT ... FROM tbl1, tbl2 / JOIN tbl3
            if re.search(r"\bSELECT\b", sql_no_str):
                for tbl in _extract_sql_from_tables(sql_no_str):
                    sql_table_ops[tbl]["ops"].add("READ")
                    sql_table_ops[tbl]["refs"].append({
                        "idx": first_rec["idx"], "seq": first_rec["seq"],
                        "routine": first_rec["routine_label"], "op": "SQL SELECT",
                    })

            sql_buf_recs.clear()
            sql_buf_text.clear()

        ext_lib_map = {}

        def _record_pr_ext_call(cp_nm, rec_obj, op_label="CALLP"):
            tgt_raw = pr_extpgm_map[cp_nm]
            is_var_ep = bool(pr_extpgm_is_var.get(cp_nm, False))
            if is_var_ep:
                map_k = f"*VAR:{tgt_raw}"
                ext_call_vars[map_k] = tgt_raw
                ext_calls_map[map_k].append({
                    "idx": rec_obj["idx"], "seq": rec_obj["seq"], "routine": rec_obj["routine_label"], "op": f"{op_label} {cp_nm}",
                })
            else:
                if "/" in tgt_raw:
                    e_lb, e_pg = tgt_raw.split("/", 1)
                    e_lb, e_pg = e_lb.strip(), e_pg.strip()
                    if e_lb and e_pg:
                        ext_lib_map[e_pg] = f"{e_lb}/{e_pg}"
                    tgt_ep = e_pg or tgt_raw
                else:
                    tgt_ep = tgt_raw
                ext_calls_map[tgt_ep].append({
                    "idx": rec_obj["idx"], "seq": rec_obj["seq"], "routine": rec_obj["routine_label"], "op": f"{op_label} {cp_nm}",
                })
                for ep_tok in (tgt_ep, cp_nm):
                    if ep_tok and ep_tok not in rec_obj["calls_ext"]:
                        rec_obj["calls_ext"].append(ep_tok)

        free_stmt_recs = []
        free_stmt_parts = []

        def _process_single_free_stmt(st_s, stmt_recs):
            if not st_s or not stmt_recs:
                return
            first_r = stmt_recs[0]
            first_idx = first_r["idx"]
            sc_f = rec_proc_scope.get(first_idx, "")

            # Free DATA-INTO / DATA-GEN / XML-INTO / XML-SAX
            m_data = re.match(rf"^(DATA-INTO|DATA-GEN|XML-INTO|XML-SAX)\s*(?:\([^)]*\))?\s+(.*)$", st_s)
            if m_data:
                d_op = m_data.group(1)
                d_rest = m_data.group(2).strip()
                first_r["op"] = d_op
                # Ekstrak %PARSER('YAJLINTO') atau %GEN('YAJLDTAGEN') sebagai external program call
                for m_pg in re.finditer(r"%(?:PARSER|GEN)\s*\(\s*'([^']+)'", d_rest):
                    pg_raw = m_pg.group(1).strip().upper()
                    if "/" in pg_raw:
                        pg_lb, pg_nm = [x.strip() for x in pg_raw.split("/", 1)]
                        if pg_lb and pg_nm:
                            ext_lib_map[pg_nm] = f"{pg_lb}/{pg_nm}"
                    else:
                        pg_nm = pg_raw
                    if pg_nm and is_valid_ibmi_sysname(pg_nm):
                        ext_calls_map[pg_nm].append({
                            "idx": first_idx, "seq": first_r["seq"],
                            "routine": first_r["routine_label"], "op": d_op,
                        })
                        if pg_nm not in first_r["calls_ext"]:
                            first_r["calls_ext"].append(pg_nm)
                # Ekstrak target utama & %DATA(...) / %XML(...)
                tgt_arg, _, _ = _split_first_rpg_arg(d_rest)
                m_src_bif = re.search(r"%(?:DATA|XML)\s*\(\s*([^:)]+)", d_rest)
                src_arg = m_src_bif.group(1).strip() if m_src_bif else ""
                if d_op in ("DATA-INTO", "XML-INTO"):
                    _record_rw(first_r, sc_f, _extract_identifiers(d_rest), _extract_identifiers(tgt_arg))
                elif d_op == "DATA-GEN":
                    _record_rw(first_r, sc_f, _extract_identifiers(tgt_arg) + _extract_identifiers(d_rest), _extract_identifiers(src_arg))
                else:
                    _record_rw(first_r, sc_f, _extract_identifiers(d_rest), [])
                for extra_r in stmt_recs[1:]:
                    _record_rw(extra_r, sc_f, _extract_identifiers(extra_r["free_code_up"]), [])
                return

            # Free IN / OUT (*DTAARA)
            m_da_io = re.match(rf"^(IN|OUT)\s*(?:\([^)]*\))?\s+(.*)$", st_s)
            if m_da_io:
                da_op = m_da_io.group(1)
                da_args = m_da_io.group(2).strip()
                da_toks = _extract_identifiers(da_args)
                if da_toks:
                    da_nm = da_toks[-1]
                    static_dtaaras[da_nm].append({"idx": first_idx, "seq": first_r["seq"], "op": da_op})
                if da_op == "IN":
                    _record_rw(first_r, sc_f, [], da_toks)
                else:
                    _record_rw(first_r, sc_f, da_toks, [])
                return

            # Free I/O ops: CHAIN/READ/READE/SETLL/WRITE/UPDATE/DELETE/EXFMT/OPEN/CLOSE/UNLOCK/FEOD
            m_io = re.match(
                r"^(CHAIN|READE|READPE|READP|READC|READ|SETLL|SETGT|WRITE|UPDATE|DELETE|EXFMT|OPEN|CLOSE|UNLOCK|FEOD)\s*(?:\([A-Z]+\))?\s+(.*)$",
                st_s,
            )
            if m_io:
                io_op = m_io.group(1)
                io_args = m_io.group(2).strip()
                if io_op in ("CHAIN", "SETLL", "SETGT", "READE", "READPE", "DELETE"):
                    arg1, rest1, is_comp = _split_first_rpg_arg(io_args)
                    if not rest1 and arg1.upper().startswith("%KDS") and "(" in io_args:
                        # Tangani '%KDS (ds : n) FILE' dengan spasi sebelum '('
                        m_kds = re.match(r"^(%KDS\s*\([^)]+\))\s*(.*)$", io_args)
                        if m_kds:
                            arg1, rest1, is_comp = m_kds.group(1), m_kds.group(2).strip(), True
                    if rest1:
                        file_tok, ds_tail, _ = _split_first_rpg_arg(rest1)
                        _record_io_op(file_tok, io_op, first_r)
                        if not is_comp and arg1 and not arg1.startswith(("*", "'")):
                            used_klists.add(arg1)
                        w_tail = _extract_identifiers(ds_tail) if (ds_tail and io_op != "DELETE") else []
                        _record_rw(first_r, sc_f, _extract_identifiers(arg1), w_tail)
                    elif arg1:
                        # Contoh: DELETE MYFILE; (tanpa search key) atau READE MYFILE;
                        _record_io_op(arg1, io_op, first_r)
                else:
                    file_tok, ds_tail, _ = _split_first_rpg_arg(io_args)
                    if file_tok:
                        _record_io_op(file_tok, io_op, first_r)
                        if ds_tail:
                            if io_op in ("WRITE", "UPDATE"):
                                _record_rw(first_r, sc_f, _extract_identifiers(ds_tail), [])
                            else:
                                _record_rw(first_r, sc_f, [], _extract_identifiers(ds_tail))
                # Jika statement multi-baris, catat juga reads pada baris lanjutan agar Where-Used tetap akurat
                for extra_r in stmt_recs[1:]:
                    _record_rw(extra_r, sc_f, _extract_identifiers(extra_r["free_code_up"]), [])
                return

            # Free CLEAR / RESET
            m_clr = re.match(rf"^(?:CLEAR|RESET){IBMI_B_R}\s+(.*)$", st_s)
            if m_clr:
                _record_rw(first_r, sc_f, [], _extract_identifiers(m_clr.group(1)))
                for extra_r in stmt_recs[1:]:
                    _record_rw(extra_r, sc_f, [], _extract_identifiers(extra_r["free_code_up"]))
                return

            # Free CALLP
            m_cp = re.match(rf"^CALLP\s*(?:\([A-Z]+\))?\s+({IBMI_IDENT}){IBMI_B_R}(.*)$", st_s)
            if m_cp:
                cp_nm = m_cp.group(1)
                if cp_nm in pr_extpgm_map:
                    _record_pr_ext_call(cp_nm, first_r, "CALLP")
                _record_rw(first_r, sc_f, [cp_nm] + _extract_identifiers(m_cp.group(2)), [])
                for extra_r in stmt_recs[1:]:
                    _record_rw(extra_r, sc_f, _extract_identifiers(extra_r["free_code_up"]), [])
                return

            # Free control statements (IF/ELSEIF/DOW/DOU/WHEN/RETURN)
            if re.match(rf"^(?:IF|ELSEIF|DOW|DOU|WHEN|WHEN-IS|WHEN-IN|RETURN|EXSR|BEGSR|ENDSR|ELSE|ENDIF|ENDDO|ENDFOR|ENDSL|ENDMON|SELECT|OTHER|MONITOR|ON-ERROR|ON-EXCP|ON-EXIT|LEAVE|LEAVESR|ITER){IBMI_B_R}", st_s):
                if pr_extpgm_map:
                    for m_call in re.finditer(rf"({IBMI_IDENT})\s*\(", _strip_rpg_string_literals(st_s)):
                        if m_call.group(1) in pr_extpgm_map:
                            _record_pr_ext_call(m_call.group(1), first_r, "CALLP")
                r_ids = _extract_identifiers(st_s) + [f"*IN{m.group(1)}" for m in RE_IN_IND.finditer(st_s)]
                _record_rw(first_r, sc_f, r_ids, [])
                for extra_r in stmt_recs[1:]:
                    eu = extra_r["free_code_up"]
                    _record_rw(extra_r, sc_f, _extract_identifiers(eu) + [f"*IN{m.group(1)}" for m in RE_IN_IND.finditer(eu)], [])
                return

            # Free FOR / FOR-EACH loop
            m_fe = re.match(rf"^FOR-EACH\s+({IBMI_IDENT})\s+IN\s+(.*)$", st_s)
            if m_fe:
                _record_rw(first_r, sc_f, _extract_identifiers(m_fe.group(2)), [m_fe.group(1)])
                return
            m_for = re.match(rf"^FOR\s+(.*)$", st_s)
            if m_for:
                lhs, _, rhs = _split_assignment_lhs_rhs(m_for.group(1))
                w_lhs, _ = _extract_lhs_write_and_read(lhs)
                _record_rw(first_r, sc_f, _extract_identifiers(m_for.group(1)), w_lhs)
                return

            # Free EVAL / assignment atau implicit CALLP
            st_eval = re.sub(r"^(?:EVAL|EVALR|EVAL-CORR)\s*(?:\([A-Z]+\))?\s+", "", st_s)
            lhs, aop, rhs = _split_assignment_lhs_rhs(st_eval)
            if lhs and aop:
                if pr_extpgm_map:
                    for m_call in re.finditer(rf"({IBMI_IDENT})\s*\(", _strip_rpg_string_literals(rhs)):
                        if m_call.group(1) in pr_extpgm_map:
                            _record_pr_ext_call(m_call.group(1), first_r, "CALLP")
                w_lhs, r_lhs = _extract_lhs_write_and_read(lhs)
                if aop in ("+=", "-=", "*=", "/="):
                    r_lhs.extend(w_lhs)
                r_rhs = _extract_identifiers(rhs) + [f"*IN{m.group(1)}" for m in RE_IN_IND.finditer(rhs)]
                _record_rw(first_r, sc_f, r_lhs + r_rhs, w_lhs)
                for extra_r in stmt_recs[1:]:
                    eu = extra_r["free_code_up"]
                    _record_rw(extra_r, sc_f, _extract_identifiers(eu) + [f"*IN{m.group(1)}" for m in RE_IN_IND.finditer(eu)], [])
            else:
                # Implicit procedure/program call seperti $ALPreusable(a : b);
                m_ic = re.match(rf"^({IBMI_IDENT})\s*\(", st_eval)
                if m_ic:
                    cp_nm = m_ic.group(1)
                    if cp_nm in pr_extpgm_map:
                        _record_pr_ext_call(cp_nm, first_r, "CALLP")
                r_ids = _extract_identifiers(st_eval) + [f"*IN{m.group(1)}" for m in RE_IN_IND.finditer(st_eval)]
                _record_rw(first_r, sc_f, r_ids, [])
                for extra_r in stmt_recs[1:]:
                    eu = extra_r["free_code_up"]
                    _record_rw(extra_r, sc_f, _extract_identifiers(eu) + [f"*IN{m.group(1)}" for m in RE_IN_IND.finditer(eu)], [])

        def _flush_free_stmt_buf():
            if not free_stmt_parts:
                return
            combined = " ".join(free_stmt_parts).strip()
            recs_copy = list(free_stmt_recs)
            free_stmt_parts.clear()
            free_stmt_recs.clear()
            _process_single_free_stmt(combined, recs_copy)

        in_free_sql = False
        last_fixed_ext_op = ""
        for rec in active_recs:
            idx = rec["idx"]
            sc = rec_proc_scope.get(idx, "")

            # Kumpulkan referensi dari F/D/I/O-spec tidak dianggap executable R/W, kecuali keyword refs
            if rec["is_decl_line"] or rec["spec"] in ("H", "F", "D", "I", "O", "E", "L", "P"):
                _flush_sql_buf()
                _flush_free_stmt_buf()
                in_free_sql = False
                last_fixed_ext_op = ""
                continue

            # Fixed C-spec (dengan dukungan baris lanjutan multi-baris untuk EVAL/IF/DOW/CALLP/WHEN/RETURN)
            if not rec["is_free"] and rec["spec"] == "C" and rec["c_parsed"]:
                _flush_free_stmt_buf()
                cp = rec["c_parsed"]
                op = cp["op"]
                f1, f2, res, ext_f2 = cp["f1"], cp["f2"], cp["res"], cp["ext_f2"]

                # Jika baris lanjutan (OpCode & Factor 1 kosong, ada ekspresi di Extended Factor 2)
                if not op and not f1 and ext_f2 and last_fixed_ext_op:
                    for m_addr in re.finditer(rf"%ADDR\s*\(\s*({IBMI_IDENT}){IBMI_B_R}", ext_f2):
                        addr_protected.add(m_addr.group(1))
                    for m_fbif in re.finditer(rf"%(?:EOF|FOUND|EQUAL|OPEN)\s*\(\s*({IBMI_IDENT})\s*\)", ext_f2):
                        io_target_tokens.add(m_fbif.group(1))
                    r_cont = _extract_identifiers(ext_f2) + [f"*IN{m.group(1)}" for m in RE_IN_IND.finditer(ext_f2)]
                    _record_rw(rec, sc, r_cont, [])
                    continue
                if op in ("EVAL", "EVALR", "EVAL-CORR", "IF", "ELSEIF", "DOW", "DOU", "WHEN", "FOR", "CALLP", "RETURN"):
                    last_fixed_ext_op = op
                else:
                    last_fixed_ext_op = ""

                if op in ("SQL_OPEN", "SQL_CONT", "SQL_CLOSE"):
                    if op == "SQL_OPEN":
                        _flush_sql_buf()
                    sql_buf_recs.append(rec)
                    sql_buf_text.append(ext_f2)
                    if op == "SQL_CLOSE":
                        _flush_sql_buf()
                    continue
                else:
                    _flush_sql_buf()

                # Indikator kondisi (kolom 9-11/17) -> READ; indikator hasil (kolom 71-76/54-59) -> WRITE
                cond_inds = list(cp["cond_inds"])
                res_inds = list(cp["res_inds"])

                # Cek %ADDR(VAR) untuk proteksi Write-Only
                for m_addr in re.finditer(rf"%ADDR\s*\(\s*({IBMI_IDENT}){IBMI_B_R}", ext_f2):
                    addr_protected.add(m_addr.group(1))

                # Cek BIF File (%EOF(F), %FOUND(F), %EQUAL(F), %OPEN(F))
                for m_fbif in re.finditer(rf"%(?:EOF|FOUND|EQUAL|OPEN)\s*\(\s*({IBMI_IDENT})\s*\)", ext_f2):
                    io_target_tokens.add(m_fbif.group(1))

                if op in ("KLIST", "PLIST", "TAG", "BEGSR", "ENDSR"):
                    if cond_inds:
                        _record_rw(rec, sc, cond_inds, [])
                    continue
                if op == "KFLD":
                    _record_rw(rec, sc, cond_inds + _extract_identifiers(res), res_inds)
                    continue
                if op == "PARM":
                    toks = _extract_identifiers(f1) + _extract_identifiers(f2) + _extract_identifiers(res)
                    for t in toks:
                        parm_protected.add(t)
                    _record_rw(rec, sc, cond_inds + toks, res_inds + toks)
                    continue
                if op == "SETON" or op == "SETOF":
                    _record_rw(rec, sc, cond_inds, res_inds)
                    continue
                if op == "GOTO":
                    if f2:
                        used_tags.add(f2)
                    _record_rw(rec, sc, cond_inds, res_inds)
                    continue
                if op in FIXED_CAB_OPS:
                    if res:
                        used_tags.add(res)
                    _record_rw(rec, sc, cond_inds + _extract_identifiers(f1) + _extract_identifiers(f2), res_inds)
                    continue
                if op in ("CALL", "CALLB"):
                    if f2:
                        is_lit_call = (f2.startswith("'") and f2.endswith("'"))
                        pgm = f2.strip("'\"").strip() if is_lit_call else f2.strip()
                        map_k = pgm if is_lit_call else f"*VAR:{pgm}"
                        if not is_lit_call:
                            ext_call_vars[map_k] = pgm
                        ext_calls_map[map_k].append({
                            "idx": idx, "seq": rec["seq"], "routine": rec["routine_label"], "op": op,
                        })
                        if is_lit_call and is_valid_ibmi_sysname(pgm) and pgm not in rec["calls_ext"]:
                            rec["calls_ext"].append(pgm)
                        if not is_lit_call:
                            _record_rw(rec, sc, _extract_identifiers(f2), [])
                    if res:
                        used_plists.add(res)
                    _record_rw(rec, sc, cond_inds, res_inds)
                    continue
                if op in ("IN", "OUT"):
                    da_nm = res or f2
                    if da_nm and not da_nm.startswith("*"):
                        static_dtaaras[da_nm].append({"idx": idx, "seq": rec["seq"], "op": op})
                    if op == "IN":
                        _record_rw(rec, sc, cond_inds, res_inds + _extract_identifiers(da_nm))
                    else:
                        _record_rw(rec, sc, cond_inds + _extract_identifiers(da_nm), res_inds)
                    continue
                if op == "CALLP":
                    m_cp = re.match(rf"^({IBMI_IDENT}){IBMI_B_R}", ext_f2)
                    if m_cp:
                        cp_nm = m_cp.group(1)
                        _record_rw(rec, sc, [cp_nm], [])
                        if cp_nm in pr_extpgm_map:
                            _record_pr_ext_call(cp_nm, rec, "CALLP")
                    r_ids = _extract_identifiers(ext_f2)
                    in_ids = [f"*IN{m.group(1)}" for m in RE_IN_IND.finditer(ext_f2)]
                    _record_rw(rec, sc, cond_inds + r_ids + in_ids, res_inds)
                    continue
                if op in ALL_IO_OPS:
                    if f2:
                        _record_io_op(f2, op, rec)
                    r_list = list(cond_inds)
                    w_list = list(res_inds)
                    if f1:
                        used_klists.add(f1)
                        r_list.extend(_extract_identifiers(f1))
                    if res:
                        if op in ("WRITE", "UPDATE"):
                            r_list.extend(_extract_identifiers(res))
                        else:
                            w_list.extend(_extract_identifiers(res))
                    _record_rw(rec, sc, r_list, w_list)
                    continue
                if op in ("EVAL", "EVALR", "EVAL-CORR"):
                    lhs, aop, rhs = _split_assignment_lhs_rhs(ext_f2)
                    w_lhs, r_lhs = _extract_lhs_write_and_read(lhs)
                    if aop in ("+=", "-=", "*=", "/="):
                        r_lhs.extend(w_lhs)
                    r_rhs = _extract_identifiers(rhs) + [f"*IN{m.group(1)}" for m in RE_IN_IND.finditer(rhs)]
                    _record_rw(rec, sc, cond_inds + r_lhs + r_rhs, res_inds + w_lhs)
                    continue
                if op in ("IF", "ELSEIF", "DOW", "DOU", "WHEN", "FOR", "RETURN"):
                    r_ids = _extract_identifiers(ext_f2) + [f"*IN{m.group(1)}" for m in RE_IN_IND.finditer(ext_f2)]
                    if op == "FOR":
                        lhs, _, rhs = _split_assignment_lhs_rhs(ext_f2)
                        w_lhs, _ = _extract_lhs_write_and_read(lhs)
                        _record_rw(rec, sc, cond_inds + r_ids, res_inds + w_lhs)
                    else:
                        _record_rw(rec, sc, cond_inds + r_ids, res_inds)
                    continue
                if op in ("MOVE", "MOVEL", "MOVEA", "Z-ADD", "Z-SUB", "TIME", "XLATE", "SUBST", "CAT", "SCAN", "CHECK", "CHECKR", "EXTRCT"):
                    r_ids = _extract_identifiers(f1) + _extract_identifiers(f2)
                    w_ids = _extract_identifiers(res)
                    for m_in in RE_IN_IND.finditer(f"{f1} {f2}"):
                        r_ids.append(f"*IN{m_in.group(1)}")
                    for m_in in RE_IN_IND.finditer(res):
                        w_ids.append(f"*IN{m_in.group(1)}")
                    _record_rw(rec, sc, cond_inds + r_ids, res_inds + w_ids)
                    continue
                if op in ("ADD", "SUB", "MULT", "DIV", "MVR"):
                    r_ids = _extract_identifiers(f1) + _extract_identifiers(f2)
                    w_ids = _extract_identifiers(res)
                    if not f1 and w_ids:
                        r_ids.extend(w_ids)  # ADD 1 CNT membaca & menulis CNT
                    _record_rw(rec, sc, cond_inds + r_ids, res_inds + w_ids)
                    continue
                if op in ("CLEAR", "RESET"):
                    w_ids = _extract_identifiers(res) + _extract_identifiers(f2)
                    _record_rw(rec, sc, cond_inds, res_inds + w_ids)
                    continue
                if op == "DSPLY":
                    _record_rw(rec, sc, cond_inds + _extract_identifiers(f1) + _extract_identifiers(f2), res_inds + _extract_identifiers(res))
                    continue

                # Default C-spec lainnya (IFEQ, DOWEQ, COMP, LOOKUP, TEST, continuation, dll)
                all_ids = _extract_identifiers(f"{f1} {ext_f2}")
                all_in = [f"*IN{m.group(1)}" for m in RE_IN_IND.finditer(f"{f1} {ext_f2}")]
                _record_rw(rec, sc, cond_inds + all_ids + all_in, res_inds)
                continue

            # Free-Format executable statement
            if rec["is_free"]:
                cu = rec["free_code_up"]
                if in_free_sql or re.match(r"^EXEC\s+SQL\b", cu):
                    _flush_free_stmt_buf()
                    if re.match(r"^EXEC\s+SQL\b", cu):
                        _flush_sql_buf()
                        in_free_sql = True
                    sql_buf_recs.append(rec)
                    sql_buf_text.append(cu)
                    if ";" in _strip_rpg_string_literals(cu):
                        _flush_sql_buf()
                        in_free_sql = False
                    continue

                _flush_sql_buf()

                for m_addr in re.finditer(rf"%ADDR\s*\(\s*({IBMI_IDENT}){IBMI_B_R}", cu):
                    addr_protected.add(m_addr.group(1))
                for m_fbif in re.finditer(rf"%(?:EOF|FOUND|EQUAL|OPEN)\s*\(\s*({IBMI_IDENT})\s*\)", cu):
                    io_target_tokens.add(m_fbif.group(1))

                for st_text, has_semi in _split_free_statements(cu):
                    st_s = st_text.strip()
                    if not st_s:
                        if has_semi:
                            _flush_free_stmt_buf()
                        continue
                    free_stmt_parts.append(st_s)
                    if not free_stmt_recs or free_stmt_recs[-1]["idx"] != rec["idx"]:
                        free_stmt_recs.append(rec)
                    if has_semi:
                        _flush_free_stmt_buf()

        _flush_sql_buf()
        _flush_free_stmt_buf()

        # Masukkan keyword refs & I/O-spec refs sebagai pemakaian READ agar tidak false-positive unused
        for sc_k, toks in decl_keyword_refs.items():
            for t in toks:
                usage_by_scope[(sc_k, t)]["r"] += 1
                usage_any_scope[t]["r"] += 1
        for t in ispec_refs:
            usage_by_scope[("", t)]["r"] += 1
            usage_any_scope[t]["r"] += 1

        # 4. Evaluasi Tingkat 2 (Dimmed + Warning) & Tingkat 3 (Warning Saja)
        self.outline_soft_unused = []
        self.outline_warnings = []

        def _mark_soft_unused(indices, kind, reason, name, seq):
            for li in indices:
                if not self.records[li]["delete_reason"] and not self.records[li]["soft_unused_reason"]:
                    self.records[li]["soft_unused_reason"] = reason
                    self.records[li]["soft_unused_kind"] = kind
            self.outline_soft_unused.append({
                "name": name,
                "kind": kind,
                "reason": reason,
                "idx": indices[0],
                "seq": seq,
                "line_count": len(indices),
            })

        def _mark_warning(idx_target, kind, reason, name, seq):
            if not self.records[idx_target]["delete_reason"] and not self.records[idx_target]["warning_reason"]:
                self.records[idx_target]["warning_reason"] = reason
                self.records[idx_target]["warning_kind"] = kind
            self.outline_warnings.append({
                "name": name,
                "kind": kind,
                "reason": reason,
                "idx": idx_target,
                "seq": seq,
            })

        # 4A. Evaluasi Files (PF/LF/DSPF/PRTF) — Strategi 3 Lapis (DSPPGMREF -> Cross-Lib SYSTABLES/DSPFD -> Pola Format)
        pgmref_files = self.pgmref.get("files") or {}
        declared_file_names = {f["name"] for f in file_decls}
        format_to_file = {}
        file_meta_summary = {}

        # Pre-seed peta format dari DSPPGMREF & RENAME untuk seluruh file agar Matriks CRUD langsung tergabung rapi
        for fd in file_decls:
            fn = fd["name"]
            for rn in fd.get("renames", []):
                format_to_file[rn] = fn
            lookup_key = fd.get("extfile_obj") or fn
            pr_info = pgmref_files.get(fn) or pgmref_files.get(lookup_key)
            if pr_info:
                for rf in pr_info.get("formats", []):
                    format_to_file[rf] = fn

        for fd in file_decls:
            fn = fd["name"]
            renames = fd.get("renames", [])
            is_cycle = fd.get("is_cycle", False)
            lookup_obj = fd.get("extfile_obj") or fn
            lookup_lib = fd.get("extfile_lib") or ""
            pr_info = pgmref_files.get(fn) or pgmref_files.get(lookup_obj) or {}
            pr_formats = list(pr_info.get("formats") or [])

            # Lapis 1: Static check + DSPPGMREF WHRFNM (0 query tambahan per file!)
            used_l1 = False
            used_via = ""
            if is_cycle:
                used_l1 = True
                used_via = "RPG CYCLE"
            elif fn in ospec_file_refs:
                used_l1 = True
                used_via = "O-SPEC"
            elif fn in io_target_tokens:
                used_l1 = True
                used_via = fn
            elif fn in decl_keyword_refs[""]:
                used_l1 = True
                used_via = "KEYWORD REF"
            else:
                for rn in renames:
                    if rn in io_target_tokens or rn in usage_any_scope:
                        used_l1 = True
                        used_via = f"RENAME {rn}"
                        break
                if not used_l1:
                    for rf in pr_formats:
                        if rf in io_target_tokens or rf in usage_any_scope:
                            used_l1 = True
                            used_via = f"DSPPGMREF FORMAT {rf}"
                            break

            if used_l1:
                # Jika masih ada target I/O yang belum terpetakan ke file mana pun, cek format file ini (hanya jika belum dapat dari DSPPGMREF)
                unresolved_io = [t for t in rpg_io_ops.keys() if t not in declared_file_names and t not in format_to_file]
                fmts_l1 = list(dict.fromkeys(renames + pr_formats))
                if unresolved_io and not pr_formats and self.conn is not None and not fd.get("extfile_dynamic"):
                    meta_l1 = lookup_file_metadata_ram(
                        self.conn, lookup_obj, self.scope_libs, self.ram_cache,
                        explicit_lib=lookup_lib, job_libl=self.job_libl,
                        pgmref_files=pgmref_files, need_fields=False,
                    )
                    for rf in meta_l1.get("formats", []):
                        format_to_file[rf] = fn
                        if rf not in fmts_l1:
                            fmts_l1.append(rf)
                file_meta_summary[fn] = {"status": "AKTIF", "via": used_via, "formats": fmts_l1}
                continue

            # Lapis 2: Lazy Lookup ke AS/400 (DSPPGMREF + SYSTABLES lintas library + DSPFD *RCDFMT + SYSCOLUMNS/DSPFFD)
            if fd.get("extfile_dynamic"):
                _mark_warning(
                    fd["start_idx"], "UNVERIFIED_FILE",
                    f"UNVERIFIED FILE (EXTFILE DINAMIS — NAMA FILE DITENTUKAN SAAT RUNTIME): {fn}", fn, fd["seq"]
                )
                file_meta_summary[fn] = {"status": "UNVERIFIED", "via": "EXTFILE DINAMIS", "formats": []}
                continue

            meta = lookup_file_metadata_ram(
                self.conn, lookup_obj, self.scope_libs, self.ram_cache,
                explicit_lib=lookup_lib, job_libl=self.job_libl,
                pgmref_files=pgmref_files, need_fields=True,
            )

            fmts = list(dict.fromkeys(pr_formats + meta.get("formats", [])))
            matched_fmt = ""
            for rf in fmts:
                format_to_file[rf] = fn
                if rf in io_target_tokens or rf in usage_any_scope:
                    matched_fmt = rf
                    break

            if matched_fmt:
                file_meta_summary[fn] = {"status": "AKTIF", "via": f"FORMAT {matched_fmt}", "formats": fmts}
                continue

            # Lapis 3A: Jika objek tidak ketemu di AS/400 (mis. workfile QTEMP / source belum compile / offline),
            # cocokkan pola nama Record Format baku RPG terhadap target I/O yang belum terpetakan.
            if not meta["found"]:
                unresolved_io_set = {t for t in io_target_tokens if t not in declared_file_names and t not in format_to_file}
                pat_fmt = _match_record_format_pattern(fn, unresolved_io_set) or _match_record_format_pattern(lookup_obj, unresolved_io_set)
                if pat_fmt:
                    format_to_file[pat_fmt] = fn
                    file_meta_summary[fn] = {"status": "AKTIF", "via": f"POLA FORMAT {pat_fmt}", "formats": [pat_fmt]}
                    continue

                note_detail = meta.get("note") or "Objek tidak ditemukan di library scope"
                _mark_warning(
                    fd["start_idx"], "UNVERIFIED_FILE",
                    f"UNVERIFIED FILE (CEK MANUAL — {note_detail}): {fn}", fn, fd["seq"]
                )
                file_meta_summary[fn] = {"status": "UNVERIFIED", "via": note_detail, "formats": []}
                continue

            # Lapis 3B: Proteksi Field-Only PF (perhitungkan PREFIX termasuk PREFIX('DS.':n))
            pfx = fd.get("prefix", "")
            pfx_len = fd.get("prefix_len", 0)
            used_fields = []
            for raw_col in meta["fields"]:
                eff_col = _apply_rpg_prefix(raw_col, pfx, pfx_len)
                # Jika PREFIX memakai titik ('DS.':2), cek baik nama qualified maupun nama field setelah titik
                cands = [eff_col]
                if "." in eff_col:
                    cands.append(eff_col.split(".")[-1])
                for c_fld in cands:
                    if c_fld in usage_any_scope or c_fld in protected_vars:
                        if eff_col not in used_fields:
                            used_fields.append(eff_col)
                        break
                if len(used_fields) >= 3:
                    break

            if used_fields:
                sample_str = ", ".join(used_fields[:3])
                _mark_warning(
                    fd["start_idx"], "FIELD_ONLY_FILE",
                    f"FIELD-ONLY FILE (NO I/O · FIELD DIPAKAI: {sample_str}): {fn}", fn, fd["seq"]
                )
                file_meta_summary[fn] = {"status": "FIELD-ONLY", "via": sample_str, "formats": fmts}
                continue

            # Jika DSPPGMREF punya format tetapi daftar field tidak bisa diambil (objek file di library terproteksi/QTEMP) -> cek manual
            if not meta["fields"] and not meta["lib"]:
                _mark_warning(
                    fd["start_idx"], "UNVERIFIED_FILE",
                    f"UNVERIFIED FILE (0 I/O · KOLOM TIDAK TERBACA UNTUK CEK FIELD-ONLY): {fn}", fn, fd["seq"]
                )
                file_meta_summary[fn] = {"status": "UNVERIFIED", "via": "KOLOM TIDAK TERBACA", "formats": fmts}
                continue

            # Terverifikasi 100% 0 I/O & 0 field dipakai -> Tingkat 2 (Redup + Warning)
            if fn in sql_table_ops or lookup_obj in sql_table_ops:
                reason = f"UNUSED FILE (SQL ONLY / NO RPG I/O): {fn}"
            else:
                reason = f"UNUSED FILE (0 I/O · 0 FIELD): {fn}"
            _mark_soft_unused(fd["indices"], "UNUSED_FILE", reason, fn, fd["seq"])
            file_meta_summary[fn] = {"status": "UNUSED", "via": "0 I/O", "formats": fmts}

        # 4B. Evaluasi Variables, Constants, Data Structures, Prototypes
        for vd in var_decls:
            nm = vd["name"]
            sc = vd["scope"]
            kind = vd["kind"]
            if vd["protected_unused"] or nm in self.copybook_tokens:
                continue

            u_sc = usage_by_scope[(sc, nm)] if sc else usage_any_scope[nm]
            total_hits = u_sc["r"] + u_sc["w"]

            if kind == "DS":
                # DS dianggap unused HANYA jika nama DS DAN seluruh subfield-nya tidak pernah dipakai
                sf_used = False
                for sf in vd["subfields"]:
                    su = usage_by_scope[(sc, sf)] if sc else usage_any_scope[sf]
                    if (su["r"] + su["w"]) > 0 or sf in self.copybook_tokens:
                        sf_used = True
                        break
                if total_hits == 0 and not sf_used and nm not in protected_vars:
                    _mark_soft_unused(vd["indices"], "UNUSED_DS", f"UNUSED DS: {nm}", nm, vd["seq"])
            elif kind == "PR":
                if total_hits == 0:
                    _mark_soft_unused(vd["indices"], "UNUSED_PR", f"UNUSED PROTOTYPE: {nm}", nm, vd["seq"])
            elif kind == "CONST":
                if total_hits == 0 and nm not in protected_vars:
                    _mark_soft_unused(vd["indices"], "UNUSED_CONST", f"UNUSED CONSTANT: {nm}", nm, vd["seq"])
            else:  # VAR (scalar S / DCL-S)
                if total_hits == 0 and nm not in protected_vars:
                    lbl = f"{sc}.{nm}" if sc else nm
                    _mark_soft_unused(vd["indices"], "UNUSED_VAR", f"UNUSED VARIABLE: {lbl}", lbl, vd["seq"])
                elif (
                    u_sc["w"] > 0
                    and u_sc["r"] == 0
                    and not vd["protected_write_only"]
                    and nm not in protected_vars
                    and nm not in addr_protected
                    and nm not in parm_protected
                ):
                    lbl = f"{sc}.{nm}" if sc else nm
                    _mark_warning(
                        vd["start_idx"], "WRITE_ONLY_VAR",
                        f"WRITE-ONLY VARIABLE (DIISI {u_sc['w']}x, TIDAK PERNAH DIBACA): {lbl}", lbl, vd["seq"]
                    )

        # 4C. Evaluasi Unused KLIST, Unused PLIST (non-*ENTRY), Orphaned TAG
        for kl in klist_decls:
            if kl["name"] not in used_klists and kl["name"] not in self.copybook_tokens:
                _mark_soft_unused(kl["indices"], "UNUSED_KLIST", f"UNUSED KLIST: {kl['name']}", kl["name"], kl["seq"])

        for pl in plist_decls:
            if pl["name"] not in used_plists and pl["name"] not in self.copybook_tokens:
                _mark_soft_unused(pl["indices"], "UNUSED_PLIST", f"UNUSED PLIST: {pl['name']}", pl["name"], pl["seq"])

        for tg in tag_decls:
            if tg["name"] not in used_tags and tg["name"] not in self.copybook_tokens:
                _mark_soft_unused([tg["idx"]], "ORPHANED_TAG", f"ORPHANED TAG: {tg['name']}", tg["name"], tg["seq"])

        # 4D. Evaluasi Write-Only Indicators (*IN01-*IN99) -> Tingkat 3 Warning
        #     (Skip jika terdapat WORKSTN/PRINTER tanpa INDDS karena indikator dibaca DDS)
        has_dspf_prtf_no_indds = any(
            fd.get("device") in ("WORKSTN", "PRINTER") and not fd.get("indds")
            for fd in file_decls
        )
        if not has_dspf_prtf_no_indds:
            for ind_nm, iu in sorted(ind_usage.items()):
                if iu["w"] > 0 and iu["r"] == 0 and iu["first_idx"] >= 0:
                    _mark_warning(
                        iu["first_idx"], "WRITE_ONLY_IND",
                        f"WRITE-ONLY INDICATOR (DISET {iu['w']}x, TIDAK PERNAH DICEK): {ind_nm}",
                        ind_nm, iu["first_seq"]
                    )

        # 5. Bangun Matriks Dampak (CRUD Matrix & External Program CALLs)
        crud_merged = {}

        for target, data in rpg_io_ops.items():
            resolved_file = format_to_file.get(target, target)
            entry = crud_merged.setdefault(resolved_file, {
                "name": resolved_file,
                "formats": set(),
                "sources": set(),
                "ops": set(),
                "refs": [],
            })
            if resolved_file != target:
                entry["formats"].add(target)
            entry["sources"].add("RPG I/O")
            entry["ops"].update(data["ops"])
            entry["refs"].extend(data["refs"])

        for tbl, data in sql_table_ops.items():
            entry = crud_merged.setdefault(tbl, {
                "name": tbl,
                "formats": set(),
                "sources": set(),
                "ops": set(),
                "refs": [],
            })
            entry["sources"].add("EXEC SQL")
            entry["ops"].update(data["ops"])
            entry["refs"].extend(data["refs"])

        self._full_impact_crud = []
        self.impact_crud = []
        for nm in sorted(crud_merged.keys()):
            e = crud_merged[nm]
            refs_sorted = sorted(e["refs"], key=lambda x: x["idx"])
            item_full = {
                "name": nm,
                "formats": sorted(e["formats"]),
                "sources": sorted(e["sources"]),
                "ops": [op for op in ("READ", "WRITE", "UPDATE", "DELETE") if op in e["ops"]],
                "count": len(refs_sorted),
                "refs": refs_sorted,
            }
            self._full_impact_crud.append(item_full)
            self.impact_crud.append(dict(item_full, refs=refs_sorted[:100]))

        # Cross-check External *PGM dari DSPPGMREF (menangkap CALL di dalam /COPY atau bound call)
        pgmref_pgms = self.pgmref.get("programs") or []
        pgmref_pgm_libs = {p["name"]: p.get("lib", "*LIBL") for p in pgmref_pgms}
        for pp in pgmref_pgms:
            pnm = pp["name"]
            if pnm not in ext_calls_map:
                ext_calls_map[pnm].append({
                    "idx": -1, "seq": "DSPPGMREF", "routine": f"LIB: {pp.get('lib', '*LIBL')}", "op": "OBJ REF",
                })

        self.extpgm_proto_map = {k: v for k, v in pr_extpgm_map.items() if not pr_extpgm_is_var.get(k, False)}
        self.impact_var_traces = []
        var_trace_summary_by_var = defaultdict(list)
        if ext_call_vars:
            src_fn_hint = self.src_id.split("(")[0].split("/")[-1] if self.src_id else "QRPGLESRC"
            from ..relasi import _parse_source_for_dynamic_calls_rel
            parsed_vt = _parse_source_for_dynamic_calls_rel(self.raw_lines, src_fn_hint)
            s_lib_lbl, s_pgm_lbl = self.src_label.split("/", 1) if "/" in self.src_label else ("*LIBL", self.src_label)
            for vnm, res_obj, res_typ, ev_ln in parsed_vt:
                if res_typ == "NO_VAR_CALL_IN_SOURCE":
                    continue
                self.impact_var_traces.append({
                    "source_lib": s_lib_lbl,
                    "source_pgm": s_pgm_lbl,
                    "src_location": self.src_id or self.src_label,
                    "detection_method": "SESSION_RAM_ANALYSIS",
                    "var_name": vnm,
                    "resolved_obj": res_obj,
                    "resolution_type": res_typ,
                    "evidence_line": ev_ln,
                })
                if res_obj:
                    var_trace_summary_by_var[vnm].append(f"'{res_obj}'")
                else:
                    var_trace_summary_by_var[vnm].append(f"{res_typ} ({ev_ln[:48]})")

        self._full_impact_calls = []
        self.impact_calls = []
        for pgm_k in sorted(ext_calls_map.keys()):
            refs = sorted(ext_calls_map[pgm_k], key=lambda x: x["idx"])
            is_v = pgm_k in ext_call_vars
            v_nm = ext_call_vars.get(pgm_k, "")
            disp_pgm = "*VARIABLE" if is_v else pgm_k
            v_hints = list(dict.fromkeys(var_trace_summary_by_var.get(v_nm, [])))[:3] if is_v else []
            lib_val = "*LIBL" if is_v else (ext_lib_map.get(pgm_k, "").split("/")[0] if "/" in ext_lib_map.get(pgm_k, "") else pgmref_pgm_libs.get(pgm_k, ""))
            item_full = {
                "program": disp_pgm,
                "is_var": is_v,
                "var_name": v_nm,
                "var_hints": v_hints,
                "lib": lib_val,
                "count": len(refs),
                "refs": refs,
            }
            self._full_impact_calls.append(item_full)
            self.impact_calls.append(dict(item_full, refs=refs[:100]))

        # Gabungkan *DTAARA (DSPPGMREF + static DTAARA keyword) dan *SRVPGM (DSPPGMREF)
        dta_merged = {}
        for da in (self.pgmref.get("dtaaras") or []):
            dta_merged[da["name"]] = {
                "name": da["name"], "lib": da.get("lib", "*LIBL"), "source": "DSPPGMREF", "refs": []
            }
        for da_nm, d_refs in static_dtaaras.items():
            entry = dta_merged.setdefault(da_nm, {"name": da_nm, "lib": "*LIBL", "source": "SOURCE", "refs": []})
            if entry["source"] == "DSPPGMREF":
                entry["source"] = "DSPPGMREF + SOURCE"
            entry["refs"].extend(d_refs)
        self.impact_dtaaras = [dta_merged[k] for k in sorted(dta_merged.keys())]

        self.impact_srvpgms = sorted(
            [
                {"name": s["name"], "lib": s.get("lib", "*LIBL"), "source": "DSPPGMREF"}
                for s in (self.pgmref.get("srvpgms") or [])
            ],
            key=lambda x: x["name"],
        )

    def _pass4_compute_clean_flow_tree_and_ast(self):
        stack = []
        self.clean_rows = []
        self.blocks = {}
        self.root_blocks = []
        self.max_depth = 0
        block_counter = 0

        for rec in self.records:
            rec["draw_type"] = "NORMAL"
            rec["draw_level"] = 0
            rec["block_id"] = ""
            rec["owner_block_id"] = ""
            rec["sp_lbl"] = ""
            rec["code_body"] = rec["raw"].strip()

            if rec["delete_reason"]:
                continue

            if rec["role"] == "CTDATA":
                sp_lbl = ""
                code_body = rec["raw"]
            elif rec["role"] == "DIRECTIVE" or rec["is_free"]:
                sp_lbl = ""
                code_body = rec["raw"].strip()
            else:
                sp_lbl, code_body = _extract_fixed_spec_and_body(rec)

            rec["sp_lbl"] = sp_lbl
            rec["code_body"] = code_body

            r = rec["role"]
            k = rec["kind"]
            draw_type = "NORMAL"
            draw_level = len(stack)
            block_id = ""
            owner_block_id = stack[-1]["id"] if stack else ""

            if r == "OPEN":
                block_counter += 1
                bid = f"B_{block_counter:04d}"
                parent_id = stack[-1]["id"] if stack else ""
                draw_type = "OPEN"
                draw_level = len(stack)
                block_id = bid
                owner_block_id = parent_id

                blk = {
                    "id": bid,
                    "kind": k,
                    "op": rec["op"],
                    "name": rec["name"],
                    "label": _compact_block_label(rec, code_body),
                    "parent_id": parent_id,
                    "open_idx": rec["idx"],
                    "open_seq": rec["seq"],
                    "mid_indices": [],
                    "mids": [],
                    "close_idx": -1,
                    "close_seq": "",
                    "depth": draw_level,
                    "children_blocks": [],
                    "calls_sr": [],
                    "calls_proc": [],
                    "callers": [],
                    "sql_lines": [],
                }
                self.blocks[bid] = blk
                if parent_id:
                    self.blocks[parent_id]["children_blocks"].append(bid)
                else:
                    self.root_blocks.append(bid)

                stack.append(blk)
                self.max_depth = max(self.max_depth, len(stack))

            elif r == "MID":
                match_idx = -1
                for pos in range(len(stack) - 1, -1, -1):
                    if stack[pos]["kind"] == k:
                        match_idx = pos
                        break
                if match_idx >= 0:
                    for orphan in stack[match_idx + 1:]:
                        if orphan["close_idx"] < 0:
                            orphan["close_idx"] = rec["idx"] - 1
                    del stack[match_idx + 1:]
                    blk = stack[match_idx]
                    blk["mid_indices"].append(rec["idx"])
                    blk["mids"].append({
                        "idx": rec["idx"],
                        "seq": rec["seq"],
                        "op": rec["op"] or k,
                        "label": _compact_block_label(rec, code_body),
                    })
                    draw_type = "MID"
                    draw_level = match_idx
                    block_id = blk["id"]
                    owner_block_id = blk["parent_id"]
                else:
                    draw_type = "NORMAL"
                    draw_level = len(stack)
                    owner_block_id = stack[-1]["id"] if stack else ""

            elif r == "CLOSE":
                match_idx = -1
                if k == "ANY":
                    for pos in range(len(stack) - 1, -1, -1):
                        if stack[pos]["kind"] in ("IF", "DO", "DO_GRP", "FOR", "SELECT", "CAS", "MONITOR"):
                            match_idx = pos
                            break
                elif k == "DO_ANY":
                    for pos in range(len(stack) - 1, -1, -1):
                        if stack[pos]["kind"] in ("DO", "DO_GRP"):
                            match_idx = pos
                            break
                else:
                    for pos in range(len(stack) - 1, -1, -1):
                        if stack[pos]["kind"] == k:
                            match_idx = pos
                            break
                if match_idx >= 0:
                    blk = stack[match_idx]
                    blk["close_idx"] = rec["idx"]
                    blk["close_seq"] = rec["seq"]
                    for orphan in stack[match_idx + 1:]:
                        if orphan["close_idx"] < 0:
                            orphan["close_idx"] = rec["idx"]
                            orphan["close_seq"] = rec["seq"]
                    draw_type = "CLOSE"
                    draw_level = match_idx
                    block_id = blk["id"]
                    owner_block_id = blk["parent_id"]
                    del stack[match_idx:]
                else:
                    draw_type = "NORMAL"
                    draw_level = len(stack)
                    owner_block_id = stack[-1]["id"] if stack else ""
            else:
                draw_type = "NORMAL"
                draw_level = len(stack)
                owner_block_id = stack[-1]["id"] if stack else ""

            rec["draw_type"] = draw_type
            rec["draw_level"] = draw_level
            rec["block_id"] = block_id
            rec["owner_block_id"] = owner_block_id

            active_owner = self.blocks[block_id] if (r == "OPEN" and block_id) else (stack[-1] if stack else None)
            if active_owner is not None:
                for sr_t in rec["calls_sr"]:
                    active_owner["calls_sr"].append({"name": sr_t, "idx": rec["idx"], "seq": rec["seq"]})
                for pr_t in rec["calls_proc"]:
                    active_owner["calls_proc"].append({"name": pr_t, "idx": rec["idx"], "seq": rec["seq"]})
                if rec["op"] in ("SQL", "SQL_OPEN"):
                    active_owner["sql_lines"].append({"idx": rec["idx"], "seq": rec["seq"], "label": code_body[:60]})

            self.clean_rows.append({
                "rec": rec,
                "draw_type": draw_type,
                "draw_level": draw_level,
            })

        if self.clean_rows:
            last_rec = self.clean_rows[-1]["rec"]
            for unclosed in stack:
                if unclosed["close_idx"] < 0:
                    unclosed["close_idx"] = last_rec["idx"]
                    unclosed["close_seq"] = last_rec["seq"]

        self.has_fixed_rows = any(bool(item["rec"]["spec"]) for item in self.clean_rows)

        idx_to_bid = {b["open_idx"]: bid for bid, b in self.blocks.items()}
        for item in self.outline_srs:
            bid = idx_to_bid.get(item["idx"], "")
            item["block_id"] = bid
            if bid and bid in self.blocks:
                self.blocks[bid]["callers"] = item.get("callers", [])
        for item in self.outline_procs:
            bid = idx_to_bid.get(item["idx"], "")
            item["block_id"] = bid
            if bid and bid in self.blocks:
                self.blocks[bid]["callers"] = item.get("callers", [])

    def _pass5_build_process_flow(self):
        """
        Pass 5: Membangun 'Tulang Punggung Eksekusi' (Mainline Spine: START -> *INZSR -> MAINLINE -> STOP)
        sesuai urutan eksekusi runtime IBM i (bukan urutan penulisan di source), dengan:
        - Pemangkasan baris manipulasi biasa (EVAL/MOVE/CLEAR) & blok IF/Loop kosong tanpa milestone.
        - Peta per routine (MAINLINE, *INZSR, SR aktif, PROC aktif, Error Handler *PSSR/INFSR)
          untuk drill-down on-demand di Web UI.
        - Deteksi otomatis Subroutine Utilitas (dipanggil >= 4 kali) agar diagram tidak kusut.
        - Ringkasan badge I/O, SQL, dan External CALL per routine (langsung + 2 level transitif).
        """
        UTIL_CALL_THRESHOLD = 4

        # 1. Peta cepat index baris -> info I/O, SQL, dan External CALL dari hasil Pass 3B
        io_by_idx = defaultdict(list)
        sql_by_idx = defaultdict(list)
        call_by_idx = defaultdict(list)

        for crud_item in getattr(self, "_full_impact_crud", self.impact_crud):
            nm = crud_item["name"]
            for rf in (crud_item.get("refs") or []):
                r_idx = rf.get("idx", -1)
                if r_idx < 0:
                    continue
                op_lbl = (rf.get("op") or "").upper()
                if op_lbl.startswith(("SQL", "RUNSQL")):
                    sql_by_idx[r_idx].append({"op": op_lbl, "target": nm})
                else:
                    crud_cat = "READ"
                    if op_lbl in IO_WRITE_OPS:
                        crud_cat = "WRITE"
                    elif op_lbl in IO_UPDATE_OPS:
                        crud_cat = "UPDATE"
                    elif op_lbl in IO_DELETE_OPS:
                        crud_cat = "DELETE"
                    io_by_idx[r_idx].append({"op": op_lbl, "crud": crud_cat, "target": nm})

        for call_item in getattr(self, "_full_impact_calls", self.impact_calls):
            pgm = f"*VARIABLE ({call_item['var_name']})" if call_item.get("is_var") and call_item.get("var_name") else call_item["program"]
            for rf in (call_item.get("refs") or []):
                r_idx = rf.get("idx", -1)
                if r_idx < 0:
                    continue
                call_by_idx[r_idx].append({"op": rf.get("op") or "CALL", "target": pgm})

        # 2. Peta semua SR & PROC aktif, jumlah pemanggil, status utilitas, *INZSR, MAIN, Error Handlers
        sr_meta = {}      # (owner_proc, sr_name) -> dict
        proc_meta = {}    # proc_name -> dict
        main_proc_name = ""
        infsr_names = set()

        for rec in self.records:
            if rec["delete_reason"]:
                continue
            if rec["main_proc_ref"] and not main_proc_name:
                main_proc_name = rec["main_proc_ref"]
            for inf in rec["infsr_refs"]:
                infsr_names.add(inf)

        for sr in self.outline_srs:
            if not sr.get("alive"):
                continue
            oproc = sr.get("owner_proc") or ""
            snm = sr["name"]
            rkey = f"SR:{oproc}.{snm}" if oproc else f"SR:{snm}"
            ccnt = len(sr.get("callers") or [])
            sr_meta[(oproc, snm)] = {
                "key": rkey,
                "name": snm,
                "label": sr["label"],
                "owner_proc": oproc,
                "kind": "SR",
                "idx": sr["idx"],
                "seq": sr["seq"],
                "block_id": sr.get("block_id") or "",
                "status": sr.get("status") or "aktif",
                "call_count": ccnt,
                "is_util": (ccnt >= UTIL_CALL_THRESHOLD) and (snm not in SYSTEM_PROTECTED_SR) and (snm not in infsr_names),
            }

        for pr in self.outline_procs:
            if not pr.get("alive"):
                continue
            pnm = pr["name"]
            rkey = f"PROC:{pnm}"
            ccnt = len(pr.get("callers") or [])
            if pr.get("status") == "MAIN" and not main_proc_name:
                main_proc_name = pnm
            proc_meta[pnm] = {
                "key": rkey,
                "name": pnm,
                "label": pnm,
                "owner_proc": "",
                "kind": "PROC",
                "idx": pr["idx"],
                "seq": pr["seq"],
                "block_id": pr.get("block_id") or "",
                "status": pr.get("status") or "aktif",
                "call_count": ccnt,
                "is_util": (ccnt >= UTIL_CALL_THRESHOLD) and (pnm != main_proc_name),
            }

        def _is_lr_set_on(rec):
            if rec["is_free"]:
                cu = rec.get("free_code_up") or ""
                return bool(re.search(r"\*INLR\s*=\s*(?:\*ON|'1')", cu))
            if rec["spec"] == "C" and rec["c_parsed"]:
                cp = rec["c_parsed"]
                op = cp["op"]
                if op == "SETON":
                    raw_tail = rec["raw"][50:80].upper() if len(rec["raw"]) > 50 else rec["raw"].upper()
                    return bool(re.search(r"(?<![A-Z0-9])LR(?![A-Z0-9])", raw_tail))
                if op in ("EVAL", "EVALR"):
                    return bool(re.search(r"\*INLR\s*=\s*(?:\*ON|'1')", cp["ext_f2"]))
                if op in ("MOVE", "MOVEL"):
                    return cp["res"] == "*INLR" and cp["f2"] in ("*ON", "'1'")
            return False

        def _resolve_sr_key(owner_proc, target_sr):
            if (owner_proc, target_sr) in sr_meta:
                return sr_meta[(owner_proc, target_sr)]["key"], sr_meta[(owner_proc, target_sr)]
            if ("", target_sr) in sr_meta:
                return sr_meta[("", target_sr)]["key"], sr_meta[("", target_sr)]
            return "", None

        # 3. Kumpulkan rentang baris aktif milik setiap routine
        #    MAINLINE mencakup seluruh baris executable di luar SR & PROC.
        routine_lines = defaultdict(list)  # routine_key -> [rec]
        cur_proc = ""
        cur_sr_key = ""

        for rec in self.records:
            if rec["delete_reason"] or rec["role"] in ("DIRECTIVE", "CTDATA"):
                continue

            if rec["role"] == "OPEN" and rec["kind"] == "PROC" and rec["name"]:
                cur_proc = rec["name"]
                cur_sr_key = ""
                continue
            if rec["role"] == "CLOSE" and rec["kind"] == "PROC":
                cur_proc = ""
                cur_sr_key = ""
                continue

            if rec["role"] == "OPEN" and rec["kind"] == "SR" and rec["name"]:
                rkey, _ = _resolve_sr_key(cur_proc, rec["name"])
                cur_sr_key = rkey
                continue
            if rec["role"] == "CLOSE" and rec["kind"] == "SR":
                cur_sr_key = ""
                continue

            # Skip baris deklarasi (H/F/D/I/O/E/L/P & DCL-*)
            if rec["is_decl_line"] or rec["spec"] in ("H", "F", "D", "I", "O", "E", "L", "P"):
                continue

            if cur_sr_key:
                routine_lines[cur_sr_key].append(rec)
            elif cur_proc:
                if cur_proc in proc_meta:
                    routine_lines[f"PROC:{cur_proc}"].append(rec)
            else:
                routine_lines["MAINLINE"].append(rec)

        def _compact_cond_label(rec, default_lbl):
            body = re.sub(r"\s+", " ", (rec.get("code_body") or rec["raw"]).strip())
            body = body.rstrip(";").strip()
            return (body[:68] + "…") if len(body) > 68 else (body or default_lbl)

        def _extract_routine_tree(rkey, owner_proc, recs):
            root_children = []
            # Stack frame: {"node": container_dict, "kind": "IF"|"DO"|"FOR"|"SELECT"|"MONITOR"|"CAS", "cur_branch": branch_dict}
            stack = []

            direct_io = defaultdict(set)    # crud_op -> set(target)
            direct_sql = defaultdict(set)   # sql_op -> set(target)
            direct_calls = set()            # external pgm names
            direct_sub_calls = []           # ordered unique target_keys

            def _append_node(nd):
                if stack:
                    stack[-1]["cur_branch"]["children"].append(nd)
                else:
                    root_children.append(nd)

            def _close_frame(target_kind):
                if not stack:
                    return
                if target_kind == "ANY":
                    for pos in range(len(stack) - 1, -1, -1):
                        if stack[pos]["kind"] in ("IF", "DO", "DO_GRP", "FOR", "SELECT", "MONITOR", "CAS"):
                            del stack[pos:]
                            return
                elif target_kind == "DO_ANY":
                    for pos in range(len(stack) - 1, -1, -1):
                        if stack[pos]["kind"] in ("DO", "DO_GRP"):
                            del stack[pos:]
                            return
                else:
                    for pos in range(len(stack) - 1, -1, -1):
                        if stack[pos]["kind"] == target_kind:
                            del stack[pos:]
                            return

            seen_sql_idx = set()

            for rec in recs:
                idx = rec["idx"]
                seq = rec["seq"]
                r = rec["role"]
                k = rec["kind"]
                op = rec["op"]

                # Blok terstruktur: IF / DO / DO_GRP / FOR / SELECT / MONITOR / CAS
                if r == "OPEN" and k in ("IF", "DO", "DO_GRP", "FOR", "SELECT", "MONITOR", "CAS"):
                    if k in ("IF", "DO_GRP"):
                        ntype = "COND"
                    elif k in ("DO", "FOR"):
                        ntype = "LOOP"
                    elif k in ("SELECT", "CAS"):
                        ntype = "SELECT"
                    else:
                        ntype = "MONITOR"

                    b_op = op or k
                    lbl = _compact_cond_label(rec, b_op)
                    first_br = {"idx": idx, "seq": seq, "op": b_op, "label": lbl, "children": []}
                    cnode = {
                        "type": ntype,
                        "kind": k,
                        "idx": idx,
                        "seq": seq,
                        "op": b_op,
                        "label": lbl,
                        "branches": [first_br],
                    }
                    _append_node(cnode)
                    stack.append({"node": cnode, "kind": k, "cur_branch": first_br})

                    # Khusus CASxx: baris pembuka sekaligus memanggil SR!
                    if k == "CAS":
                        for target_sr in rec["calls_sr"]:
                            tkey, tmeta = _resolve_sr_key(owner_proc, target_sr)
                            if tkey and tkey not in direct_sub_calls:
                                direct_sub_calls.append(tkey)
                            _append_node({
                                "type": "EXSR",
                                "idx": idx,
                                "seq": seq,
                                "op": op or "CAS",
                                "target": target_sr,
                                "target_key": tkey,
                                "label": f"EXSR {target_sr}",
                                "is_util": bool(tmeta and tmeta["is_util"]),
                                "call_count": tmeta["call_count"] if tmeta else 0,
                            })
                    continue

                if r == "MID" and k in ("IF", "SELECT", "MONITOR", "CAS"):
                    match_pos = -1
                    for pos in range(len(stack) - 1, -1, -1):
                        if stack[pos]["kind"] == k:
                            match_pos = pos
                            break
                    if match_pos >= 0:
                        del stack[match_pos + 1:]
                        b_op = op or "ELSE"
                        lbl = _compact_cond_label(rec, b_op)
                        new_br = {"idx": idx, "seq": seq, "op": b_op, "label": lbl, "children": []}
                        stack[match_pos]["node"]["branches"].append(new_br)
                        stack[match_pos]["cur_branch"] = new_br
                        if k == "CAS":
                            for target_sr in rec["calls_sr"]:
                                tkey, tmeta = _resolve_sr_key(owner_proc, target_sr)
                                if tkey and tkey not in direct_sub_calls:
                                    direct_sub_calls.append(tkey)
                                _append_node({
                                    "type": "EXSR",
                                    "idx": idx,
                                    "seq": seq,
                                    "op": op or "CAS",
                                    "target": target_sr,
                                    "target_key": tkey,
                                    "label": f"EXSR {target_sr}",
                                    "is_util": bool(tmeta and tmeta["is_util"]),
                                    "call_count": tmeta["call_count"] if tmeta else 0,
                                })
                    continue

                if r == "CLOSE" and k in ("IF", "DO", "DO_GRP", "DO_ANY", "FOR", "SELECT", "MONITOR", "CAS", "ANY"):
                    _close_frame(k)
                    continue

                # --- DETEKSI MILESTONE PADA BARIS BIASA ---
                # 1. Panggilan Subroutine (EXSR)
                for target_sr in rec["calls_sr"]:
                    tkey, tmeta = _resolve_sr_key(owner_proc, target_sr)
                    if tkey and tkey not in direct_sub_calls:
                        direct_sub_calls.append(tkey)
                    _append_node({
                        "type": "EXSR",
                        "idx": idx,
                        "seq": seq,
                        "op": op or "EXSR",
                        "target": target_sr,
                        "target_key": tkey,
                        "label": f"EXSR {target_sr}",
                        "is_util": bool(tmeta and tmeta["is_util"]),
                        "call_count": tmeta["call_count"] if tmeta else 0,
                    })

                # 2. Panggilan Local Procedure
                for target_pr in rec["calls_proc"]:
                    tmeta = proc_meta.get(target_pr)
                    tkey = tmeta["key"] if tmeta else ""
                    if tkey and tkey not in direct_sub_calls:
                        direct_sub_calls.append(tkey)
                    _append_node({
                        "type": "PROC",
                        "idx": idx,
                        "seq": seq,
                        "op": "PROC",
                        "target": target_pr,
                        "target_key": tkey,
                        "label": f"PROC {target_pr}()",
                        "is_util": bool(tmeta and tmeta["is_util"]),
                        "call_count": tmeta["call_count"] if tmeta else 0,
                    })

                # 3. Panggilan Program Eksternal (CALL / CALLB / CALLP EXTPGM)
                for c_info in call_by_idx.get(idx, []):
                    direct_calls.add(c_info["target"])
                    _append_node({
                        "type": "CALL",
                        "idx": idx,
                        "seq": seq,
                        "op": c_info["op"],
                        "target": c_info["target"],
                        "label": f"CALL {c_info['target']}",
                    })

                # 4. Operasi File RPG I/O (CHAIN/READ/WRITE/UPDATE/DELETE/EXFMT)
                for io_info in io_by_idx.get(idx, []):
                    direct_io[io_info["crud"]].add(io_info["target"])
                    _append_node({
                        "type": "IO",
                        "idx": idx,
                        "seq": seq,
                        "op": io_info["op"],
                        "crud": io_info["crud"],
                        "target": io_info["target"],
                        "label": f"{io_info['op']} {io_info['target']}",
                    })

                # 5. Operasi EXEC SQL
                if idx in sql_by_idx and idx not in seen_sql_idx:
                    seen_sql_idx.add(idx)
                    grouped_sql = defaultdict(list)
                    for sq in sql_by_idx[idx]:
                        if sq["target"] not in grouped_sql[sq["op"]]:
                            grouped_sql[sq["op"]].append(sq["target"])
                            direct_sql[sq["op"]].add(sq["target"])
                    for sop, tbls in grouped_sql.items():
                        _append_node({
                            "type": "SQL",
                            "idx": idx,
                            "seq": seq,
                            "op": sop,
                            "target": ", ".join(tbls[:3]),
                            "label": f"{sop}: {', '.join(tbls[:3])}",
                        })
                elif op in ("SQL", "SQL_OPEN") and idx not in seen_sql_idx:
                    seen_sql_idx.add(idx)
                    body_short = _compact_cond_label(rec, "EXEC SQL")
                    # Abaikan SET OPTION / DECLARE / CLOSE CURSOR yang minor kecuali FETCH/PREPARE/EXECUTE
                    if re.search(r"\b(?:FETCH|EXECUTE|CALL|OPEN|COMMIT|ROLLBACK)\b", body_short.upper()):
                        _append_node({
                            "type": "SQL",
                            "idx": idx,
                            "seq": seq,
                            "op": "EXEC SQL",
                            "target": "",
                            "label": body_short,
                        })

                # 6. GOTO / CABxx (ditampilkan sebagai penanda lompatan bersih, bukan panah spaghetti)
                if not rec["is_free"] and rec["spec"] == "C" and rec["c_parsed"]:
                    cp = rec["c_parsed"]
                    if cp["op"] == "GOTO" and cp["f2"]:
                        _append_node({
                            "type": "JUMP",
                            "idx": idx,
                            "seq": seq,
                            "op": "GOTO",
                            "target": cp["f2"],
                            "label": f"↷ Lompat ke TAG {cp['f2']}",
                        })
                    elif cp["op"] in FIXED_CAB_OPS and cp["res"]:
                        cond_hint = f" ({cp['f1']} {cp['op']} {cp['f2']})".strip()
                        _append_node({
                            "type": "JUMP",
                            "idx": idx,
                            "seq": seq,
                            "op": cp["op"],
                            "target": cp["res"],
                            "label": f"↷ Lompat ke TAG {cp['res']} {cond_hint}".strip(),
                        })

                # 7. Titik STOP (*INLR = *ON / SETON LR / RETURN)
                if op in ("RETURN", "RETRN", "LEAVESR"):
                    is_prog_exit = (op != "LEAVESR") and (rkey in ("MAINLINE", f"PROC:{main_proc_name}"))
                    _append_node({
                        "type": "STOP",
                        "idx": idx,
                        "seq": seq,
                        "op": op,
                        "is_prog_exit": is_prog_exit,
                        "label": "RETURN (Keluar Program / Routine)" if is_prog_exit else ("LEAVESR" if op == "LEAVESR" else "RETURN (Kembali ke Pemanggil)"),
                    })
                elif _is_lr_set_on(rec):
                    _append_node({
                        "type": "STOP",
                        "idx": idx,
                        "seq": seq,
                        "op": "*INLR",
                        "is_prog_exit": True,
                        "label": "*INLR = *ON (Akhir Program)",
                    })

            # Pruning rekursif: buang blok IF/LOOP/SELECT/MONITOR yang tidak mengandung milestone sama sekali
            def _prune(nodes_list):
                out = []
                for nd in nodes_list:
                    nt = nd["type"]
                    if nt in ("COND", "LOOP", "SELECT", "MONITOR"):
                        kept_branches = []
                        any_milestone = False
                        for br in nd["branches"]:
                            p_ch = _prune(br["children"])
                            if p_ch:
                                any_milestone = True
                            kept_branches.append({
                                "idx": br["idx"],
                                "seq": br["seq"],
                                "op": br["op"],
                                "label": br["label"],
                                "children": p_ch,
                            })
                        if not any_milestone:
                            continue
                        # Untuk SELECT/WHEN, simpan hanya cabang yang punya milestone
                        if nt == "SELECT":
                            kept_branches = [b for b in kept_branches if b["children"]]
                        # Untuk IF/ELSE, buang cabang ELSE kosong tapi tetap simpan header IF jika ELSE berisi milestone
                        elif nt == "COND":
                            final_brs = []
                            for bi, b in enumerate(kept_branches):
                                if bi == 0 or b["children"]:
                                    final_brs.append(b)
                            kept_branches = final_brs
                        out.append({
                            "type": nt,
                            "kind": nd["kind"],
                            "idx": nd["idx"],
                            "seq": nd["seq"],
                            "op": nd["op"],
                            "label": nd["label"],
                            "branches": kept_branches,
                        })
                    else:
                        # Hindari duplikasi baris I/O/STOP persis sama berturut-turut
                        if out and out[-1]["type"] == nt and out[-1].get("idx") == nd.get("idx") and out[-1].get("label") == nd.get("label"):
                            continue
                        out.append(nd)
                return out

            pruned = _prune(root_children)
            return pruned, direct_io, direct_sql, direct_calls, direct_sub_calls

        # 4. Bangun semua routine & kumpulkan direct summary
        routines_out = {}
        raw_direct = {}  # rkey -> (direct_io, direct_sql, direct_calls, direct_sub_calls)

        # MAINLINE
        m_recs = routine_lines.get("MAINLINE", [])
        m_nodes, m_io, m_sql, m_calls, m_subs = _extract_routine_tree("MAINLINE", "", m_recs)
        raw_direct["MAINLINE"] = (m_io, m_sql, m_calls, m_subs)
        routines_out["MAINLINE"] = {
            "key": "MAINLINE",
            "name": "MAINLINE",
            "label": "MAINLINE",
            "kind": "MAINLINE",
            "idx": m_recs[0]["idx"] if m_recs else 0,
            "seq": m_recs[0]["seq"] if m_recs else "0000.00",
            "block_id": "",
            "call_count": 1,
            "is_util": False,
            "nodes": m_nodes,
            "summary": {},
        }

        # Semua SR aktif
        for (_, _), sm in sr_meta.items():
            rk = sm["key"]
            s_recs = routine_lines.get(rk, [])
            s_nodes, s_io, s_sql, s_calls, s_subs = _extract_routine_tree(rk, sm["owner_proc"], s_recs)
            raw_direct[rk] = (s_io, s_sql, s_calls, s_subs)
            routines_out[rk] = {
                "key": rk,
                "name": sm["name"],
                "label": sm["label"],
                "kind": "SR",
                "idx": sm["idx"],
                "seq": sm["seq"],
                "block_id": sm["block_id"],
                "call_count": sm["call_count"],
                "is_util": sm["is_util"],
                "nodes": s_nodes,
                "summary": {},
            }

        # Semua PROC aktif
        for _, pm in proc_meta.items():
            rk = pm["key"]
            p_recs = routine_lines.get(rk, [])
            p_nodes, p_io, p_sql, p_calls, p_subs = _extract_routine_tree(rk, pm["name"], p_recs)
            raw_direct[rk] = (p_io, p_sql, p_calls, p_subs)
            routines_out[rk] = {
                "key": rk,
                "name": pm["name"],
                "label": pm["label"],
                "kind": "PROC",
                "idx": pm["idx"],
                "seq": pm["seq"],
                "block_id": pm["block_id"],
                "call_count": pm["call_count"],
                "is_util": pm["is_util"],
                "nodes": p_nodes,
                "summary": {},
            }

        # 5. Hitung ringkasan badge (direct + 2 level transitif) untuk setiap routine dengan memoization
        summary_memo = {}

        def _collect_summary(rk, depth=0, visited=None):
            if visited is None:
                visited = frozenset()
            if rk in visited or rk not in raw_direct:
                return defaultdict(set), defaultdict(set), set()
            if not visited and (rk, depth) in summary_memo:
                return summary_memo[(rk, depth)]
            nxt_vis = visited | {rk}
            d_io, d_sql, d_calls, d_subs = raw_direct[rk]
            agg_io = defaultdict(set, {k: set(v) for k, v in d_io.items()})
            agg_sql = defaultdict(set, {k: set(v) for k, v in d_sql.items()})
            agg_calls = set(d_calls)
            if depth < 2:
                for sub_k in d_subs:
                    sub_obj = routines_out.get(sub_k)
                    if sub_obj and sub_obj.get("is_util") and depth >= 1:
                        continue
                    c_io, c_sql, c_calls = _collect_summary(sub_k, depth + 1, nxt_vis)
                    for k, v in c_io.items():
                        agg_io[k].update(v)
                    for k, v in c_sql.items():
                        agg_sql[k].update(v)
                    agg_calls.update(c_calls)
            res_tup = (agg_io, agg_sql, agg_calls)
            if not visited:
                summary_memo[(rk, depth)] = res_tup
            return res_tup

        for rk, robj in routines_out.items():
            agg_io, agg_sql, agg_calls = _collect_summary(rk)
            d_subs = raw_direct[rk][3]
            io_list = []
            for crud_k in ("READ", "WRITE", "UPDATE", "DELETE"):
                if agg_io.get(crud_k):
                    io_list.append({"op": crud_k, "targets": sorted(agg_io[crud_k])[:6]})
            sql_list = []
            for sop in sorted(agg_sql.keys()):
                if agg_sql[sop]:
                    sql_list.append({"op": sop, "targets": sorted(agg_sql[sop])[:6]})
            robj["summary"] = {
                "io": io_list,
                "sql": sql_list,
                "calls": sorted(agg_calls)[:6],
                "sub_calls": [routines_out[sk]["name"] for sk in d_subs if sk in routines_out][:8],
            }

        # 6. Tentukan entry point (*INZSR, MAINLINE atau Linear Main) & Error Handlers (*PSSR / INFSR)
        is_linear_main = bool(main_proc_name and f"PROC:{main_proc_name}" in routines_out)
        inzsr_key = ""
        if not is_linear_main:
            for cand in ("SR:*INZSR", "SR:INZSR"):
                if cand in routines_out:
                    inzsr_key = cand
                    break

        error_handlers = []
        for rk, robj in routines_out.items():
            if robj["kind"] == "SR" and (robj["name"] in ("*PSSR", "PSSR") or robj["name"] in infsr_names):
                error_handlers.append({
                    "key": rk,
                    "name": robj["name"],
                    "kind": "PSSR" if robj["name"] in ("*PSSR", "PSSR") else "INFSR",
                    "seq": robj["seq"],
                    "idx": robj["idx"],
                    "block_id": robj["block_id"],
                })

        self.process_flow = {
            "entry_mode": "LINEAR_MAIN" if is_linear_main else "CYCLE_MAIN",
            "entry_proc": main_proc_name if is_linear_main else "",
            "has_inzsr": bool(inzsr_key),
            "inzsr_key": inzsr_key,
            "main_key": f"PROC:{main_proc_name}" if is_linear_main else "MAINLINE",
            "error_handlers": error_handlers,
            "util_threshold": UTIL_CALL_THRESHOLD,
            "routines": routines_out,
        }

    def _compute_stats(self):
        self.stats.clear()
        self.stats["total"] = len(self.records)
        self.stats["active"] = 0
        self.stats["deleted"] = 0
        self.stats["soft_unused_lines"] = 0
        self.stats["soft_unused_items"] = len(self.outline_soft_unused)
        self.stats["warnings"] = len(self.outline_warnings)
        self.delete_breakdown.clear()
        self.soft_unused_breakdown.clear()
        self.warning_breakdown.clear()

        for rec in self.records:
            if rec["delete_reason"]:
                self.stats["deleted"] += 1
                cat = rec["delete_reason"].split(":")[0].strip()
                self.delete_breakdown[cat] += 1
            else:
                self.stats["active"] += 1
                if rec["soft_unused_reason"]:
                    self.stats["soft_unused_lines"] += 1

        for item in self.outline_soft_unused:
            cat = item["reason"].split(":")[0].strip()
            self.soft_unused_breakdown[cat] += 1
        for item in self.outline_warnings:
            cat = item["reason"].split(":")[0].strip()
            self.warning_breakdown[cat] += 1

    def to_ui_payload(self):
        ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        lines_out = []
        for rec in self.records:
            lines_out.append({
                "idx": rec["idx"],
                "seq": rec["seq"],
                "sp": rec["sp_lbl"],
                "raw": rec["raw"],
                "body": rec["code_body"],
                "is_free": rec["is_free"],
                "is_cont": rec["is_cont"],
                "is_decl": rec["is_decl_line"],
                "delete_reason": rec["delete_reason"],
                "soft_unused_reason": rec["soft_unused_reason"],
                "soft_unused_kind": rec["soft_unused_kind"],
                "warning_reason": rec["warning_reason"],
                "warning_kind": rec["warning_kind"],
                "role": rec["role"],
                "kind": rec["kind"],
                "op": rec["op"],
                "name": rec["name"],
                "draw_type": rec["draw_type"],
                "depth": rec["draw_level"],
                "block_id": rec["block_id"],
                "owner_block_id": rec["owner_block_id"],
                "routine": rec["routine_label"],
                "calls_sr": rec["calls_sr"],
                "calls_proc": rec["calls_proc"],
                "calls_ext": rec["calls_ext"],
                "r": rec["reads"],
                "w": rec["writes"],
                "is_sql": rec["op"] in ("SQL", "SQL_OPEN", "SQL_CONT", "SQL_CLOSE"),
            })

        return {
            "meta": {
                "program": self.src_label,
                "source": self.src_id,
                "obj_desc": self.obj_desc,
                "obj_attr": self.obj_attr,
                "extpgm_map": self.extpgm_proto_map,
                "dialect": self.dialect,
                "has_fixed_rows": self.has_fixed_rows,
                "max_depth": self.max_depth,
                "generated_at": ts,
                "copyright": APP_COPYRIGHT,
            },
            "stats": {
                "total": self.stats["total"],
                "active": self.stats["active"],
                "deleted": self.stats["deleted"],
                "soft_unused_lines": self.stats["soft_unused_lines"],
                "soft_unused_items": self.stats["soft_unused_items"],
                "warnings": self.stats["warnings"],
                "breakdown": dict(sorted(self.delete_breakdown.items(), key=lambda kv: -kv[1])),
                "soft_breakdown": dict(sorted(self.soft_unused_breakdown.items(), key=lambda kv: -kv[1])),
                "warn_breakdown": dict(sorted(self.warning_breakdown.items(), key=lambda kv: -kv[1])),
            },
            "outline": {
                "subroutines": self.outline_srs,
                "procedures": self.outline_procs,
                "soft_unused": self.outline_soft_unused,
                "warnings": self.outline_warnings,
                "root_blocks": self.root_blocks,
            },
            "impact": {
                "crud": self.impact_crud,
                "calls": self.impact_calls,
                "dtaaras": self.impact_dtaaras,
                "srvpgms": self.impact_srvpgms,
                "var_traces": getattr(self, "impact_var_traces", []),
                "pgmref_found": bool(self.pgmref.get("found")),
            },
            "blocks": self.blocks,
            "process_flow": self.process_flow,
            "lines": lines_out,
        }

    def build_marked_txt(self):
        ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        lines = [
            "=" * 94,
            f" {APP_TITLE} - FILE 1: SOURCE MENTAH BERTANDA (AUDIT)",
            f" {APP_COPYRIGHT}",
            f" Program   : {self.src_label}   |   Source : {self.src_id}",
            f" Gaya Kode : {self.dialect}   |   Generated : {ts}",
            f" Ringkasan : Total {self.stats['total']} | Aktif {self.stats['active']} | Dihapus {self.stats['deleted']} | Unused Decl {self.stats['soft_unused_items']} ({self.stats['soft_unused_lines']} brs) | Warning {self.stats['warnings']}",
        ]
        if self.delete_breakdown:
            bd = ", ".join(f"{k}: {v}" for k, v in sorted(self.delete_breakdown.items()))
            lines.append(f" Dihapus   : {bd}")
        if self.soft_unused_breakdown:
            sb = ", ".join(f"{k}: {v}" for k, v in sorted(self.soft_unused_breakdown.items()))
            lines.append(f" Unused    : {sb}")
        if self.warning_breakdown:
            wb = ", ".join(f"{k}: {v}" for k, v in sorted(self.warning_breakdown.items()))
            lines.append(f" Warning   : {wb}")
        lines.append("=" * 94)
        lines.append("")

        last_tag = ""
        for rec in self.records:
            if rec["delete_reason"]:
                tag = f">>> [HAPUS | {rec['delete_reason']}]"
            elif rec["soft_unused_reason"]:
                tag = f">>> [UNUSED-DECL | {rec['soft_unused_reason']}]"
            elif rec["warning_reason"]:
                tag = f">>> [WARNING | {rec['warning_reason']}]"
            else:
                tag = ""
            if tag:
                if tag != last_tag:
                    lines.append(tag)
                    last_tag = tag
            else:
                last_tag = ""
            lines.append(f"{rec['seq']}|{rec['raw']}")

        return "\n".join(lines) + "\n"

    def build_clean_flow_txt(self, hide_unused=False):
        ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        has_fixed_rows = self.has_fixed_rows
        mode_lbl = "UNUSED DECL DISEMBUNYIKAN" if hide_unused else "UNUSED DECL DITAMPILKAN DGN TAG [WARN]"

        lines = [
            "=" * 94,
            f" {APP_TITLE} - FILE 2: CLEAN FLOW CODE ({mode_lbl})",
            f" {APP_COPYRIGHT}",
            f" Program   : {self.src_label}   |   Source : {self.src_id}",
            f" Gaya Kode : {self.dialect}   |   Max Nesting : {self.max_depth}   |   Generated : {ts}",
            f" Ringkasan : {self.stats['active']} baris aktif ({self.stats['deleted']} dihapus · {self.stats['soft_unused_items']} unused decl · {self.stats['warnings']} warning)",
            " Legenda   : ┌─ Buka Blok (IF/DO/FOR/SELECT/MONITOR/SR/PROC/DS/PI)   ├─ Cabang (ELSE/WHEN/ON-ERROR)",
            "             │  Isi Blok (Masuk rapi +3 spasi per level)             └─ Tutup Blok (ENDIF/ENDDO/ENDSR/END-*)",
            "=" * 94,
        ]

        if has_fixed_rows:
            lines.append(f" {'SEQ':<7} │ {'SP':<2} │ ALUR & KODE AKTIF")
            lines.append(f"-{'-' * 7}-+-{'-' * 2}-+-{'-' * 77}")
            blank_sep = f" {'':<7} │ {'':<2} │"
        else:
            lines.append(f" {'SEQ':<7} │ ALUR & KODE AKTIF")
            lines.append(f"-{'-' * 7}-+-{'-' * 82}")
            blank_sep = f" {'':<7} │"

        header_len = len(lines)
        prev_was_major_close = False

        for item in self.clean_rows:
            rec = item["rec"]
            if hide_unused and rec["soft_unused_reason"]:
                continue

            dtype = item["draw_type"]
            lvl = item["draw_level"]

            if dtype == "OPEN" and rec["kind"] in ("SR", "PROC") and lvl == 0 and len(lines) > header_len and not prev_was_major_close:
                lines.append(blank_sep)

            if rec["role"] == "CTDATA":
                sp_lbl = ""
                if has_fixed_rows:
                    lines.append(f" {rec['seq']:<7} │ {sp_lbl:<2} │ {rec['raw']}")
                else:
                    lines.append(f" {rec['seq']:<7} │ {rec['raw']}")
                prev_was_major_close = False
                continue

            sp_lbl = rec["sp_lbl"]
            code_body = rec["code_body"]
            suffix = ""
            if rec["soft_unused_reason"]:
                suffix = f"   << [{rec['soft_unused_reason']}]"
            elif rec["warning_reason"]:
                suffix = f"   << [WARN: {rec['warning_reason']}]"

            guide = "│  " * lvl
            if dtype == "OPEN":
                prefix = f"{guide}┌─ "
            elif dtype == "MID":
                prefix = f"{guide}├─ "
            elif dtype == "CLOSE":
                prefix = f"{guide}└─ "
            else:
                inner_pad = "   " if lvl > 0 else ""
                cont_pad = "  " if rec["is_cont"] else ""
                prefix = f"{guide}{inner_pad}{cont_pad}"

            if has_fixed_rows:
                lines.append(f" {rec['seq']:<7} │ {sp_lbl:<2} │ {prefix}{code_body}{suffix}")
            else:
                lines.append(f" {rec['seq']:<7} │ {prefix}{code_body}{suffix}")

            prev_was_major_close = (dtype == "CLOSE" and rec["kind"] in ("SR", "PROC") and lvl == 0)
            if prev_was_major_close:
                lines.append(blank_sep)

        return "\n".join(lines) + "\n"



