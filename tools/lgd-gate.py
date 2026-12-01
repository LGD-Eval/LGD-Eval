#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""lgd-gate — LGD scanner 的判定外壳（报告/阻断两段式、基线棘轮、扫描范围、豁免台账带到期）。

设计要点（对应 OWASP DevSecOps 安全门的三态：pass / fail / unknown）：
  1. UNKNOWN 不算通过：扫描没跑出结果、结果不可解析，一律红。
  2. 基线棘轮：`.github/lgd-baseline.json` 冻结"存量 P0"，只有**新增** P0 才阻断。
  3. 扫描范围：`.github/lgd-gate.json` 的 exclude 用于排除"检测器自身源码"这类必然自伤路径
     （否则 scanner 会把自己规则表里的攻击样例当成真发现）。
  4. 豁免台账：`.github/lgd-gate-allowlist.json` 每条必须有 rule/file/owner/reason/expires，
     过期即红——把"临时放过"变成有主有期的事，而不是 workflow 里一个 `|| true`。
  5. 报告与阻断分离：SARIF/JSON 全量产出；阻断只看 gate.json 的 verdict。

子命令：
  report    体检 + 出 gate.json（不因发现而失败，UNKNOWN 也不在此判）—— CI 的"报告段"
  verdict   读 gate.json 作最终判定（缺文件/FAIL 即红）—— CI 的"阻断段"
  seed      生成存量 P0 基线（上线首日一次性）
  explain   只读展示 P0 分布（本地排查）
"""
import argparse
import datetime
import fnmatch
import json
import os
import subprocess
import sys

EXIT_OK, EXIT_FAIL, EXIT_USAGE = 0, 1, 2


def log(msg=""):
    print(msg, flush=True)


def die(msg):
    log("::error::" + msg)
    sys.exit(EXIT_FAIL)


def run_scanner(scanner, target, extra):
    cmd = [sys.executable, scanner, "--target", target] + extra
    p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    return p.stdout, p


def key_of(f):
    return (f.get("file", ""), f.get("rule", ""), str(f.get("line", "")), (f.get("match", "") or "")[:120])


def load_json(path, default=None):
    if not path or not os.path.exists(path):
        return default
    try:
        return json.load(open(path, encoding="utf-8"))
    except Exception as exc:
        die("JSON 不可解析：%s (%s)" % (path, exc))


def load_baseline(path):
    data = load_json(path) or {}
    return [e for e in (data.get("exemptions") or []) if isinstance(e, dict)]


def baseline_keys(entries):
    return {(e.get("file", ""), e.get("rule", ""), str(e.get("line", "")), (e.get("match", "") or "")[:120])
            for e in entries}


def load_allowlist(path):
    data = load_json(path) or {}
    return [e for e in (data.get("entries") or []) if isinstance(e, dict)]


def load_scope(path):
    data = load_json(path) or {}
    return [str(x) for x in (data.get("exclude") or [])]


def path_of(f):
    """归一化仓内相对路径：去掉前导 "./"（只去一次，别把 .github/.lgd-out 的点吃掉）。"""
    p = (f.get("file") or "").replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    return p


def apply_scope(findings, excludes):
    if not excludes:
        return findings, 0
    kept = [f for f in findings if not any(fnmatch.fnmatch(path_of(f), pat) for pat in excludes)]
    return kept, len(findings) - len(kept)


def check_allowlist(entries, today):
    bad, valid = [], []
    for e in entries:
        missing = [k for k in ("rule", "owner", "reason", "expires") if not e.get(k)]
        if missing:
            bad.append("豁免条目缺字段 %s：rule=%s file=%s" % (missing, e.get("rule"), e.get("file")))
            continue
        try:
            if datetime.date.fromisoformat(str(e["expires"])) < today:
                bad.append("豁免已过期：rule=%s file=%s owner=%s expires=%s" % (
                    e.get("rule"), e.get("file"), e.get("owner"), e.get("expires")))
                continue
        except Exception:
            bad.append("豁免 expires 非 ISO(YYYY-MM-DD)：%r" % (e.get("expires"),))
            continue
        valid.append(e)
    return bad, valid


def covered_by(finding, allow_entries):
    for e in allow_entries:
        if e.get("rule") != finding.get("rule"):
            continue
        if e.get("file") and not fnmatch.fnmatch(path_of(finding), e["file"]):
            continue
        return e
    return None


def summarize(findings):
    s = {"P0": 0, "P1": 0, "P2": 0, "P3": 0}
    for f in findings:
        lv = (f.get("level") or "").upper()
        s[lv] = s.get(lv, 0) + 1
    return s


def do_scan(scanner, target, outdir):
    os.makedirs(outdir, exist_ok=True)
    raw_path = os.path.join(outdir, "scan.raw.json")
    sarif_path = os.path.join(outdir, "scan.sarif")
    out, p = run_scanner(scanner, target, ["--json", "--context-aware"])
    if not out or not out.strip():
        return None, raw_path, sarif_path, (p.stderr or "")[:200]
    open(raw_path, "w", encoding="utf-8").write(out)
    out2, _ = run_scanner(scanner, target, ["--sarif", "--context-aware"])
    if out2:
        open(sarif_path, "w", encoding="utf-8").write(out2)
    try:
        return json.load(open(raw_path, encoding="utf-8")), raw_path, sarif_path, ""
    except Exception as exc:
        return None, raw_path, sarif_path, str(exc)


def build_report(args):
    data, raw_path, sarif_path, err = do_scan(args.scanner, args.target, args.outdir)
    excludes = load_scope(args.config) + [x for x in (args.exclude or [])]
    if data is None:
        report = {"verdict": "UNKNOWN", "error": err or "扫描无输出", "raw_json": raw_path,
                  "generated_at": datetime.datetime.now().isoformat(timespec="seconds")}
        os.makedirs(args.outdir, exist_ok=True)
        open(os.path.join(args.outdir, "gate.json"), "w", encoding="utf-8").write(
            json.dumps(report, ensure_ascii=False, indent=2))
        log("::error::扫描未产出可解析结果（UNKNOWN）：%s" % report["error"])
        return report

    findings, dropped = apply_scope(data.get("findings") or [], excludes)
    s_all = summarize(findings)
    log("engine=%s target=%s findings=%d（排除 %d 条：%s）ctx_downgraded=%s" % (
        data.get("version", "?"), args.target, len(findings), dropped,
        ",".join(excludes) or "无", data.get("context_downgraded", 0)))
    log("全量：P0=%d P1=%d P2=%d P3=%d" % (s_all["P0"], s_all["P1"], s_all["P2"], s_all["P3"]))

    base = load_baseline(args.baseline)
    bkeys = baseline_keys(base)
    p0_all = [f for f in findings if (f.get("level") or "").upper() == "P0"]
    p0_new = [f for f in p0_all if key_of(f) not in bkeys]
    log("基线：%s（%d 条）；存量 P0 命中 %d 条，新增 P0 %d 条" % (
        args.baseline if base else "未启用", len(base), len(p0_all) - len(p0_new), len(p0_new)))

    today = datetime.date.today()
    allow = load_allowlist(args.allowlist)
    bad, valid = check_allowlist(allow, today)
    uncovered = [f for f in p0_new if not covered_by(f, valid)]

    for f in p0_all[:30]:
        tag = "基线" if key_of(f) in bkeys else ("豁免" if covered_by(f, valid) else "阻断")
        log("- [P0 %s] %s @ %s:%s — %s" % (tag, f.get("rule"), path_of(f), f.get("line"),
                                            (f.get("reason") or "")[:80]))

    report = {
        "engine": data.get("version"),
        "target": args.target,
        "generated_at": datetime.datetime.now().isoformat(timespec="seconds"),
        "context_aware": bool(data.get("context_aware")),
        "exclude": excludes,
        "excluded_findings": dropped,
        "summary_all": s_all,
        "baseline": args.baseline if base else None,
        "baseline_entries": len(base),
        "p0_existing": len(p0_all) - len(p0_new),
        "p0_new": len(p0_new),
        "allowlist_entries": len(allow),
        "allowlist_bad": bad,
        "blocked": [{"rule": f.get("rule"), "file": path_of(f), "line": f.get("line")} for f in uncovered],
        "verdict": "FAIL" if (bad or uncovered) else "PASS",
        "raw_json": raw_path,
        "sarif": sarif_path,
    }
    open(os.path.join(args.outdir, "gate.json"), "w", encoding="utf-8").write(
        json.dumps(report, ensure_ascii=False, indent=2))
    for b in bad:
        log("::error::" + b)
    for f in uncovered:
        log("::error::新增 P0 未豁免：rule=%s @ %s:%s — %s" % (
            f.get("rule"), path_of(f), f.get("line"), (f.get("reason") or "")[:100]))
    log("report verdict=%s（阻断由 verdict 子命令裁定）" % report["verdict"])
    return report


def cmd_report(args):
    build_report(args)


def cmd_verdict(args):
    if not os.path.exists(args.infile):
        die("缺少 gate.json（UNKNOWN 按失败处理）：%s" % args.infile)
    data = load_json(args.infile)
    if not isinstance(data, dict):
        die("gate.json 结构非对象（UNKNOWN 按失败处理）")
    verdict = str(data.get("verdict") or "UNKNOWN").upper()
    log("verdict=%s p0_new=%s p0_existing=%s 台账问题=%d" % (
        verdict, data.get("p0_new"), data.get("p0_existing"), len(data.get("allowlist_bad") or [])))
    if verdict != "PASS":
        die("阻断：verdict=%s，blocked=%d 条（详见 %s）" % (verdict, len(data.get("blocked") or []), args.infile))
    log("PASS：无新增未豁免 P0，台账全部在有效期内")


def cmd_seed(args):
    data, raw_path, _, err = do_scan(args.scanner, args.target, args.outdir)
    if data is None:
        die("扫描未产出可解析结果（UNKNOWN）：%s" % err)
    excludes = load_scope(args.config) + [x for x in (args.exclude or [])]
    findings, dropped = apply_scope(data.get("findings") or [], excludes)
    findings = [f for f in findings if (f.get("level") or "").upper() == "P0"]
    seen, ex = set(), []
    for f in findings:
        k = key_of(f)
        if k in seen:
            continue
        seen.add(k)
        ex.append({"file": k[0], "rule": k[1], "line": k[2], "match": k[3]})
    out = {
        "_doc": ("存量 P0 冻结基线（只含 P0）。新增 P0 仍会阻断；文件位置/命中片段漂移后需重跑 seed 刷新。"
                 "生成：python tools/lgd-gate.py seed"),
        "generated_at": datetime.datetime.now().isoformat(timespec="seconds"),
        "engine": data.get("version"),
        "target": args.target,
        "exclude": excludes,
        "exemptions": ex,
    }
    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    open(args.out, "w", encoding="utf-8").write(json.dumps(out, ensure_ascii=False, indent=2))
    log("baseline 写入 %s：%d 条 P0（排除 %d 条）" % (args.out, len(ex), dropped))


def cmd_explain(args):
    data, raw_path, _, err = do_scan(args.scanner, args.target, args.outdir)
    if data is None:
        die("扫描未产出可解析结果（UNKNOWN）：%s" % err)
    excludes = load_scope(args.config) + [x for x in (args.exclude or [])]
    findings, dropped = apply_scope(data.get("findings") or [], excludes)
    s = summarize(findings)
    log("全量 P0=%d P1=%d P2=%d P3=%d（排除 %d 条：%s）" % (
        s["P0"], s["P1"], s["P2"], s["P3"], dropped, ",".join(excludes) or "无"))
    buckets = {}
    for f in findings:
        if (f.get("level") or "").upper() != "P0":
            continue
        parts = path_of(f).split("/")
        top = parts[1] if parts and parts[0] == "." and len(parts) > 1 else (parts[0] if parts else "?")
        buckets[top] = buckets.get(top, 0) + 1
    for k, v in sorted(buckets.items(), key=lambda x: -x[1]):
        log("  P0 %-28s %d" % (k, v))


def main():
    ap = argparse.ArgumentParser(description="LGD scanner 判定外壳")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(p):
        p.add_argument("--scanner", default="tools/lgd-scanner.py")
        p.add_argument("--target", default=".")
        p.add_argument("--outdir", default=".lgd-out")
        p.add_argument("--config", default=".github/lgd-gate.json", help="扫描范围配置（exclude）")
        p.add_argument("--exclude", action="append", default=[], help="追加排除 glob")

    r = sub.add_parser("report", help="体检并写 gate.json（不判红绿）")
    common(r)
    r.add_argument("--baseline", default=".github/lgd-baseline.json")
    r.add_argument("--allowlist", default=".github/lgd-gate-allowlist.json")
    r.set_defaults(func=cmd_report)

    v = sub.add_parser("verdict", help="读 gate.json 作最终判定")
    v.add_argument("--in", dest="infile", default=".lgd-out/gate.json")
    v.set_defaults(func=cmd_verdict)

    s = sub.add_parser("seed", help="生成存量 P0 基线")
    common(s)
    s.add_argument("--out", default=".github/lgd-baseline.json")
    s.set_defaults(func=cmd_seed)

    e = sub.add_parser("explain", help="只读展示 P0 分布")
    common(e)
    e.set_defaults(func=cmd_explain)

    args = ap.parse_args()
    if args.cmd in ("report", "seed", "explain") and not os.path.exists(args.scanner):
        log("::error::找不到 scanner：%s" % args.scanner)
        sys.exit(EXIT_USAGE)
    args.func(args)


if __name__ == "__main__":
    main()
