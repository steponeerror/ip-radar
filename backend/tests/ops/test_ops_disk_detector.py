"""盘账本探测器(T35,#2221 父票 #2195;设计 scale-1000 §8,只报)。

钉住契约(接缝见 task-T35 §3.2):
- 数据目录已分配字节 / 60 GB 线 ratio ≥ 0.8 → medium 条目
  (probe_class=disk_usage / error_signature=data_gt_80pct /
  action=review_disk_ledger / cause_group=capacity);ratio ≥ 1.0 →
  high(error_signature=data_over_limit);线下不开条目(无证据即无话),
  回 None;
- 幂等由条目库保证:同 dedup_key 在飞不双开,第二次 created is False;
- capacity 在 CAUSE_GROUPS 且不进 _ops_autoclose.AUTO_CLOSE_CAUSE_GROUPS
  (只报 = 人裁终局);
- 账本量不全(complete=false,r1 评审 P1):线下不开条目但 warning
  留痕;过线条目标注「占用是下界」(原语 2);
- 只写 ops 树,不碰数据目录其它任何文件(只报自证;通知链的
  alerts.db 除外,测试 6 已移出);
- 产条后经 _ops_notify.item_created 通知(带 dedup_key)。

ledger_fn 用闭包返回固定字典(键照合入版 _disk_ledger.ledger);impact /
summary 的具体措辞不逐字断言(只钉 summary 以「# 待审:」起)。
"""
import yaml
import pytest


@pytest.fixture
def ops_env(tmp_path, monkeypatch):
    """ops 树 + alerts.db 落 tmp(test_ops_retire_line 同型)。"""
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("IP_RADAR_ALERTS_DB", str(tmp_path / "alerts.db"))
    return tmp_path


@pytest.fixture
def mod():
    import ipdb._ops_detectors as ops_detectors
    return ops_detectors


def _read_items(ops_env) -> list[dict]:
    d = ops_env / "ops" / "items"
    if not d.is_dir():
        return []
    out = []
    for p in sorted(d.glob("*.md")):
        text = p.read_text(encoding="utf-8")
        assert text.startswith("---\n")
        end = text.find("\n---\n", 4)
        out.append(yaml.safe_load(text[4:end]))
    return out


def _fake_ledger(ratio, total_limit=60 << 30, complete=True, gaps=0):
    """固定账本字典闭包(键照合入版 _disk_ledger.ledger;数值只填探测器读的键);
    complete / gaps 是 r1 评审 P1 的缝(量不全面)。"""
    data_bytes = int(total_limit * ratio)

    def fn(limit_bytes=total_limit):
        return {
            "root": "/data",
            "generated_at": "2027-01-01T00:00:00+00:00",
            "limit_bytes": limit_bytes,
            "bytes": data_bytes,
            "entries": 3,
            "hardlinked_inodes": 0,
            "ratio": data_bytes / limit_bytes,
            "headroom_bytes": limit_bytes - data_bytes,
            "fs_total_bytes": 100 << 30,
            "fs_used_bytes": 50 << 30,
            "fs_free_bytes": 50 << 30,
            "complete": complete,
            "unmeasured": ([{"path": f"/data/gone-{i}", "error": "[Errno 2] x"}
                            if i == 0 else f"/data/gone-{i}"
                            for i in range(gaps)]),
            "categories": {"source_v4": {"bytes": data_bytes, "entries": 3}},
            "residue": {"bytes": 0, "entries": 0, "top": []},
        }

    return fn


# ── 1. 线下不开条目 ──────────────────────────────────────────

def test_below_line_no_item(mod, ops_env):
    res = mod.run_disk_detector(ledger_fn=_fake_ledger(0.08))
    assert res is None
    assert _read_items(ops_env) == []


# ── 2. ≥ 0.8 开 medium 条目 ──────────────────────────────────

def test_warn_line_opens_medium_item(mod, ops_env):
    res = mod.run_disk_detector(ledger_fn=_fake_ledger(0.85))
    assert res["created"] is True
    items = _read_items(ops_env)
    assert len(items) == 1
    fm = items[0]
    assert fm["dedup_key"] == {
        "source": "disk_ledger",
        "probe_class": "disk_usage",
        "error_signature": "data_gt_80pct",
    }
    assert fm["severity"] == "medium"
    assert fm["cause_group"] == "capacity"
    assert fm["action"] == "review_disk_ledger"
    assert fm["status"] == "active"
    ev = fm["evidence"]
    for key in ("categories", "residue", "observed_at", "ledger_seconds",
                "data_bytes", "limit_bytes", "ratio", "headroom_bytes",
                "fs_total_bytes", "fs_used_bytes", "fs_free_bytes"):
        assert key in ev, key


# ── 3. ≥ 1.0 开 high 条目 ────────────────────────────────────

def test_over_limit_opens_high_item(mod, ops_env):
    mod.run_disk_detector(ledger_fn=_fake_ledger(1.2))
    items = _read_items(ops_env)
    assert len(items) == 1
    fm = items[0]
    assert fm["dedup_key"]["error_signature"] == "data_over_limit"
    assert fm["severity"] == "high"


# ── 4. 幂等:同因在飞不双开 ──────────────────────────────────

def test_idempotent_while_open(mod, ops_env):
    fn = _fake_ledger(0.85)
    first = mod.run_disk_detector(ledger_fn=fn)
    second = mod.run_disk_detector(ledger_fn=fn)
    assert len(_read_items(ops_env)) == 1
    assert second["created"] is False


# ── 5. capacity 在闭集、不进自动关集(冻结表测试) ────────────

def test_capacity_in_cause_groups_not_autoclose():
    import ipdb._ops_detectors as d
    import ipdb._ops_autoclose as ac
    assert "capacity" in d.CAUSE_GROUPS
    assert "capacity" not in ac.AUTO_CLOSE_CAUSE_GROUPS


# ── 6. 只写 ops 树(只报自证) ────────────────────────────────

def test_detector_touches_only_ops_tree(mod, ops_env, monkeypatch):
    # alerts.db 指到数据目录外:除通知链的 alerts.db(本测试移出,
    # 那是既有通知基建的写)之外,探测器自己的写面只有 ops 树。
    monkeypatch.setenv("IP_RADAR_ALERTS_DB", str(ops_env.parent / "state.db"))
    (ops_env / "a.csv").write_bytes(b"x" * 65536)
    lmdb = ops_env / "a.csv.lmdb.1"
    lmdb.mkdir()
    (lmdb / "data.mdb").write_bytes(b"y" * 65536)
    before = {str(p.relative_to(ops_env)): p.stat().st_mtime_ns
              for p in ops_env.rglob("*")}

    res = mod.run_disk_detector(limit_bytes=4096)   # 真 ledger_fn:65536+ / 4096 > 1
    assert res is not None and res["created"] is True

    after_names = {str(p.relative_to(ops_env)) for p in ops_env.rglob("*")}
    for rel, mtime in before.items():
        p = ops_env / rel
        assert p.stat().st_mtime_ns == mtime, rel
    new_names = after_names - set(before)
    assert all(n.split("/", 1)[0] == "ops" for n in new_names), new_names
    items = _read_items(ops_env)
    assert len(items) == 1
    assert items[0]["dedup_key"]["error_signature"] == "data_over_limit"


# ── 7. 通知链:产条后带 dedup_key 喂 _ops_notify ─────────────

def test_notify_called_with_dedup_key(mod, ops_env, monkeypatch):
    import ipdb._ops_notify as notify
    seen = []
    monkeypatch.setattr(notify, "item_created",
                        lambda res, extra: seen.append(extra))
    mod.run_disk_detector(ledger_fn=_fake_ledger(0.85))
    assert len(seen) == 1
    assert seen[0]["dedup_key"]["probe_class"] == "disk_usage"
    assert seen[0]["dedup_key"]["source"] == "disk_ledger"


# ── 8. 账本量不全 · 线下:不开条目但不静默(r1 评审 P1,先红) ──

def test_below_line_with_gaps_warns_no_item(mod, ops_env, caplog):
    """complete=false 且线下:无证据不开条目(无证据即无话),但打
    warning 留痕(原语 2「无证据 ≠ 清白」,T34 契约「不静默」)。"""
    import logging
    with caplog.at_level(logging.WARNING, logger="ipdb._ops_detectors"):
        res = mod.run_disk_detector(
            ledger_fn=_fake_ledger(0.08, complete=False, gaps=2))
    assert res is None
    assert _read_items(ops_env) == []
    assert any("量不全" in r.getMessage() and "2" in r.getMessage()
               and "/data/gone-0" in r.getMessage()   # 路径带前 3 条(r2 评审 P3;dict gap 取 path 字段)
               and "Errno" not in r.getMessage()      # 字典 repr 不进日志(三审 P2-B 变异钉子)
               for r in caplog.records), [r.getMessage() for r in caplog.records]


# ── 9. 账本量不全 · 过线:条目标注「占用是下界」(r1 评审 P1,先红) ──

def test_over_line_with_gaps_marks_lower_bound(mod, ops_env):
    """complete=false 且过线:照开条目,但 evidence 带 complete /
    unmeasured_count,summary 标注缺口与下界(原语 2)。"""
    mod.run_disk_detector(ledger_fn=_fake_ledger(1.2, complete=False, gaps=3))
    items = sorted((ops_env / "ops" / "items").glob("*.md"))
    text = items[0].read_text(encoding="utf-8")
    fm_text = text[text.find("\n---\n", 4) + 5:]
    assert "complete: false" in text
    assert "unmeasured_count: 3" in text
    assert "unmeasured_top" in text   # 前 5 条路径(r2 评审 P3,照 residue.top 口径)
    assert "/data/gone-0" in text and "'error'" not in text  # dict gap 取 path,不落字典 repr(OCR-2321-2)
    assert "Errno" not in text   # 同上:repr 痕迹不进证据(三审 P2-B 变异钉子)
    assert "缺口 3 项" in fm_text
    assert "下界" in fm_text
    assert "(账本有缺口 3 项,下界)" in text   # impact(frontmatter)也带下界标注(r2 评审 P2)


# ── 10. 过线 impact 写「已超」,不写负余量(r1 评审 OCR-2321-2,先红) ──

def test_over_line_impact_says_exceeded(mod, ops_env):
    mod.run_disk_detector(ledger_fn=_fake_ledger(1.2))
    impact = _read_items(ops_env)[0]["impact"]
    assert "已超 60 GB 线" in impact
    assert "-3" not in impact and "离 60 GB 线 -" not in impact
