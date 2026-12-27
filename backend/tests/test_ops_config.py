"""运营 agent 配置面(票 #140 立,票 #143 多供应商扩面,TDD 红先行)。

钉住契约(期望值取自独立真源,不从被测模块导入常量防套套逻辑):

- 配置文件 = ops 树 agent-config.json(字段 model_health/model_discover/
  api_keys{providerId:key};旧 zai_api_key 兼容读 alias,api_keys 赢);原子写
  沿 _ops_store 基座;缺文件 = 未配置(GET 零副作用,不建文件);
- 模型值 = qualified "provider/model"(裸值=缺省 provider zai-coding-cn,#140
  既有盘上值向后兼容);校验闭集 = 动态目录(node 子调用 dump,经
  IP_RADAR_OPS_CATALOG_CMD 测试面注入假 dump),dump 失败兜底 #140 五值闭集
  (catalog_source=fallback 显式标注);PUT 未知 provider/模型 422,先校验后
  落盘(坏入参零写);
- key 永不回显:GET/PUT 出参 api_keys/tool_keys 只 {configured, tail4[, from]}
  (api_keys 恒带 from;tool_keys 无 from,但 #960 修批 P2-5:github 槽盘上未配置而
  env 有 GH_TOKEN 时回 env 只读行 from="env"——Q18 先例;沿 TokenStatus 先例);响应/错误消息绝无完整 key;api_keys 空串/缺省 = 保持
  不改(无清除面);tool_keys 值非空校验(空串 422;槽闭集 {jina},PR3a);
- 优先级链:配置 > 进程 effective env > models.mjs 缺省(env 兜底链不动);
- 目录缓存 TTL:同窗两次 status 只 dump 一次;single-flight(冷窗并发只起
  一个 dump,#1789)与失败兜底负缓存(TTL 30s,时钟经 catalog(now=) 注入);
- 坏文件显式报错不静默(非法 JSON/非映射/字段非 str/api_keys 非映射 →
  RuntimeError → GET/PUT 500;无证据≠清白,不伪装成未配置);
- admin 鉴权沿 P2/P3 _ADMIN_DEPS 惯例(匿名 401)。

spawn 注入(OPS_MODEL_*(qualified 透传)/ZAI_CODING_CN_API_KEY/OPS_AUTH 物化
auth.json,每次 spawn 现读=改完即生效)在 test_ops_rounds.py 用假 agent 真过
spawn 层钉。
"""

import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from tests._wait import wait_until

# ── 冻结件期望值(独立真源)──
# 兜底目录 = pi-ai 1.10.0 实测闭集三值(2026-12-21 #1726 lockfile 升级复测,
# 动态目录失败时的闭集)
FALLBACK_CATALOG = {"zai-coding-cn": ["glm-5.3", "glm-5.3-flash", "glm-5.4"]}
# models.mjs DEFAULTS 逐字(独立抄录,不导入被测模块;裸值归 zai)
DEFAULT_HEALTH = "zai-coding-cn/glm-5.3-flash"
DEFAULT_DISCOVER = "zai-coding-cn/glm-5.3"
CONFIG_FILE = "agent-config.json"

# 假目录 dump(测试注入;两家 + 跨家同名模型,钉 provider 作用域)
FAKE_CATALOG = {
    "zai-coding-cn": [
        {"id": "glm-5.3", "name": "GLM-5.3", "cost": {"input": 1.4, "output": 4.4, "cacheRead": 0.26, "cacheWrite": 0}},
        {"id": "glm-5.3-flash", "name": "GLM-5.3-Flash", "cost": None},
    ],
    "fake-prov": [
        {"id": "glm-5.3", "name": "同名家", "cost": None},
        {"id": "fake-7b", "name": "Fake 7B", "cost": {"input": 0.1, "output": 0.2, "cacheRead": 0, "cacheWrite": 0}},
    ],
}


@pytest.fixture
def cfg():
    """被测模块(RED 相位 = 模块不存在,逐测试失败而非收集错误;P1 同型)。"""
    import ipdb._ops_config as ops_config
    return ops_config


@pytest.fixture
def ops_env(tmp_path, monkeypatch):
    """ops 树落 tmp;剥掉三类 effective env(开发机 .env 可能灌 zai key,
    剥净保证「未配置」基线确定);目录缓存清零(模块级缓存在测试间会串)。"""
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    for var in ("ZAI_CODING_CN_API_KEY", "OPS_MODEL_HEALTH", "OPS_MODEL_DISCOVER",
                "GH_TOKEN", "GITHUB_TOKEN"):  # #960 修批 P2-5:github env 兜底行剥净,基线确定
        monkeypatch.delenv(var, raising=False)
    import ipdb._ops_config as ops_config
    monkeypatch.setattr(ops_config, "_catalog_cache", {"at": None, "data": None, "source": None})
    return tmp_path


@pytest.fixture
def fake_catalog(tmp_path, monkeypatch, ops_env):
    """假 dump 脚本:吐 FAKE_CATALOG;调用次数落 hits 文件(TTL 断言面)。"""
    script = tmp_path / "fake-catalog.py"
    script.write_text(
        "import sys\n"
        "open(sys.argv[1], 'a').write('x')\n"
        # 嵌双层 json.dumps(串字面量,Python 源安全;单层会把 null/true 写成裸名)
        f"print({json.dumps(json.dumps(FAKE_CATALOG))})\n", encoding="utf-8")
    hits = tmp_path / "catalog-hits"
    monkeypatch.setenv("IP_RADAR_OPS_CATALOG_CMD", f"{sys.executable} {script} {hits}")
    return hits


def _plant(ops_env: Path, cfg: dict) -> Path:
    """直接落配置文件(独立于被测模块的写入面)。"""
    (ops_env / "ops").mkdir(parents=True, exist_ok=True)
    p = ops_env / "ops" / CONFIG_FILE
    p.write_text(json.dumps(cfg, ensure_ascii=False), encoding="utf-8")
    return p


def _fallback_shape(cat: dict) -> dict:
    """兜底目录的 dump 形状(id/name/cost 三键,cost=None——后端手抄不带价)。"""
    return {pid: [{"id": i, "name": i, "cost": None} for i in ids]
            for pid, ids in cat.items()}


# ── A. 存取面(_ops_config)──────────────────────────────────────────


def test_status_absent_config_defaults_and_dynamic_catalog(cfg, ops_env, fake_catalog):
    """缺文件 = 未配置:模型回落 models.mjs 缺省(qualified 归一)、api_keys 空、
    catalog = 动态 dump、catalog_source=dynamic;GET 语义零副作用(不建文件)。"""
    st = cfg.status()
    assert st["model_health"] == DEFAULT_HEALTH
    assert st["model_discover"] == DEFAULT_DISCOVER
    assert st["api_keys"] == {}
    assert st["catalog"] == FAKE_CATALOG
    assert st["catalog_source"] == "dynamic"
    assert not (ops_env / "ops" / CONFIG_FILE).exists()


def test_status_catalog_ttl_cache_single_dump(cfg, ops_env, fake_catalog):
    """同 TTL 窗两次 status 只 dump 一次(调用计数恒 1)。"""
    cfg.status()
    cfg.status()
    assert fake_catalog.read_text(encoding="utf-8") == "x"


def test_status_catalog_failure_falls_back_closed_set(cfg, ops_env, monkeypatch):
    """dump 失败(node 缺失/cmd 炸)→ 兜底闭集(pi-ai 1.10.0 实测三值)+ catalog_source=
    fallback;校验门同用兜底目录(zai 可配、别家 422)。"""
    monkeypatch.setenv("IP_RADAR_OPS_CATALOG_CMD", f"{sys.executable} -c 'import sys; sys.exit(3)'")
    st = cfg.status()
    assert st["catalog"] == _fallback_shape(FALLBACK_CATALOG)
    assert st["catalog_source"] == "fallback"
    cfg.update(model_health="glm-5.4")  # 兜底目录内 zai 裸值可配
    with pytest.raises(ValueError):
        cfg.update(model_health="anthropic/claude-x")


def test_catalog_timeout_knob_default_clamp(cfg, monkeypatch):
    """超时帽可配(#1775):未设/空串/非数/非有限数(nan/inf) = 缺省 30s;
    数值夹 [30,120](低于下限抬到 30,高于上限压到 120——冷窗口恒超时的教训,
    帽只许更大)。"""
    monkeypatch.delenv("IP_RADAR_OPS_CATALOG_TIMEOUT_S", raising=False)
    assert cfg._catalog_timeout_s() == 30.0
    for raw, want in (("45", 45.0), ("5", 30.0), ("999", 120.0),
                      ("abc", 30.0), ("  ", 30.0),
                      ("nan", 30.0), ("inf", 30.0)):  # 评审 P2-4:非有限数不伪装 120
        monkeypatch.setenv("IP_RADAR_OPS_CATALOG_TIMEOUT_S", raw)
        assert cfg._catalog_timeout_s() == want, raw


def test_catalog_timeout_expired_hits_fallback(cfg, ops_env, monkeypatch):
    """dump 超时仍走既有兜底(#1775,评审 P1-1):假 subprocess.run 抛
    TimeoutExpired(SubprocessError 子类,与 cmd 炸同分支)→ 兜底闭集 +
    catalog_source=fallback 显式标注;毫秒级,不真睡。"""
    monkeypatch.setenv("IP_RADAR_OPS_CATALOG_TIMEOUT_S", "45")

    def fake_run(*args, **kwargs):
        raise subprocess.TimeoutExpired(args[0], kwargs["timeout"])

    monkeypatch.setattr(cfg.subprocess, "run", fake_run)
    st = cfg.status()
    assert st["catalog"] == _fallback_shape(FALLBACK_CATALOG)
    assert st["catalog_source"] == "fallback"


def test_catalog_negative_cache_counts_from_failure_not_from_start(cfg, ops_env, monkeypatch):
    """负缓存从失败那一刻起算(PR #1903 评审 P1-1):假 dump 睡 0.3 秒后超时,
    负缓存 TTL 调到 0.2 秒;失败后 0.25 秒再来一查必须命中负缓存、不起第二个
    dump。旧实现拿进锁前的时刻当起点 → 写入即过期 → 第二个 dump(此断言红)。"""
    calls = []
    dump_armed = threading.Event()
    dump_release = threading.Event()
    dump_entered_at = []

    def fake_run(*args, **kwargs):
        calls.append(1)
        dump_entered_at.append(time.monotonic())
        dump_armed.set()
        # 握手:原 sleep(0.3) 怕错过的窗口 = dump 真实耗时要超过「第二次
        # 查询的 0.25s 偏移减 TTL 0.2s」的下限(0.05s),负缓存起点才落得
        # 进第二次查询之前;现在主线程量着实耗过下限才放行,不靠固定秒数。
        dump_release.wait(10)
        raise subprocess.TimeoutExpired(args[0], kwargs["timeout"])

    monkeypatch.setattr(cfg.subprocess, "run", fake_run)
    t0 = 1000.0
    out = []
    first = threading.Thread(target=lambda: out.append(
        cfg.catalog(now=t0, fallback_ttl=0.2)), daemon=True)
    first.start()
    assert dump_armed.wait(5), "假 dump 未进入(首个 catalog 没走到 subprocess)"
    # 放行条件 = dump 实耗 ≥ 0.1s(下限 0.05s 的两倍富余);没有这扇窗,
    # 负缓存起点落不进 0.25s 偏移之内,第二个 dump 必然被起(确定性红)。
    assert wait_until(lambda: time.monotonic() - dump_entered_at[0] >= 0.1,
                      timeout=5, msg="dump 实耗未过 0.1s 下限"), "替身实耗不足"
    dump_release.set()
    first.join(10)
    assert not first.is_alive(), "首个 catalog 未在时限内返回"
    data, source = out[0]
    assert source == "fallback" and len(calls) == 1
    data, source = cfg.catalog(now=t0 + 0.25, fallback_ttl=0.2)
    assert source == "fallback" and data == _fallback_shape(FALLBACK_CATALOG)
    assert len(calls) == 1  # 命中负缓存:失败后 0.25 秒 < 0.3 秒起点偏移 + TTL 之外


def test_catalog_timeout_value_passed_to_subprocess(cfg, ops_env, monkeypatch):
    """旋钮真被 catalog() 消费(#1775,评审 P1-1):env 设 45 → 传给
    subprocess.run 的 timeout 就是 45.0(接线证据;旧硬编码 15.0 时代此断言红)。
    假 run 记下 timeout 并回成功 dump → 走动态路径。"""
    monkeypatch.setenv("IP_RADAR_OPS_CATALOG_TIMEOUT_S", "45")
    seen = {}

    def fake_run(*args, **kwargs):
        seen["timeout"] = kwargs["timeout"]
        return subprocess.CompletedProcess(args[0], returncode=0,
                                           stdout=json.dumps(FAKE_CATALOG))

    monkeypatch.setattr(cfg.subprocess, "run", fake_run)
    data, source = cfg.catalog()
    assert seen["timeout"] == 45.0
    assert source == "dynamic"
    assert data == FAKE_CATALOG


# ── #1789:冷窗口 single-flight + 兜底负缓存 ──────────────────────────


def test_catalog_single_flight_concurrent_calls_one_dump(cfg, ops_env, tmp_path, monkeypatch):
    """冷窗口 N 路并发 catalog() 只起 1 个 dump 子进程、N 路拿到同一份结果
    (#1789):假 dump 会睡 0.5s(模拟慢盘冷读);single-flight = 锁护到
    subprocess.run 之后,并发跟随者等首个结果、命中暖缓存。"""
    script = tmp_path / "slow-catalog.py"
    script.write_text(
        "import time, sys\n"
        "open(sys.argv[1], 'a').write('x')\n"
        "time.sleep(0.5)\n"
        f"print({json.dumps(json.dumps(FAKE_CATALOG))})\n", encoding="utf-8")
    hits = tmp_path / "catalog-hits"
    monkeypatch.setenv("IP_RADAR_OPS_CATALOG_CMD", f"{sys.executable} {script} {hits}")
    results: list = []

    def call():
        results.append(cfg.catalog())

    gate = threading.Barrier(8)  # 8 路真相遇(评审 P2-1:不靠时序碰运气)

    def call_gated():
        gate.wait(timeout=10)
        call()

    threads = [threading.Thread(target=call_gated) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert hits.read_text(encoding="utf-8") == "x"  # 只调起 1 个子进程
    assert results == [(FAKE_CATALOG, "dynamic")] * 8  # 同一份结果


def test_catalog_followers_get_fallback_after_first_fails(cfg, ops_env, monkeypatch):
    """首个调用方失败后,锁上排队的跟随者拿到兜底、不起 dump(评审 P2-1):
    假 dump 睡 0.2s 后抛 OSError;3 路在 barrier 相遇,只起 1 个 dump、3 路
    都是 fallback。"""
    calls = []
    dump_armed = threading.Event()
    dump_release = threading.Event()

    def fake_run(*args, **kwargs):
        calls.append(1)
        dump_armed.set()
        # 握手:原 sleep(0.2) 怕错过的窗口 = 跟随者已排在锁上、首个 dump
        # 还没返回;现在主线程看到替身进入(首路持锁、跟随者压在锁上)才
        # 放行,场景次序不靠 0.2 秒的墙钟余量。
        dump_release.wait(10)
        raise OSError("disk")

    monkeypatch.setattr(cfg.subprocess, "run", fake_run)
    results: list = []
    gate = threading.Barrier(3)

    def call():
        gate.wait(timeout=10)
        results.append(cfg.catalog())

    threads = [threading.Thread(target=call) for _ in range(3)]
    for t in threads:
        t.start()
    assert dump_armed.wait(5), "假 dump 未进入(锁上没有首个调用方)"
    dump_release.set()
    for t in threads:
        t.join(10)
    assert len(calls) == 1
    assert all(src == "fallback" for _, src in results) and len(results) == 3


def test_catalog_uncaught_exception_releases_lock(cfg, ops_env, monkeypatch):
    """首个调用方抛未捕获异常(非 OSError/SubprocessError/ValueError)后锁已
    释放、下一路能继续(评审 P2-1):第一路 RuntimeError 穿出 with 放锁;
    第二路 dump 成功走动态。"""
    state = {"boom": True}

    def fake_run(*args, **kwargs):
        if state["boom"]:
            raise RuntimeError("boom")
        return subprocess.CompletedProcess(args[0], returncode=0,
                                           stdout=json.dumps(FAKE_CATALOG))

    monkeypatch.setattr(cfg.subprocess, "run", fake_run)
    with pytest.raises(RuntimeError):
        cfg.catalog()
    state["boom"] = False
    data, source = cfg.catalog()
    assert source == "dynamic" and data == FAKE_CATALOG


def test_catalog_failure_negative_cache_retries_after_ttl(cfg, ops_env, tmp_path, monkeypatch):
    """dump 失败的兜底结果进负缓存(TTL 30s,#1789):窗内再调不起子进程
    (PUT 校验门经 catalog() 同吃负缓存);过 TTL 后重试。时钟经 catalog()
    的 now 参数注入(测试缝,缺省 None = time.monotonic(),生产行为不变;
    不 patch 私名,patch 基线不涨)。"""
    script = tmp_path / "fail-catalog.py"
    script.write_text(
        "import sys\n"
        "open(sys.argv[1], 'a').write('x')\n"
        "sys.exit(3)\n", encoding="utf-8")
    hits = tmp_path / "catalog-hits"
    monkeypatch.setenv("IP_RADAR_OPS_CATALOG_CMD", f"{sys.executable} {script} {hits}")
    t0 = time.monotonic()
    cat, src = cfg.catalog(now=t0)
    assert (cat, src) == (_fallback_shape(FALLBACK_CATALOG), "fallback")
    assert hits.read_text(encoding="utf-8") == "x"
    # 30 秒窗内:不再起子进程;PUT(update→catalog)路径行为不变、同吃负缓存
    # (update 走真实时钟,此刻 ≈ t0,仍在窗内)
    assert cfg.catalog(now=t0 + 29.9)[1] == "fallback"
    assert hits.read_text(encoding="utf-8") == "x"
    cfg.update(model_health="glm-5.4")
    assert hits.read_text(encoding="utf-8") == "x"
    # 过 TTL:重试(又起一个子进程)
    assert cfg.catalog(now=t0 + 30.5)[1] == "fallback"
    assert hits.read_text(encoding="utf-8") == "xx"


def test_update_qualified_and_bare_roundtrip(cfg, ops_env, fake_catalog):
    """qualified 落盘回读;裸值归一为 zai qualified(盘上单拼写);跨家同名
    模型按 provider 各自可配。"""
    st = cfg.update(model_health="fake-prov/glm-5.3", model_discover="glm-5.3-flash")
    assert st["model_health"] == "fake-prov/glm-5.3"
    assert st["model_discover"] == "zai-coding-cn/glm-5.3-flash"  # 裸值归一
    disk = json.loads((ops_env / "ops" / CONFIG_FILE).read_text(encoding="utf-8"))
    assert disk["model_health"] == "fake-prov/glm-5.3"
    assert disk["model_discover"] == "zai-coding-cn/glm-5.3-flash"


def test_update_rejects_unknown_before_write(cfg, ops_env, fake_catalog):
    """目录外模型 422 面(ValueError):未知 provider / provider 内未知模型 /
    空串;写前门:坏入参零写(文件不落地)。"""
    for bad in ("no-such-prov/foo", "fake-prov/no-such-model", "gpt-4o", ""):
        with pytest.raises(ValueError):
            cfg.update(model_health=bad)
        with pytest.raises(ValueError):
            cfg.update(model_discover=bad)
    assert not (ops_env / "ops" / CONFIG_FILE).exists()


def test_update_rejects_unknown_model_message_lists_provider_ids(cfg, ops_env, fake_catalog):
    """422 消息带该家目录可读(前 8 型),不带别家(id 撞家时能定位)。"""
    with pytest.raises(ValueError) as ei:
        cfg.update(model_health="fake-prov/no-such-model")
    assert "fake-prov/no-such-model" in str(ei.value)
    assert "fake-7b" in str(ei.value)


def test_update_api_keys_persists_and_reports_tail4(cfg, ops_env, fake_catalog):
    """api_keys 逐家写:盘上 {providerId:key};出参只 configured+tail4,全家
    JSON 无完整 key;部分更新未涉家保留。"""
    st = cfg.update(api_keys={"fake-prov": "sk-live-AAAA", "zai-coding-cn": "sk-zai-BBBB"})
    assert st["api_keys"] == {
        "fake-prov": {"configured": True, "tail4": "AAAA", "from": "config"},
        "zai-coding-cn": {"configured": True, "tail4": "BBBB", "from": "config"},
    }
    assert "sk-live-AAAA" not in json.dumps(st, ensure_ascii=False)
    disk = json.loads((ops_env / "ops" / CONFIG_FILE).read_text(encoding="utf-8"))
    assert disk["api_keys"] == {"fake-prov": "sk-live-AAAA", "zai-coding-cn": "sk-zai-BBBB"}
    cfg.update(api_keys={"third-prov": "sk-3-CCCC"})
    st = cfg.status()
    assert st["api_keys"]["fake-prov"]["tail4"] == "AAAA"  # 未涉家保留
    assert st["api_keys"]["third-prov"]["tail4"] == "CCCC"


def test_update_blank_key_keeps_current(cfg, ops_env, fake_catalog):
    """key 空串/纯空白 = 该家保持不改(沿票面:无清除面);缺省 dict = 整体不动。"""
    cfg.update(api_keys={"fake-prov": "sk-first-AAAA"})
    cfg.update(api_keys={"fake-prov": "", "zai-coding-cn": "   "})
    st = cfg.status()
    assert st["api_keys"] == {"fake-prov": {"configured": True, "tail4": "AAAA", "from": "config"}}
    disk = json.loads((ops_env / "ops" / CONFIG_FILE).read_text(encoding="utf-8"))
    assert disk["api_keys"] == {"fake-prov": "sk-first-AAAA"}


def test_update_rejects_bad_api_keys_without_echo(cfg, ops_env, fake_catalog):
    """provider id 形状坏 / key 超长 → ValueError,消息不回带 key 值;坏入参零写。"""
    long_key = "k" * 513
    with pytest.raises(ValueError) as ei:
        cfg.update(api_keys={"Bad_Provider": "sk-x"})
    assert "Bad_Provider" in str(ei.value)  # provider 名可回(非密)
    with pytest.raises(ValueError) as ei2:
        cfg.update(api_keys={"fake-prov": long_key})
    assert long_key not in str(ei2.value)
    assert not (ops_env / "ops" / CONFIG_FILE).exists()


def test_update_tool_keys_persists_and_masks(cfg, ops_env, fake_catalog):
    """PR3a 发现通道扩槽:tool_keys={jina:key} 写盘往返;出参只 configured+
    tail4(同 api_keys 遮蔽面);未涉字段保留。"""
    st = cfg.update(tool_keys={"jina": "jina-live-KEY9988"})
    assert st["tool_keys"] == {"jina": {"configured": True, "tail4": "9988"}}
    assert "jina-live-KEY9988" not in json.dumps(st, ensure_ascii=False)
    disk = json.loads((ops_env / "ops" / CONFIG_FILE).read_text(encoding="utf-8"))
    assert disk["tool_keys"] == {"jina": "jina-live-KEY9988"}
    cfg.update(api_keys={"fake-prov": "sk-x-AAAA"})  # 未涉字段保留
    assert cfg.status()["tool_keys"]["jina"]["tail4"] == "9988"


def test_update_rejects_bad_tool_keys_without_echo(cfg, ops_env, fake_catalog):
    """值空串/纯空白 = 422(非空校验,与 api_keys「空=保持不改」不同——票面
    明写);槽外 id = 422(防拼写静默失效);超长拒;坏入参零写;消息不回带 key 值。"""
    for bad in ("", "   "):
        with pytest.raises(ValueError) as ei:
            cfg.update(tool_keys={"jina": bad})
        assert "非空" in str(ei.value)
    with pytest.raises(ValueError) as ei2:
        cfg.update(tool_keys={"unknown-tool": "sk-x"})
    assert "unknown-tool" in str(ei2.value)  # 槽名可回(非密)
    long_key = "j" * 513
    with pytest.raises(ValueError) as ei3:
        cfg.update(tool_keys={"jina": long_key})
    assert long_key not in str(ei3.value)
    assert not (ops_env / "ops" / CONFIG_FILE).exists()  # 坏入参零写


def test_update_tool_keys_github_slot(cfg, ops_env, fake_catalog):
    """#958 设置页 GitHub token 槽:tool_keys={github:key} 写盘往返;出参只
    configured+tail4(遮蔽面同 jina);未涉槽(jina)不受影响。"""
    cfg.update(tool_keys={"jina": "jina-live-KEY9988"})
    st = cfg.update(tool_keys={"github": "ghp_live-KEY9988"})
    assert st["tool_keys"] == {"jina": {"configured": True, "tail4": "9988"},
                               "github": {"configured": True, "tail4": "9988"}}
    assert "ghp_live-KEY9988" not in json.dumps(st, ensure_ascii=False)
    disk = json.loads((ops_env / "ops" / CONFIG_FILE).read_text(encoding="utf-8"))
    assert disk["tool_keys"]["github"] == "ghp_live-KEY9988"


def test_status_tool_keys_github_env_fallback(cfg, ops_env, fake_catalog, monkeypatch):
    """#960 修批 P2-5:盘上未配置 github 槽但容器 env 有 GH_TOKEN → status 回 env
    只读行(configured+tail4+from="env",Q18 api_keys 先例);GITHUB_TOKEN 次选同收;
    盘上配置了则配置行赢(无 from,env 不显);jina 无 env 兑底面,不在场。"""
    monkeypatch.setenv("GH_TOKEN", "ghp_env-TOKEN9988")
    st = cfg.status()
    assert st["tool_keys"] == {"github": {"configured": True, "tail4": "9988", "from": "env"}}
    # GITHUB_TOKEN 次选:GH_TOKEN 缺席时收
    monkeypatch.delenv("GH_TOKEN", raising=False)
    monkeypatch.setenv("GITHUB_TOKEN", "github_alt-KEY4444")
    assert cfg.status()["tool_keys"]["github"] == {"configured": True, "tail4": "4444", "from": "env"}
    # 盘上配置赢:env 不显(配置行无 from,遮蔽面同 jina)
    cfg.update(tool_keys={"github": "ghp_live-KEY9988"})
    st2 = cfg.status()
    assert st2["tool_keys"]["github"] == {"configured": True, "tail4": "9988"}
    # 全剥净:github 行不在场(未配置如实)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    cfg.update(tool_keys={})
    disk = json.loads((ops_env / "ops" / CONFIG_FILE).read_text(encoding="utf-8"))
    del disk["tool_keys"]["github"]  # update 空映射=该字段不改;直接改盘验证「未配置如实」
    (ops_env / "ops" / CONFIG_FILE).write_text(json.dumps(disk, ensure_ascii=False), encoding="utf-8")
    assert "github" not in cfg.status()["tool_keys"]


def test_round_env_injects_jina_key(cfg, ops_env, fake_catalog, monkeypatch):
    """_round_env:tool_keys.jina 配置 → env 注入 JINA_API_KEY + 物化
    web-search.json(pi-web-access MCP 路由单源:searchRouting 回退链
    exa→duckduckgo→jina + jinaApiKey);未配置不注入 env、链仍物化(exa
    免 key 链首零配置一发即活);PI_CODING_AGENT_DIR 指路 ops 树(auth.json 同型)。"""
    from ipdb import _ops_rounds
    monkeypatch.delenv("JINA_API_KEY", raising=False)
    monkeypatch.delenv("PI_CODING_AGENT_DIR", raising=False)
    env = _ops_rounds._round_env()
    assert "JINA_API_KEY" not in env
    assert env["PI_CODING_AGENT_DIR"] == str(ops_env / "ops")
    disk = json.loads((ops_env / "ops" / "web-search.json").read_text(encoding="utf-8"))
    assert disk["searchRouting"]["providers"] == ["exa", "duckduckgo", "jina"]  # 回退链(选型注见 _ops_rounds)
    assert "jinaApiKey" not in disk  # 未配 key:exa 免 key 链首,jina 可用性门后置
    cfg.update(tool_keys={"jina": "jina-env-9999"})
    env = _ops_rounds._round_env()
    assert env["JINA_API_KEY"] == "jina-env-9999"
    disk = json.loads((ops_env / "ops" / "web-search.json").read_text(encoding="utf-8"))
    assert disk["jinaApiKey"] == "jina-env-9999"  # 包的 web-search.json 键名


def test_legacy_zai_api_key_alias_read(cfg, ops_env, fake_catalog):
    """旧 zai_api_key 兼容读 alias:视作 api_keys['zai-coding-cn'];新 api_keys
    同家并存时 api_keys 赢;update 不改写/不清除旧字段。"""
    _plant(ops_env, {"zai_api_key": "sk-legacy-7777"})
    st = cfg.status()
    assert st["api_keys"]["zai-coding-cn"] == {"configured": True, "tail4": "7777", "from": "config"}
    cfg.update(api_keys={"zai-coding-cn": "sk-new-2222"})
    st = cfg.status()
    assert st["api_keys"]["zai-coding-cn"]["tail4"] == "2222"  # api_keys 赢
    disk = json.loads((ops_env / "ops" / CONFIG_FILE).read_text(encoding="utf-8"))
    assert disk["zai_api_key"] == "sk-legacy-7777"  # 旧字段原样保留


def test_status_from_env_fallback_vs_disk_config(cfg, ops_env, fake_catalog, monkeypatch):
    """#815 PR②(§E 选项 1)from 字段:ZAI_CODING_CN_API_KEY 在 env、盘上无该键
    → 兜底兑入行 from="env"(页面只读不给清除,Q18);盘上有该键 → from="config"
    (页面可更换/清除;盘上赢,even env 同时在)。tool_keys 无 from(env 通道
    不入状态面,_ops_config 既有口径)。"""
    monkeypatch.setenv("ZAI_CODING_CN_API_KEY", "sk-zai-EEEE")
    st = cfg.status()
    assert st["api_keys"]["zai-coding-cn"]["from"] == "env"
    assert st["api_keys"]["zai-coding-cn"]["configured"] is True
    cfg.update(api_keys={"zai-coding-cn": "sk-zai-DDDD"})
    st = cfg.status()
    assert st["api_keys"]["zai-coding-cn"] == {
        "configured": True, "tail4": "DDDD", "from": "config"}
    cfg.update(tool_keys={"jina": "jkey-FFFF"})
    assert "from" not in cfg.status()["tool_keys"]["jina"]


def test_status_env_fallback_key_and_models(cfg, ops_env, fake_catalog, monkeypatch):
    """未配置时回落 effective env:zai env key 在 api_keys 状态可见;模型 env
    覆盖(qualified/裸值皆透传归一)在 status 可见(operator 链,spawn 同链)。"""
    monkeypatch.setenv("ZAI_CODING_CN_API_KEY", "env-fallback-key-7777")
    monkeypatch.setenv("OPS_MODEL_HEALTH", "fake-prov/fake-7b")
    st = cfg.status()
    assert st["api_keys"]["zai-coding-cn"] == {"configured": True, "tail4": "7777", "from": "env"}
    assert st["model_health"] == "fake-prov/fake-7b"
    assert st["model_discover"] == DEFAULT_DISCOVER  # env 未设 → 缺省
    monkeypatch.setenv("OPS_MODEL_HEALTH", "glm-5.3-flash")  # 裸值 env 归一
    assert cfg.status()["model_health"] == "zai-coding-cn/glm-5.3-flash"


def test_status_config_beats_env(cfg, ops_env, fake_catalog, monkeypatch):
    """配置优先于 env(同名字段配置赢;key 同链)。"""
    _plant(ops_env, {"model_health": "fake-prov/glm-5.3",
                     "api_keys": {"fake-prov": "cfg-wins-key-2222"}})
    monkeypatch.setenv("OPS_MODEL_HEALTH", "glm-5.3")
    monkeypatch.setenv("ZAI_CODING_CN_API_KEY", "env-loses-key-1111")
    st = cfg.status()
    assert st["model_health"] == "fake-prov/glm-5.3"
    assert st["api_keys"]["fake-prov"]["tail4"] == "2222"
    # zai 未配置 → env 兜底 key 仍可见（#140 链不动）；别家 key 面与 zai env 无关
    assert st["api_keys"]["zai-coding-cn"]["tail4"] == "1111"


def test_corrupt_config_raises_loud(cfg, ops_env, fake_catalog):
    """坏文件显式报错(RuntimeError)不静默当未配置:非法 JSON/顶层非映射/
    字段非字符串/api_keys 非映射或值非字符串四路;消息不含字段值。"""
    p = _plant(ops_env, {})
    p.write_text("{not json", encoding="utf-8")
    with pytest.raises(RuntimeError):
        cfg.status()
    p.write_text(json.dumps(["not", "a", "dict"]), encoding="utf-8")
    with pytest.raises(RuntimeError):
        cfg.status()
    p.write_text(json.dumps({"model_health": 42}), encoding="utf-8")
    with pytest.raises(RuntimeError):
        cfg.status()
    p.write_text(json.dumps({"api_keys": ["not", "a", "map"]}), encoding="utf-8")
    with pytest.raises(RuntimeError):
        cfg.status()
    p.write_text(json.dumps({"api_keys": {"fake-prov": 99}}), encoding="utf-8")
    with pytest.raises(RuntimeError):
        cfg.status()
    p.write_text(json.dumps({"tool_keys": ["not", "a", "map"]}), encoding="utf-8")
    with pytest.raises(RuntimeError):
        cfg.status()
    p.write_text(json.dumps({"tool_keys": {"jina": 99}}), encoding="utf-8")
    with pytest.raises(RuntimeError):
        cfg.status()


# ── B. 路由层(GET/PUT /api/ops/agent-config;鉴权/形状/422/永不回显)──


@pytest.fixture
def admin_env(ops_env, fake_catalog, auth_env):
    return ops_env


def test_config_routes_require_admin(admin_env, auth_client):
    for method, body in (("get", None), ("put", {"model_health": "glm-5.3"})):
        r = auth_client.request(method, "/api/ops/agent-config", json=body)
        assert r.status_code == 401
        assert r.json()["error"]["code"] == "unauthorized"


def test_get_route_shape_defaults(admin_env, client_as_admin):
    r = client_as_admin.get("/api/ops/agent-config")
    assert r.status_code == 200
    body = r.json()
    assert body["model_health"] == DEFAULT_HEALTH
    assert body["model_discover"] == DEFAULT_DISCOVER
    assert body["api_keys"] == {}
    assert body["tool_keys"] == {}  # PR3a:未配置 = 空映射(真实现态)
    assert body["catalog"] == FAKE_CATALOG
    assert body["catalog_source"] == "dynamic"


def test_put_tool_keys_roundtrip_no_key_echo(admin_env, client_as_admin):
    """PUT tool_keys → 遮蔽回显;GET 同形;盘上真落 key(同 api_keys 面)。"""
    r = client_as_admin.put("/api/ops/agent-config",
                            json={"tool_keys": {"jina": "jina-route-SECRET-7777"}})
    assert r.status_code == 200
    assert "jina-route-SECRET-7777" not in r.text
    assert r.json()["tool_keys"]["jina"] == {"configured": True, "tail4": "7777"}
    g = client_as_admin.get("/api/ops/agent-config")
    assert g.status_code == 200
    assert "jina-route-SECRET-7777" not in g.text
    assert g.json()["tool_keys"]["jina"]["tail4"] == "7777"
    disk = json.loads((admin_env / "ops" / CONFIG_FILE).read_text(encoding="utf-8"))
    assert disk["tool_keys"]["jina"] == "jina-route-SECRET-7777"


def test_put_tool_keys_blank_or_unknown_slot_422(admin_env, client_as_admin):
    """值空串 = 422(非空校验);槽外 id = 422;均零写。"""
    for bad in ({"jina": ""}, {"unknown-tool": "sk-x"}):
        r = client_as_admin.put("/api/ops/agent-config", json={"tool_keys": bad})
        assert r.status_code == 422
        assert r.json()["error"]["code"] == "validation_error"
        assert not (admin_env / "ops" / CONFIG_FILE).exists()  # 坏入参零写


def test_put_then_get_roundtrip_no_key_echo(admin_env, client_as_admin):
    """PUT → 200 状态回显(tail4,无完整 key);GET 同形;盘上真落 key。"""
    r = client_as_admin.put("/api/ops/agent-config", json={
        "model_health": "fake-prov/fake-7b", "model_discover": "glm-5.3",
        "api_keys": {"fake-prov": "sk-route-SECRET-4321"}})
    assert r.status_code == 200
    assert "sk-route-SECRET-4321" not in r.text
    assert r.json()["api_keys"]["fake-prov"] == {"configured": True, "tail4": "4321", "from": "config"}
    g = client_as_admin.get("/api/ops/agent-config")
    assert g.status_code == 200
    assert "sk-route-SECRET-4321" not in g.text
    assert g.json()["model_health"] == "fake-prov/fake-7b"
    disk = json.loads((admin_env / "ops" / CONFIG_FILE).read_text(encoding="utf-8"))
    assert disk["api_keys"]["fake-prov"] == "sk-route-SECRET-4321"


def test_put_unknown_model_422(admin_env, client_as_admin):
    r = client_as_admin.put("/api/ops/agent-config",
                            json={"model_health": "not-a-model"})
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "validation_error"
    assert "glm-5.3-flash" in r.json()["error"]["message"]  # 消息带目录可读
    assert not (admin_env / "ops" / CONFIG_FILE).exists()  # 坏入参零写


def test_put_blank_key_keeps_current(admin_env, client_as_admin):
    client_as_admin.put("/api/ops/agent-config",
                        json={"api_keys": {"fake-prov": "sk-aa-ZZZZ"}})
    r = client_as_admin.put("/api/ops/agent-config",
                            json={"model_discover": "glm-5.3", "api_keys": {"fake-prov": ""}})
    assert r.status_code == 200
    assert r.json()["api_keys"]["fake-prov"] == {"configured": True, "tail4": "ZZZZ", "from": "config"}
    assert r.json()["model_discover"] == "zai-coding-cn/glm-5.3"


def test_put_oversized_key_422_no_echo(admin_env, client_as_admin):
    long_key = "x" * 600
    r = client_as_admin.put("/api/ops/agent-config",
                            json={"api_keys": {"fake-prov": long_key}})
    assert r.status_code == 422
    assert long_key not in r.text
    assert not (admin_env / "ops" / CONFIG_FILE).exists()


def test_corrupt_config_routes_500(admin_env, client_as_admin):
    _plant(admin_env, {})
    (admin_env / "ops" / CONFIG_FILE).write_text("{{broken", encoding="utf-8")
    g = client_as_admin.get("/api/ops/agent-config")
    assert g.status_code == 500
    assert g.json()["error"]["code"] == "internal"
    p = client_as_admin.put("/api/ops/agent-config", json={"model_health": "glm-5.3"})
    assert p.status_code == 500
    assert p.json()["error"]["code"] == "internal"


# ── D. 清除面(#741 批,主会话追加裁):DELETE /api/ops/agent-config/keys/{kind}/{id} ──

def test_delete_key_roundtrip_and_env_fallback(cfg, ops_env, monkeypatch):
    """删 api_keys 单家:盘上键消失、status 不再报 configured;tool_keys 同型;
    空桶不落键面。zai env 兜底链照旧(status 侧 _PROVIDER_ID 回落不受影响)。"""
    cfg.update(api_keys={"fake-prov": "sk-live-AAAA", "zai-coding-cn": "sk-zai-BBBB"},
               tool_keys={"jina": "jkey-CCCC"})
    st = cfg.delete_key("api_keys", "fake-prov")
    assert "fake-prov" not in st["api_keys"]
    assert st["api_keys"]["zai-coding-cn"]["tail4"] == "BBBB"
    disk = json.loads((ops_env / "ops" / CONFIG_FILE).read_text(encoding="utf-8"))
    assert disk["api_keys"] == {"zai-coding-cn": "sk-zai-BBBB"}
    st = cfg.delete_key("tool_keys", "jina")
    assert st["tool_keys"] == {}
    assert "tool_keys" not in json.loads(
        (ops_env / "ops" / CONFIG_FILE).read_text(encoding="utf-8"))


def test_delete_key_rejections(cfg, ops_env):
    """kind 闭集外 / 槽外 id / 不在盘上的 id → ValueError(路由 422 面);
    校验在写前(坏入参零写)。"""
    cfg.update(api_keys={"fake-prov": "sk-live-AAAA"})
    before = (ops_env / "ops" / CONFIG_FILE).read_text(encoding="utf-8")
    for kind, kid in (("rules", "x"), ("api_keys", "Bad_Prov"), ("api_keys", "no-such-prov"),
                      ("tool_keys", "not-jina")):
        with pytest.raises(ValueError):
            cfg.delete_key(kind, kid)
    assert (ops_env / "ops" / CONFIG_FILE).read_text(encoding="utf-8") == before


def test_delete_key_route_204_and_422(admin_env, client_as_admin):
    _plant(admin_env, {"api_keys": {"fake-prov": "sk-live-AAAA"}})
    r = client_as_admin.delete("/api/ops/agent-config/keys/api_keys/fake-prov")
    assert r.status_code == 204
    disk = json.loads((admin_env / "ops" / CONFIG_FILE).read_text(encoding="utf-8"))
    assert "api_keys" not in disk
    r = client_as_admin.delete("/api/ops/agent-config/keys/api_keys/fake-prov")
    assert r.status_code == 422   # 已不在盘上(幂等删除不用 204 掩盖拼写)
    r = client_as_admin.delete("/api/ops/agent-config/keys/rules/x")
    assert r.status_code == 422


# ── E. 派生文件重物化接线(#977,2026-12-08):PUT/DELETE 写盘成功即同线程
#    调 materialize_derived_files——定时 cron 轮(docker exec 直跑引擎,只读
#    ops 树文件)下一窗即生效,不必等后端拉起一轮。──


def test_put_materializes_web_search_immediately(admin_env, client_as_admin):
    """PUT tool_keys.jina 后 web-search.json 立刻带 jinaApiKey(#977 生产
    事故:写口原本只有拉轮一条路,定时轮读到的一直是旧链)。"""
    r = client_as_admin.put("/api/ops/agent-config",
                            json={"tool_keys": {"jina": "jina-route-7777"}})
    assert r.status_code == 200
    web = json.loads(
        (admin_env / "ops" / "web-search.json").read_text(encoding="utf-8"))
    assert web["jinaApiKey"] == "jina-route-7777"


def test_delete_tool_key_drops_jina_api_key_from_web_search(admin_env, client_as_admin):
    """DELETE tool_keys/jina 后 web-search.json 重写且不再带 jinaApiKey
    (文件无键 = jina 不入链,pi-web-access 自读面)。"""
    p = client_as_admin.put("/api/ops/agent-config",
                            json={"tool_keys": {"jina": "jina-bbbb"}})
    assert p.status_code == 200
    d = client_as_admin.delete("/api/ops/agent-config/keys/tool_keys/jina")
    assert d.status_code == 204
    web = json.loads(
        (admin_env / "ops" / "web-search.json").read_text(encoding="utf-8"))
    assert "jinaApiKey" not in web
    assert "providers" in web["searchRouting"]  # 链面照在(与 key 无关)


def test_delete_last_api_key_removes_auth_json(admin_env, client_as_admin):
    """DELETE 最后一个 api key 后 auth.json 被删(#977:过期凭证件不能替
    引擎保管——引擎默认读 $PI_CODING_AGENT_DIR/auth.json)。"""
    p = client_as_admin.put("/api/ops/agent-config",
                            json={"api_keys": {"fake-prov": "sk-live-1111"}})
    assert p.status_code == 200
    assert (admin_env / "ops" / "auth.json").exists()
    d = client_as_admin.delete("/api/ops/agent-config/keys/api_keys/fake-prov")
    assert d.status_code == 204
    assert not (admin_env / "ops" / "auth.json").exists()


def test_put_keeps_hand_placed_auth_json(admin_env, client_as_admin):
    """评审 P1(#977 修批 2026-12-08):手工放的 auth.json + 零 key,PUT 只配
    tool_keys 回 200 后文件**必须还在**——PUT 不能删 key,走到零 key 分支
    说明本路径从没写过这个文件;手工件是 cron 凭证预检(缺件跳轮)的通过
    条件,页面第一次保存不得删它(现码 prune_stale_auth=True 时本用例红)。"""
    auth = admin_env / "ops" / "auth.json"
    auth.parent.mkdir(parents=True, exist_ok=True)
    auth.write_text('{"zai-coding-cn": {"type": "api_key", "key": "sk-hand-made"}}',
                    encoding="utf-8")
    r = client_as_admin.put("/api/ops/agent-config",
                            json={"tool_keys": {"jina": "jina-hand-1"}})
    assert r.status_code == 200
    assert auth.exists(), "PUT 不删 key,不得动来源不明的 auth.json"


def test_delete_tool_key_keeps_hand_placed_auth_json(admin_env, client_as_admin):
    """评审 P1 同律:DELETE tool_keys 不碰 api_keys,零 key 分支的文件只可能
    是手工件,回 204 后**必须还在**(只有 DELETE api_keys 才 prune)。"""
    auth = admin_env / "ops" / "auth.json"
    auth.parent.mkdir(parents=True, exist_ok=True)
    auth.write_text('{"zai-coding-cn": {"type": "api_key", "key": "sk-hand-made"}}',
                    encoding="utf-8")
    _plant(admin_env, {"tool_keys": {"jina": "jina-hand-2"}})
    d = client_as_admin.delete("/api/ops/agent-config/keys/tool_keys/jina")
    assert d.status_code == 204
    assert auth.exists(), "DELETE tool_keys 不得动来源不明的 auth.json"
