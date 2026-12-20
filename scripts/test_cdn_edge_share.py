"""scripts/cdn_edge_share.py 单测(#1491)。

跑法(工作树根,主检出 backend venv 解释器):
    cd .worktrees/<工作树> && <venv-python> -m pytest -q scripts/test_cdn_edge_share.py

钉什么(变异证红):
- M1「命中计数按 CIDR 精确包含」:把实现改成「前 16 位前缀相等就命中」,
  红在 test_counts_per_provider(夹具网段 /24,16 位前缀相同的另一地址不该命中);
- M2「占比分母改成命中数自身」:红在 test_share_denominator_is_all_v4;
- M3「网段文件缺失改打警告后退 0」:红在 test_missing_edges_fails_loud(必须非零退出);
- M4「IPv6 行计进分母」:红在 test_v6_excluded(夹具 2 条 v4 + 1 条 v6,分母必须是 2);
- M5「CSV 模式改成永远取第一列」:夹具 CSV 把 ip 放第二列,红在 test_csv_second_column。

夹具:合成小样本(不读真实候选文件、不依赖 backend/data 的运行时数据;
--edges 指向 tmp_path 里的合成网段表)。
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent / "cdn_edge_share.py"

# 合成网段表:两家,故意一个 /24 一个 /32
EDGES = "10.1.1.0/24,Cloudflare\n10.2.2.7/32,Fastly\n"


def run(candidate: Path, edges: Path, extra: list[str] | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(SCRIPT), str(candidate), "--edges", str(edges), *(extra or [])],
        capture_output=True,
        text=True,
    )


def make_edges(tmp_path: Path) -> Path:
    p = tmp_path / "cdn_edges.csv"
    p.write_text(EDGES)
    return p


def write(tmp_path: Path, name: str, text: str) -> Path:
    p = tmp_path / name
    p.write_text(text)
    return p


def test_counts_per_provider(tmp_path: Path) -> None:
    """三家各多少、合计多少;/24 网段只命中真落在里面的地址。"""
    cand = write(tmp_path, "cand.txt", "10.1.1.5\n10.1.1.6\n10.2.2.7\n9.9.9.9\n")
    proc = run(cand, make_edges(tmp_path))
    assert proc.returncode == 0, proc.stderr
    assert "Cloudflare: 2" in proc.stdout
    assert "Fastly: 1" in proc.stdout
    assert "合计:3 / 4" in proc.stdout


def test_share_denominator_is_all_v4(tmp_path: Path) -> None:
    """占比 = 命中 / 全部 v4,不是命中 / 命中(把分母改坏必红)。"""
    cand = write(tmp_path, "cand.txt", "10.1.1.5\n9.9.9.9\n")
    proc = run(cand, make_edges(tmp_path))
    assert proc.returncode == 0
    assert "1 / 2 = 50.0%" in proc.stdout


def test_v6_excluded(tmp_path: Path) -> None:
    """IPv6 不计分母不计分子,单独报条数。"""
    cand = write(tmp_path, "cand.txt", "10.1.1.5\n9.9.9.9\n2604:a880:cad:d0::1\n")
    proc = run(cand, make_edges(tmp_path))
    assert proc.returncode == 0
    assert "合计:1 / 2" in proc.stdout
    assert "IPv6 不计" in proc.stdout
    assert "另 1 条 IPv6 不计" in proc.stdout  # #1534 评审 P2-1:钉住 v6 计数,不再恒真


def test_csv_second_column(tmp_path: Path) -> None:
    """CSV 模式按 --column 取列(ip 放第二列也认)。"""
    cand = write(
        tmp_path,
        "cand.csv",
        'weight,ip,seen\n1,"10.2.2.7",123\n2,"8.8.8.8",456\n',
    )
    proc = run(cand, make_edges(tmp_path))
    assert proc.returncode == 0, proc.stderr
    assert "Fastly: 1" in proc.stdout
    assert "合计:1 / 2" in proc.stdout


def test_missing_edges_fails_loud(tmp_path: Path) -> None:
    """网段文件不存在 = 打「没量到」并不猜,非零退出。"""
    cand = write(tmp_path, "cand.txt", "10.1.1.5\n")
    proc = run(cand, tmp_path / "not-there.csv")
    assert proc.returncode != 0
    assert "没量到" in proc.stdout


def test_csv_without_ip_column_fails_loud(tmp_path: Path) -> None:
    """表头无 ip 列的 CSV = 没解析出地址,打「没量到」非零退出(#1534 评审 P1-1)。"""
    cand = write(tmp_path, "cand.csv", "weight,addr\n1,not-an-ip\n2,neither\n")
    proc = run(cand, make_edges(tmp_path))
    assert proc.returncode != 0
    assert "没量到" in proc.stdout
    assert "跳过" in proc.stdout


def test_missing_candidate_fails_loud(tmp_path: Path) -> None:
    """候选文件不存在 = OSError 包一层,打「没量到」非零退出,不抛 traceback(#1534 评审 P1-1)。"""
    proc = run(tmp_path / "no-such-file.txt", make_edges(tmp_path))
    assert proc.returncode != 0
    assert "没量到" in proc.stdout
    assert "Traceback" not in proc.stderr


def test_cidr_lines_counted_as_skipped(tmp_path: Path) -> None:
    """CIDR 行不展开,计入跳过并点名条数(#1534 评审 P1-1;Phase 2 Plain IP/CIDR list 口径)。"""
    cand = write(tmp_path, "cand.txt", "10.1.1.5\n1.2.3.0/24\nnot-an-ip\n")
    proc = run(cand, make_edges(tmp_path))
    assert proc.returncode == 0, proc.stderr
    assert "合计:1 / 1" in proc.stdout
    assert "跳过 2 行" in proc.stdout
    assert "CIDR 行 1 条未展开" in proc.stdout
