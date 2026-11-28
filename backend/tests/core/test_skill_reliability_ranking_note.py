# backend/tests/core/test_skill_reliability_ranking_note.py
"""#544 (2026-11-28): add-intel-source SKILL.md must state that the declared
reliability has no data support for ranking sources (11-25 月轮 37 个可用源
θ 全部比声明 r 低 ≥0.1;三轮 Spearman 0.099 / 0.054 / −0.060 贴着 0)and
that θ is lineage-independent corroboration shrunk toward the ctype market
rate, not accuracy. 文本守卫,做法同 test_skill_drift.py 一族:删掉那段
文字或票号 → 这里红。"""
from pathlib import Path

SKILL = Path(__file__).resolve().parents[3] / ".pi" / "skills" / \
    "add-intel-source" / "SKILL.md"


def test_skill_states_reliability_has_no_ranking_support():
    text = SKILL.read_text(encoding="utf-8")
    assert "no data support for ranking sources" in text, \
        "SKILL.md 丢了「声明可靠度没有排序数据支撑」段(#544)"
    # 加粗与否都放行(text.replace 剥掉 ** 标记),只钉语义句
    assert "not accuracy" in text.replace("**", ""), \
        "SKILL.md 丢了「θ 不是准确率」句(#544)"
    assert "#544" in text, \
        "SKILL.md 丢了 #544 票号(段被改得面目全非的报警;全文件唯一一处)"
