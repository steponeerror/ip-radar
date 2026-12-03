# backend/tests/eval/test_eval_honeypot_excluded_source.py
"""蜜罐派生剔除集单一真源对拍钉测(#796)。

折并前同判法字面量四写(layered_readout / positive_recall /
truth_v2_corpus_readout / scripts/positive_anchors/build_candidates);
折并后真源 = layered._honeypot_excluded。钉法(免私有名 patch,#615
纪律 + patch_baseline 总数帽 193 不升):

① 身份断言:两个读数腿的绑定名必须就是 layered 的同一函数对象——
   任一侧删 import 改回内联字面量 → 模块属性缺席,AttributeError 红;
② 接线断言:读数函数源码里必须仍是对 _honeypot_excluded 的调用——
   保留 import 但函数体内改回内联字面量的旁路改造 → getsource 不再
   含调用文本,红。
全部离线,零引擎依赖。
"""
import inspect

import ipdb._eval.layered as layered_mod
import ipdb._eval.positive_recall as pr_mod
import ipdb._eval.truth_v2_readout as tv_mod


def test_bindings_are_the_single_source():
    assert pr_mod._honeypot_excluded is layered_mod._honeypot_excluded
    assert tv_mod._honeypot_excluded is layered_mod._honeypot_excluded


def test_readout_bodies_call_the_single_source():
    # 接线断言:调用文本在函数体源码里(旁路改回内联字面量即红)
    assert "_honeypot_excluded(sources)" in inspect.getsource(
        pr_mod.positive_recall)
    assert "_honeypot_excluded(sources)" in inspect.getsource(
        tv_mod.truth_v2_corpus_readout)
    # 同源家族第三员(同文件,缺席即漂移)
    assert "_honeypot_excluded(sources)" in inspect.getsource(
        layered_mod.layered_readout)
