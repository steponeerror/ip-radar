// helpers/audit-seam.mjs — faux 加源世界的同起点审计接缝种子(#479)。
// GATE 第三道命令(fixtures/add/gate.json 罐装)真执行仓库真脚本
// scripts/audit_same_start.py --sources <stem>:脚本 import 沙箱 backend 的
// _registry/_sources._lmdb/infra_services 三面;生产沙箱(git archive 全仓)有真件,
// faux 最小树没有——本件给最小树补「接口同形」的桩与一份小的合成原始文件(几行,
// 零真数据、零网络),让 faux 轮第三道门真的读文件、真经 rebuild_dual_family 接缝
// 截流审到。桩体失败即 fail-loud(审计 spy 未装上就调写缝 = 断言炸,不静默绿)。
// 消费方:add-round.test.mjs seedWorld(沙箱树)/ add-trial.test.mjs makeTrialFixture
// (fixture repo,git archive 前种)/ evolve-e2e.test.mjs fixture repo(同前)。
import fs from "node:fs";
import path from "node:path";

const REPO_ROOT = path.resolve(import.meta.dirname, "..", "..", "..", ".."); // helpers→tests→agent-v2→ops→仓根
export const AUDIT_STEM = "sample_block_list";
export const AUDIT_FILENAME = "sample_block_list.txt";

const STUB_REGISTRY = `"""faux 沙箱桩注册表(#479,仅测试最小树):给 sandbox 内
scripts/audit_same_start.py 一个最小真接口——sources() 枚举 ipdb._sources 下带
str name 类属性 + _path 的 Source 类,is_enabled 恒真(禁用面走真注册表,faux
世界不覆盖)。生产沙箱(git archive 全仓)用真 _registry,本桩不参与。"""
import importlib
import pkgutil

import ipdb._sources as _pkg


def sources():
    out = []
    for m in pkgutil.iter_modules(_pkg.__path__):
        mod = importlib.import_module(f"ipdb._sources.{m.name}")
        for n in dir(mod):
            o = getattr(mod, n)
            if isinstance(o, type) and isinstance(getattr(o, "name", None), str) and hasattr(o, "_path"):
                out.append(o())
    return out


def is_enabled(name):
    return True
`;

const STUB_LMDB = `"""faux 沙箱桩 _lmdb(#479,仅测试最小树):真脚本 audit_same_start.py 的
spy 会 patch 本模块的 rebuild_dual_family 属性再靠源类 rebuild() 调它截流;桩只提供
可 patch 的属性,写路径本体在 faux 世界不执行(审计只读)。spy 未装上就被调 =
fail-loud,不静默绿。"""
def rebuild_dual_family(records, v4_base, v6_base, **kwargs):
    raise AssertionError("faux 沙箱桩 rebuild_dual_family 被裸调:审计 spy 未装上(#479)")
`;

const STUB_INFRA = `"""faux 沙箱桩 infra_services(#479,仅测试最小树):脚本导入后把
_sync_projection 置 no-op(只读保证),只求类在场;无 _path,桩注册表不枚举。"""
class InfraServicesSource:
    name = "infra_services"

    def _sync_projection(self):
        raise AssertionError("faux 沙箱桩不应走投影自愈写路径(#479)")
`;

// 合成原始文件:几行裸 IP,零真数据(网段留待审计面照常盘点)。
const RAW_FILE = "203.0.113.5\n198.51.100.7\n";

/** 给 faux 最小树(repo 根或沙箱根)种审计接缝:真脚本副本 + 三桩 + 合成原始文件。
 * 返回声明文件名(断言/删文件造「缺席」面用)。幂等(重复种同内容)。 */
export function seedAuditSeam(root) {
  fs.mkdirSync(path.join(root, "scripts"), { recursive: true });
  fs.copyFileSync(path.join(REPO_ROOT, "scripts", "audit_same_start.py"),
    path.join(root, "scripts", "audit_same_start.py"));
  fs.mkdirSync(path.join(root, "backend", "ipdb", "_sources"), { recursive: true });
  fs.writeFileSync(path.join(root, "backend", "ipdb", "_registry.py"), STUB_REGISTRY);
  fs.writeFileSync(path.join(root, "backend", "ipdb", "_sources", "_lmdb.py"), STUB_LMDB);
  fs.writeFileSync(path.join(root, "backend", "ipdb", "_sources", "infra_services.py"), STUB_INFRA);
  fs.mkdirSync(path.join(root, "backend", "data"), { recursive: true });
  fs.writeFileSync(path.join(root, "backend", "data", AUDIT_FILENAME), RAW_FILE);
  return AUDIT_FILENAME;
}
