#!/usr/bin/env bash
# lib.sh — 判例检索注入 / 判例引用校验 / 台账 / 沙箱断言(T2;feed_freshness 等健康轮扩展归 T3)
# (T3.5 pi 统一调用面已随死引擎退役删除,2026-10-20 T3;史档在 git 历史)
# 检索只许 rg 词法,禁止 embedding(九裁决 7);判例库 docs/ops/precedents/ 无界不删。
# fixture 隔离:PRECEDENTS_DIR / LEDGER_FILE 可环境覆盖(selftest 用);沙箱根不可覆盖——
# 由本文件落位推导,保证断言对象恒为 worktree 根(任务书:不是主 checkout)。

AGENT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$AGENT_DIR/../.." && pwd)"   # worktree 根(无条件赋值:沙箱红线不变式,评审 Minor-1;环境预置不得改写)
DOCS_ROOT="${DOCS_ROOT:-$ROOT/docs}"              # 符号链接 → docs 仓
PRECEDENTS_DIR="${PRECEDENTS_DIR:-$DOCS_ROOT/ops/precedents}"
LEDGER_FILE="${LEDGER_FILE:-$DOCS_ROOT/ops/ledger.md}"

# fm_block <file> <field> — 提取 frontmatter 顶层字段值(含续行/嵌套块),拍平成一行。
# 只做摘要用,非 YAML 解析:YAML 块标示符(> / |)丢弃,续行以空格连接。
fm_block() {
  awk -v f="$2" '
    NR == 1 { if ($0 == "---") { infm = 1; next } else exit }
    infm && /^---/ { exit }
    infm {
      if (match($0, /^[A-Za-z_][A-Za-z0-9_]*:/)) {
        key = substr($0, 1, RLENGTH - 1)
        if (key == f) {
          active = 1
          rest = substr($0, RLENGTH + 1)
          sub(/^[ \t]+/, "", rest); sub(/[ \t]+$/, "", rest)
          if (rest != "" && rest !~ /^[|>]/) out = out (out == "" ? "" : " ") rest
        } else if (active) exit   # 下一个顶层字段 = 本字段块结束
        next
      }
      if (active && $0 ~ /^[ \t]/) {   # 嵌套子键/续行(reward 映射、多行 context)
        line = $0; sub(/^[ \t]+/, "", line); sub(/[ \t]+$/, "", line)
        if (line != "") out = out " " line
      } else if (active) exit
    }
    END { print out }
  ' "$1"
}

# inject_precedents <关键词>... — rg 词法检索判例库(排除 _schema.md,frontmatter/正文皆可命中,
# 多关键词 OR 语义扩大召回),输出 prompt 注入块;零命中显式一行「无判例」(Review Focus 2)。
#
# [退役注记 2026-10-24,PR #177 工具通道修复;判例 docs/ops/precedents/
# 2026-10-24-discover-dual-channel-dead] 判例检索单源已移 tools.mjs searchPrecedentsCore
# (JS 原生 rg spawn,失败面四码分类信封可诊断;本函数吞 stderr 2>/dev/null 的问题只在
# 新单源修复,本函数体零改动)。agent.mjs 宿主预注入与 search_precedents 工具已改调同源。
# 保留唯一理由 = pipeline/steps.mjs synthInput 仍调用(pipeline 面本批冻结不触);
# 两路输出 golden 字节等价由 selftest-t4 三方对拍钉死(JS 核心 = 本函数现行输出 = 入库
# 快照)。#559 票 C:searchPrecedentsCore 已随旧引擎退役删除,判例检索单源回本函数
# (inject_precedents/verify_cited_precedents,见 spawn-contract.mjs PRECEDENTS_DIR 行);
# 旧「随 pipeline 批删除、勿再引本函数」结论随之作废。
inject_precedents() {
  local kws=("$@")
  echo "### 注入判例(检索词: ${kws[*]})"
  local hits="" rg_out rg_rc=0
  if (( ${#kws[@]} )); then
    # 2026-10-26 判例:C4 白名单丢 LANG→C locale 下 %q 给 CJK 包 $'..' 字面量→rg 反向引用 rc=2(线上 10-25-1900 起健康轮 SYNTH 全灭);argv 直传与 locale 解耦
    local rg_args=() kw
    for kw in "${kws[@]}"; do rg_args+=(-e "$kw"); done
    rg_out="$(rg -i -l -g '*.md' -g '!_*' \
      "${rg_args[@]}" "$PRECEDENTS_DIR" 2>/dev/null)" || rg_rc=$?
  fi
  if (( rg_rc > 1 )); then
    # 评审 Minor-3:rc≥2 = 目录缺失/非法检索词等基础设施故障,必须报错,
    # 不许伪装成「无判例」(无证据≠清白);rc=1 才是真零命中。
    echo "inject_precedents: rg 检索失败(rc=$rg_rc)——基础设施故障,非「无判例」" >&2
    return 1
  fi
  hits="$(sort -u <<<"$rg_out")"
  if [[ -z "$hits" ]]; then
    echo "无判例(检索词: ${kws[*]})"
    return 0
  fi
  local f
  while IFS= read -r f; do
    echo "- $(basename "$f")"
    echo "  - context: $(fm_block "$f" context)"
    echo "  - human_ruling: $(fm_block "$f" human_ruling)"
    echo "  - reward: $(fm_block "$f" reward)"
  done <<< "$hits"
}

# verify_cited_precedents <包路径> — 解析包内「注入判例」节列出的判例文件路径,逐一校验存在;
# 编造路径 → 非零退出并打印;节缺失/既无路径又无「无判例」→ 非零(Review Focus 2:防 agent 编造判例)。
# 路径接受三种形式:相对当前目录 / docs 仓相对(docs/ops/precedents/x.md)/ 判例文件名(x.md)。
# T4 实测补丁(2026-10-19):排除类补冒号与全角顿号——模型引文「…判例:2026-…md、2026-…md」
# 旧类把 ':2026-…md' 混进 token,真实文件被误报编造(邻洞律:同族问题一次清面)。
verify_cited_precedents() {
  local pkg="$1"
  [[ -f "$pkg" ]] || { echo "verify_cited_precedents: 包不存在: $pkg" >&2; return 1; }
  local sec
  sec="$(awk '/^#+ .*注入判例/ { insec = 1; next } insec && /^#+ / { exit } insec { print }' "$pkg")"
  [[ -n "$sec" ]] || { echo "verify_cited_precedents: 包缺少「注入判例」节: $pkg" >&2; return 1; }
  local paths rc=0
  paths="$(printf '%s\n' "$sec" | awk '{
    line = $0; gsub(/`/, "", line)
    if (match(line, /[^ \t()\[\]'"'"',;。:、]+\.md/)) {
      tok = substr(line, RSTART, RLENGTH); gsub(/[),.;:、]$/, "", tok); print tok
    }
  }')"
  if [[ -z "$paths" ]]; then
    grep -q '无判例' <<< "$sec" && return 0
    echo "verify_cited_precedents: 注入判例节既无路径也无「无判例」: $pkg" >&2
    return 1
  fi
  local p n=0 bad_n=0
  while IFS= read -r p; do
    [[ -z "$p" ]] && continue
    n=$((n + 1))
    if [[ -f "$p" || -f "$PRECEDENTS_DIR/$p" || -f "$ROOT/$p" || -f "$DOCS_ROOT/$p" ]]; then
      continue
    fi
    echo "verify_cited_precedents: 编造/缺失判例路径: $p" >&2
    bad_n=$((bad_n + 1))
  done <<< "$paths"
  (( bad_n == 0 )) || return 1
  echo "verify_cited_precedents: ${n} 条判例路径全部存在"
}

# ledger_append <轮次> <model> <用量行> — 追加台账一行;文件不存在则建表头(幂等:已存在不重建)。
# 用量记 pi 实报,不自行估算(九裁决 9)。
ledger_append() { # #199 A3:建头+追加全段入锁(与 python _ops_store.append_ledger
  # /node budget.mjs 读面同一 flock 锁域 "$LEDGER_FILE.lock",#139 形制;锁文件常驻不删)
  local round="$1" model="$2" usage="$3" note="${4:-}"
  # 写口转义:单元格 |→\|(档案页第 2 步 T1,设计 ledger-design.md §2.7;markdown
  # 表标准转义,读侧去转义还原,证据不丢)。错误消息里 " | ".join 的 stderr 尾巴
  # 不再物理断表(样本 2026-10-24 信封契约违背行的事故不再重演)。
  # 换行折叠(修批 P2-2):\r\n / \r / \n → 空格——台账一行一记录,源串带换行
  # 会物理断行,读侧把续行当独立行跳过,新读面丢续行证据(Python 写口同规则)。
  round="${round//|/\\|}"; round="${round//$'\r\n'/ }"; round="${round//$'\r'/ }"; round="${round//$'\n'/ }"
  model="${model//|/\\|}"; model="${model//$'\r\n'/ }"; model="${model//$'\r'/ }"; model="${model//$'\n'/ }"
  usage="${usage//|/\\|}"; usage="${usage//$'\r\n'/ }"; usage="${usage//$'\r'/ }"; usage="${usage//$'\n'/ }"
  note="${note//|/\\|}"; note="${note//$'\r\n'/ }"; note="${note//$'\r'/ }"; note="${note//$'\n'/ }"
  mkdir -p "$(dirname "$LEDGER_FILE")"
  flock "$LEDGER_FILE.lock" bash -c '
    if [[ ! -f "$1" ]]; then
      { echo "# 运营轮次台账"; echo; echo "| 日期 | 轮次 | model | 用量 | 备注 |"; echo "|---|---|---|---|---|"; } > "$1"
    fi
    echo "| $(date +%F) | $2 | $3 | $4 | $5 |" >> "$1"
  ' _ "$LEDGER_FILE" "$round" "$model" "$usage" "$note"
}

# sandbox_baseline [outfile] — 轮始沙箱基线(#1783,draft 待人裁):把当下 backend/ frontend/
# 的未提交状态落成「XY 路径 内容hash」行(porcelain 状态位入行——review-1793 P2-1:轮内对
# 轮前已脏文件 git add(porcelain XY 从未跟踪双问号变 staged 大写 A)也是主检出状态变更,须判红;
# hash = git hash-object,已删/不可 hash 记 -)。轮前就有的未提交改动(实现者半路)由此不算轮的账。无参打 stdout,
# 带参写文件(临时件+rename 原子落盘,review-1793 P2-7,#1341 writeJsonAtomic 同律:崩溃
# 不留半件——半件只会多判红方向虽安全,但工件面一律原子)。根 = 落位推导同 sandbox_assert。
sandbox_baseline() {
  local out line xy p h
  if ! out="$(git -C "$ROOT" status --porcelain -uall -- backend/ frontend/ 2>/dev/null)"; then
    echo "sandbox_baseline: git status 执行失败(worktree 根: $ROOT)" >&2
    return 1
  fi
  # 一次 git hash-object --stdin-paths 批量取 hash(review-1793 P2-8:逐文件起进程在
  # 大未跟踪目录(如 htmlcov)下有 60s 帽超时成新假红的可能)
  local -a paths=() marks=()
  while IFS= read -r line; do
    [[ -z "$line" ]] && continue
    p="${line:3}" # porcelain XY 前缀两字符+空格;porcelain v1 对特殊字符路径加引号(本仓面 ASCII 名,不拆引号)
    if [[ -f "$ROOT/$p" ]]; then
      paths+=("$p"); marks+=("1")
    else
      marks+=("0") # 已删/类型变更无内容可 hash
    fi
  done <<< "$out"
  local hashes=""
  if (( ${#paths[@]} )); then
    if ! hashes="$(printf '%s\n' "${paths[@]}" | git -C "$ROOT" hash-object --stdin-paths 2>/dev/null)" \
       || [[ "$(printf '%s\n' "${paths[@]}" | grep -c .)" -ne "$(printf '%s\n' "$hashes" | grep -c .)" ]]; then
      echo "sandbox_baseline: git hash-object --stdin-paths 执行失败或行数不齐(worktree 根: $ROOT)" >&2
      return 1
    fi
  fi
  local body="" idx=1
  while IFS= read -r line; do
    [[ -z "$line" ]] && continue
    xy="${line:0:2}"; p="${line:3}"
    if [[ "${marks[idx-1]}" == "1" ]]; then
      h="$(sed -n "${idx}p" <<< "$hashes")"
    else
      h="-"
    fi
    body+="${xy} ${p} ${h}"$'\n'
    (( idx++ ))
  done <<< "$out"
  if [[ -n "${1:-}" ]]; then
    local tmpf="$1.tmp.$$"
    if { printf '%s' "$body" > "$tmpf" && mv -f "$tmpf" "$1"; }; then return 0; else rm -f "$tmpf"; return 1; fi
  fi
  printf '%s' "$body"
  return 0
}

# sandbox_assert [baseline_file] — 沙箱红线(Review Focus 1)。根 = 本文件落位推导(worktree 根),
# 刻意不做环境覆盖。无参 = 现状 HEAD 对拍:backend/ frontend/ 必须零改动,污染即非零退出并打印
# 清单(向后兼容;生产服务器 cron 树恒净,语义不变;判据与退出码不变——review-1793 P2-4:
# 无参 status 也展开 -uall,未跟踪目录清单从一行变逐文件,退出码不变)。带基线文件(#1783)=
# 只对「轮内新增改动」判红:整行(XY+路径+hash)不在基线(review-1793 P2-1:状态位变迁也算)、
# 未跟踪多出新名字、基线行路径在当前态消失且文件不在盘上(review-1793 P2-2:轮前已脏文件
# 在轮中被提交/还原=受控干净态,不算轮的账,与设计件 §2B 风险③「改回干净不报」对齐)——
# 任一即红并只打印新增清单;轮前就有的脏(基线里整行一致)不算轮的账。
sandbox_assert() {
  local out rc baseline="${1:-}"
  if ! out="$(git -C "$ROOT" status --porcelain -uall -- backend/ frontend/ 2>/dev/null)"; then
    echo "sandbox_assert: git status 执行失败(worktree 根: $ROOT)" >&2
    return 1
  fi
  if [[ -z "$baseline" ]]; then
    if [[ -n "$out" ]]; then
      echo "sandbox_assert: 主仓 backend/frontend 被改动(沙箱红线,轮次判失败):" >&2
      printf '%s\n' "$out" >&2
      return 1
    fi
    return 0
  fi
  local cur base new="" gone="" xy p h
  cur="$(sandbox_baseline)" || return 1
  if ! base="$(cat "$baseline" 2>/dev/null)"; then
    echo "sandbox_assert: 基线件不可读: $baseline" >&2
    return 1
  fi
  # 新增/变化 = 当前整行(XY 路径 hash)不在基线(P2-1);删除 = 基线路径在当前态无行且文件
  # 不在盘上(P2-2:在盘=轮内被提交/还原成受控干净态,跳过)
  while IFS=' ' read -r xy p h; do
    [[ -z "$p" ]] && continue
    grep -qF -- "${xy} ${p} ${h}" <<< "$base" || new+="${xy} ${p} ${h}"$'\n'
  done <<< "$cur"
  while IFS=' ' read -r xy p h; do
    [[ -z "$p" ]] && continue
    grep -qF -- "${p} " <<< "$cur" && continue
    [[ -f "$ROOT/$p" ]] && continue
    gone+="DELETED ${p}"$'\n'
  done <<< "$base"
  if [[ -n "$new" || -n "$gone" ]]; then
    echo "sandbox_assert: 轮内新增改动(相对轮始基线,沙箱红线,轮次判失败):" >&2
    printf '%s%s' "$new" "$gone" >&2
    return 1
  fi
  return 0
}

# ── T3: 健康轮确定性检查(feed 冻结检测)──────────────────────
FEED_TIMEOUT_S=15   # 任务书:HEAD 超时 15s,失败不重试
FROZEN_DAYS=180     # 死键嫌疑门线(threatview sunset 判例:Last-Modified 冻结即判死)

# _ff_code <响应头块> — 最终 HTTP 状态码(-L 跟随后取最后一个;无状态行 = 0)。
_ff_code() {
  printf '%s' "$1" | tr -d '\r' | awk '$1 ~ /^HTTP\// { c = $2 } END { print c + 0 }'
}

# _ff_probe_once <url> — 单轮探测(HEAD 跟随重定向 → HTTP≥400/网络失败降级
# GET Range 0-0);结果经 _PR_RC(curl 原始 rc,28=超时,#166 审 P2-1)/_PR_CODE
# (最终状态码)/_PR_HDR(响应头块)传出。仅 _ff_probe 内部用(feed_freshness 的
# xargs 子壳内联)。
_ff_probe_once() {
  local url="$1"
  _PR_RC=0
  # 与 backend/ipdb/_sources/_base.py 的 DEFAULT_USER_AGENT 同串,改值要同步
  _PR_HDR="$(curl -sS -L -A ip-lookup-tool/1.0 --max-time "$FEED_TIMEOUT_S" \
        -I -o /dev/null -D - "$url" 2>/dev/null)" || _PR_RC=$?
  _PR_CODE="$(_ff_code "$_PR_HDR")"
  if (( _PR_RC )) || (( _PR_CODE >= 400 )); then    # HEAD 被拒/不支持 → GET Range 0-0
    _PR_RC=0
    # 与 backend/ipdb/_sources/_base.py 的 DEFAULT_USER_AGENT 同串,改值要同步
    _PR_HDR="$(curl -sS -L -A ip-lookup-tool/1.0 --max-time "$FEED_TIMEOUT_S" \
          -H 'Range: bytes=0-0' -o /dev/null -D - "$url" 2>/dev/null)" || _PR_RC=$?
    _PR_CODE="$(_ff_code "$_PR_HDR")"
  fi
}

# _ff_probe <url> — 单 URL 探测 → TSV 一行 url<TAB>last_modified<TAB>age_days
# [<TAB>error_family](仅 UNREACHABLE 行携带,P2 #164:VERIFY 抑制规则谓词闭集
# 消费面——http_429 限流形/http_404 重定向形是 10-23 两假异常的实测族):
#   - 401/403 → TOKEN_REQUIRED(P1 T2 降噪刀一,spec #152 §2a:匿名撞鉴权
#     墙 = 需令牌·正常——可达且响应正常,只是无凭据;不算 UNREACHABLE 不
#     算异常,与 NO-LM 同等待遇:读数保留,摘要如实提及计数);
#   - 其余失败 → UNREACHABLE + error_family(任务书契约):终末 HTTP 状态码
#     ≥400 → http_<code>(精确码:404/429/500 各自成族,与抑制规则
#     error_family 谓词值同拼写);无 HTTP 码(传输层败)→ curl rc 28
#     (--max-time 到点)= net_timeout,其余传输层败 = net_fail(#166 审
#     P2-1 收口:超时单列对齐 _ops_detectors._error_family 的 timeout 族,
#     同因超时两侧同签,「在飞不双开」对超时类生效;对拍=ops-items.mjs
#     foldErrorFamily net_timeout→timeout);
#   - 成功 → age_days 以 Last-Modified 头 floor((now-lm)/86400),缺头/不可
#     解析=NO-LM。
# 恒 rc=0:不可达是读数不是故障。
# raw.githubusercontent.com 前缀的瞬时失败(网络层/5xx/429)重试一轮再判
# (P1 T2 降噪刀三,spec #152 §2c:该域限流抖动是 2026-10-23 实证噪音源,
# HEAD 与 GET Range 各一次后仅对 raw.github 再来一轮,2s 间隔;确定性失败
# 404/401/403 不重试)。重试后仍 429 → UNREACHABLE+http_429(抑制规则库 R7
# annotate 形的消费面,首批规则 #164)。
_ff_probe() {
  local url="$1" lm epoch age fam
  _ff_probe_once "$url"
  if [[ "$url" == https://raw.githubusercontent.com/* ]] \
     && { (( _PR_RC )) || (( _PR_CODE >= 500 || _PR_CODE == 429 )); }; then
    sleep 2
    _ff_probe_once "$url"
  fi
  if (( _PR_RC == 0 )) && (( _PR_CODE == 401 || _PR_CODE == 403 )); then
    printf '%s\tTOKEN_REQUIRED\tTOKEN_REQUIRED\n' "$url"; return 0
  fi
  if (( _PR_RC )) || (( _PR_CODE >= 400 )); then
    if (( _PR_CODE >= 400 )); then fam="http_${_PR_CODE}"
    elif (( _PR_RC == 28 )); then fam="net_timeout"
    else fam="net_fail"; fi
    printf '%s\tUNREACHABLE\tUNREACHABLE\t%s\n' "$url" "$fam"; return 0
  fi
  lm="$(printf '%s' "$_PR_HDR" | tr -d '\r' | awk 'tolower($1) ~ /^last-modified:$/ { lm = $0 }
      END { if (lm != "") { sub(/^[^:]*:[ \t]*/, "", lm); print lm } }')"
  epoch="$(date -d "$lm" +%s 2>/dev/null)" || true
  if [[ -z "$lm" || -z "${epoch:-}" ]]; then
    printf '%s\tNO-LM\tNO-LM\n' "$url"; return 0
  fi
  age=$(( ( $(date +%s) - epoch ) / 86400 ))
  (( age < 0 )) && age=0    # 时钟偏移(LM 在未来)钳 0,不出负读数
  printf '%s\t%s\t%s\n' "$url" "$lm" "$age"
}

# feed_freshness <urls...> — 并发(xargs -P 8,任务书)探测 → 按 URL 序排序的 TSV。
feed_freshness() {
  (( $# )) || return 0
  export FEED_TIMEOUT_S
  export -f _ff_probe _ff_code _ff_probe_once
  printf '%s\n' "$@" | xargs -P 8 -I{} bash -c '_ff_probe "$1"' _ {} | sort -t$'\t' -k1,1
}

# freshness_flags — stdin 吃 feed_freshness TSV → 异常行(冻结≥门线=死键嫌疑 /
# 不可达);NO-LM 与 TOKEN_REQUIRED 不标(可达但缺头/需令牌·正常 ≠ 异常,
# 原始读数留给摘要员如实提及;任务书异常清单三态 + P1 T2 第四类读数)。
freshness_flags() {
  awk -F'\t' -v frozen="$FROZEN_DAYS" '
    $3 == "UNREACHABLE" { printf "%s\n", "- 不可达·建议复核: " $1 }
    $3 ~ /^[0-9]+$/ && ($3 + 0) >= frozen {
      printf "%s\n", "- 死键嫌疑·建议复核: " $1 "(冻结 " $3 " 天 ≥ " frozen " 门线;Last-Modified: " $2 ")"
    }
  '
}

# extract_feed_urls — 读人工维护清单 ops/pipeline-core/feeds.txt(健康轮探测 URL
# 事实层)。2026-10-23 事故重构:旧 rg 扫 backend/ipdb/_sources/*.py 字面量
# 混入首页 URL(dataplane 静态页 Last-Modified → 伪报冻结 291 天)、多行
# 拼接截断 URL(GeoLite 撞 GitHub 重定向 404 → 伪报不可达)、注释/
# docstring 文档 URL,且漏探 base+文件名拼出的真端点(blocklist_de/cn_isp/
# firehol/malicious_ip/rir_delegated 等)——扫描路径退役,事实由清单承载
# (每行 URL + 行内 # 标源;^# 分组头;不收录形状与维护契约见清单头注释;
# 新增/改源端点 = 同 PR 更新清单)。
# 可选 $1 = 清单路径(缺省 $AGENT_DIR/feeds.txt;selftest fixture 隔离,
# PRECEDENTS_DIR 判例同型)。
# -t = 标源对模式(P2,#164):每行出 `URL<TAB>标源名`——标源名=行内 #
# 注释首词(^[a-z0-9_]{1,32}$ 截到首个异形字符;_ops_items.dedup_key.source
# 同形,VERIFY 在飞不重问按它对齐);无注解/异形 → "-"(消费方回落 host)。
# 缺省(无 -t)零行为变化:只出 URL 列(legacy/位等价腿消费面,#163)。
extract_feed_urls() {
  local tsv=0 manifest="${AGENT_DIR}/feeds.txt"
  if [[ "${1:-}" == "-t" ]]; then tsv=1; shift; fi
  [[ "${1:-}" != "" ]] && manifest="$1"
  if (( tsv )); then
    grep -v '^#' "$manifest" | awk -F' *# *' 'NF && $1 != "" {
      gsub(/^[ \t]+|[ \t]+$/, "", $1)
      src = ($2 == "") ? "-" : $2
      sub(/[^a-z0-9_].*$/, "", src)
      if (src !~ /^[a-z0-9_]{1,32}$/) src = "-"
      print $1 "\t" src
    }' | sort -u
  else
    grep -v '^#' "$manifest" | awk 'NF { print $1 }' | sort -u
  fi
}
