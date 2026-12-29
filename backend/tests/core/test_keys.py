"""表驱动测试:_keys.py 域名 / URL / 哈希三种键的规范写法与识别。

每条规则至少一个接受 + 一个拒绝用例(#678 B1 验收);变异三发的靶子
用例:URL 片段保留(test_url_fragment_preserved_verbatim)、缺省端口
去除(test_url_default_port_removed)、PSL 通配(在 test_psl.py)。
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from ipdb._keys import Key, normalize_domain, normalize_hash, normalize_url, recognize

# ---------------------------------------------------------------- domain

def test_domain_accept_table():
    cases = [
        ("example.com", "example.com"),
        ("  example.com  ", "example.com"),          # 首尾空白
        ("example.com.", "example.com"),             # 去一个末尾点
        ("EXAMPLE.COM", "example.com"),              # 大小写
        ("163.com", "163.com"),                      # 数字中间标签合法
        ("a" * 63 + ".com", "a" * 63 + ".com"),      # 标签 63 字节 = 上限
        # 总长 253 = 上限(63+1+63+1+63+1+57+4);254 拒,见 reject 表
        ("a" * 63 + "." + "b" * 63 + "." + "c" * 63 + "." + "d" * 57 + ".com",
         "a" * 63 + "." + "b" * 63 + "." + "c" * 63 + "." + "d" * 57 + ".com"),
        ("xn--0zwm56d.com", "xn--0zwm56d.com"),      # 已编码 A-label 输入
        ("XN--0ZWM56D.COM", "xn--0zwm56d.com"),      # 大小写 A-label
        ("b.中文.example.com", "b.xn--fiq228c.example.com"),  # 非 ASCII 标签 IDNA
        # B1 追加修(2026-12-08):第 3、4 位同是连字符的纯 ASCII 标签,
        # 不再因 IDNA 2008 连字符规则误拒(浏览器 UTS-46 照常访问)
        ("en--coinbase-pro-pag.pages.dev", "en--coinbase-pro-pag.pages.dev"),
        ("a--b.example.com", "a--b.example.com"),
        ("EN--COINBASE-PRO-PAG.PAGES.DEV.", "en--coinbase-pro-pag.pages.dev"),
        ("xn--fiqs8s.cn", "xn--fiqs8s.cn"),           # 合法 punycode TLD 照旧收
        ("bücher.example", "xn--bcher-kva.example"),  # 非 ASCII 照旧走 idna
    ]
    for raw, want in cases:
        assert normalize_domain(raw) == want, (raw, want, normalize_domain(raw))


def test_domain_reject_table():
    cases = [
        "",                        # 空
        "   ",
        "example.com..",           # 去一个点后仍出现空标签
        "localhost",               # 单标签
        "1.2.3.4",                 # 全数字末标签 = IP
        "256.1.1.1",               # 全数字末标签
        "example.123",             # 纯数字 TLD 不存在
        "_dmarc.example.com",      # 下划线
        "abc-.com",                # 标签尾连字符
        "a" * 64 + ".com",       # 标签 64 字节
        "a" * 63 + "." + "b" * 63 + "." + "c" * 63 + "." + "d" * 58 + ".com",  # 总长 254
        "a..com",                  # 空标签
        None,
        "exa mple.com",            # 内部空白
        # B1 追加修:ASCII 分支下仍拒的形状
        "-bad.example.com",        # 标签首连字符
        "bad-.example.com",        # 标签尾连字符(已有 abc-.com 同型,重复钉)
        "xn--.example.com",        # xn-- 无负载(首尾都是连字符,ASCII 规则也拒)
    ]
    for raw in cases:
        assert normalize_domain(raw) is None, (raw, normalize_domain(raw))


def test_xn_ascii_fallback():
    """#1001:xn-- 开头但 idna 解码失败的 ASCII 标签,符合普通 ASCII
    标签规则的按普通主机名照收(浏览器 WHATWG 快速路径同款);
    合法 punycode 照旧转写,真非法形状仍拒。"""
    # tweetfeed 镜像 2025-09-01 实测被拒的 6 个,改后全部收为原串小写
    accepted = [
        "xn--n-cop-iyu.anav.iposepo.dns.army",
        "xn--userinfo-mr3d.ninlineid46s.dynv6.net",
        "xn--nidlogin-2p3d.apollo.r-e.kr",
        "xn--hihonejp-nl8ec463w.duckdns.org",
        "xn--cnms-kjr.dmdoc.dynv6.net",
        "xn--acnms-gzu.dmdoc.dynv6.net",
        "xn--0000.example",        # 原拒表样:非法 punycode 但 ASCII 规则合法
        "XN--N-COP-IYU.ANAV.IOSEPO.DNS.ARMY",  # 大小写归一小写
    ]
    for raw in accepted:
        assert normalize_domain(raw) == raw.lower(), (raw, normalize_domain(raw))
    # 合法 punycode 行为不变
    assert normalize_domain("xn--fiqs8s.cn") == "xn--fiqs8s.cn"
    # 真非法仍拒:内部空格 / 超长标签 / 首尾连字符
    rejected = [
        "xn--abc def.example.com",         # 内部空格
        "xn--" + "a" * 60 + ".example.com",   # 标签 64 字节
        "-xn--abc.example.com",             # 标签首连字符
        "xn--abc-.example.com",             # 标签尾连字符
    ]
    for raw in rejected:
        assert normalize_domain(raw) is None, (raw, normalize_domain(raw))
    # URL 主机名走同一函数,同款生效
    assert normalize_url("http://xn--n-cop-iyu.anav.iposepo.dns.army/x") == \
        "http://xn--n-cop-iyu.anav.iposepo.dns.army/x"
    # 原 URL 拒样:这条实际测的是 normalize_url 的空白拒绝(含空格在
    # 到达域名归一前就被拒,到不了 xn-- 回退),留作空白闸的钉子
    assert normalize_url("http://xn--abc def.example.com/") is None
    # URL 主机真能走到域名归一的拒样:尾连字符标签解不出且非纯 ASCII
    # 整域名回退不生效(#1001 修批 P2-1)
    assert normalize_url("http://xn--abc-.example.com/") is None
    # 含非英文字符的域名不走回退,和浏览器一致(#1001 修批 P2-2):
    # 整串过 UTS-46,任一 xn-- 标签解不出就整个失败
    assert normalize_domain("例子.xn--n-cop-iyu.net") is None
    # 非 ASCII 域名里真正非法的标签仍拒整串(不放宽)
    assert normalize_domain("例子.xn--abc def.net") is None
    # 钉住 ascii_only 取在小写之前:原串含开尔文符号 U+212A,小写后
    # 变纯 ASCII(kexample),但回退不该生效
    assert normalize_domain("xn--n-cop-iyu.\u212aexample.com") is None


# ---------------------------------------------------------------- url

def test_url_accept_table():
    cases = [
        # (raw, canonical)
        ("HTTP://EXAMPLE.COM", "http://example.com/"),            # 协议与主机大小写
        ("https://example.com", "https://example.com/"),          # 空路径补 /
        ("http://example.com:80/x", "http://example.com/x"),      # 缺省端口去除
        ("https://example.com:443/", "https://example.com/"),     # 缺省端口去除
        ("http://example.com:8080/", "http://example.com:8080/"),  # 自定义端口保留
        ("http://user:pass@example.com/x", "http://example.com/x"),  # 用户名密码丢弃
        ("http://中文.example.com/a", "http://xn--fiq228c.example.com/a"),  # IDNA 主机
        ("http://1.2.3.4/x", "http://1.2.3.4/x"),                 # IPv4 字面量
        ("http://[2001:db8::1]:8080/", "http://[2001:db8::1]:8080/"),  # IPv6 字面量
        ("https://example.com/p/a?b=1&a=2", "https://example.com/p/a?b=1&a=2"),  # 查询原样不排序
        ("https://example.com/x#sec-2", "https://example.com/x#sec-2"),  # 片段原样保留
        ("https://example.com/?q=1#top", "https://example.com/?q=1#top"),
        ("http://example.com/p/", "http://example.com/p/"),       # 尾斜杠不去
        ("http://example.com/p%20a", "http://example.com/p%20a"),  # 不解百分号
        # 评审 P2(#979 修批):空 `?` / 空 `#` 不留——urlunsplit 把空 query /
        # fragment 直接丢,钉住现状防将来改写 urlunsplit 参数时漂移。
        ("http://a.com/?", "http://a.com/"),
        ("http://a.com/#", "http://a.com/"),
    ]
    for raw, want in cases:
        assert normalize_url(raw) == want, (raw, want, normalize_url(raw))


def test_url_fragment_preserved_verbatim():
    # 第三轮所有者裁(rulings.md 第三轮第 5 条):片段不能丢,要在详情里显示。
    # 变异靶:把 urlunsplit 的 fragment 传 None 会让本用例变红。
    assert normalize_url("https://example.com/page#routing/flag?x=1") == (
        "https://example.com/page#routing/flag?x=1"
    )
    k = recognize("https://example.com/page#routing/flag?x=1")
    assert k is not None and k.type == "url"
    assert k.value == "https://example.com/page#routing/flag?x=1"


def test_url_default_port_removed():
    # 变异靶:去掉「port == 缺省时不写端口」的分支会让本用例变红。
    assert normalize_url("http://example.com:80/") == "http://example.com/"
    assert normalize_url("https://example.com:443/x") == "https://example.com/x"


def test_url_reject_table():
    cases = [
        "ftp://example.com/",        # 非 http(s) 协议
        "mailto:a@example.com",
        "http://exa mple.com/",      # 空白
        "http://ex\tample.com/",     # 控制字符
        "http://example.com:abc/",   # 非法端口
        "http://_dmarc.example.com/",  # 主机过不了域名规则
        "http:///nohost",            # 无主机
        "http://example.com/" + "x" * 2100,  # 超长 > 2048
        "http://a.com\\@b.com/",             # 评审 P2:反斜杠不收(浏览器当 /,urlsplit 不当,两边主机不一致)
        "",
        None,
    ]
    for raw in cases:
        assert normalize_url(raw) is None, (raw, normalize_url(raw))


# ---------------------------------------------------------------- hash

def test_hash_accept_table():
    md5 = "d41d8cd98f00b204e9800998ecf8427e"
    sha1 = "da39a3ee5e6b4b0d3255bfef95601890afd80709"
    sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    sha512 = "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce" \
             "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
    cases = [
        (md5, f"md5:{md5}"),
        (sha1.upper(), f"sha1:{sha1}"),                    # 大小写归一
        ("SHA256:" + sha256, f"sha256:{sha256}"),           # 前缀冒号
        ("sha256=" + sha256, f"sha256:{sha256}"),           # 前缀等号
        ("Md5:" + md5, f"md5:{md5}"),                       # 前缀大小写不敏感
        (sha512, f"sha512:{sha512}"),
    ]
    for raw, want in cases:
        assert normalize_hash(raw) == want, (raw, want, normalize_hash(raw))


def test_hash_reject_table():
    cases = [
        "d41d8cd98f00b204e9800998ecf8427",   # 31 位
        "d41d8cd98f00b204e9800998ecf8427ee",  # 33 位
        "da39a3ee5e6b4b0d3255bfef95601890afd8070",   # 39 位(sha1 少 1)
        "e" * 63,                            # 63 位
        "e" * 129,                           # 129 位
        "zz" * 16,                           # 非十六进制
        "md5:",                              # 前缀后空
        "sha256:" + "d" * 32,                 # 评审 P1-2:前缀与长度不一致 → None
        "md5=" + "d" * 64,                    # 评审 P1-2:前缀与长度不一致 → None
        "g41d8cd98f00b204e9800998ecf8427e",  # g 不是十六进制
        "",
        None,
    ]
    for raw in cases:
        assert normalize_hash(raw) is None, (raw, normalize_hash(raw))


# ---------------------------------------------------------------- recognize

def test_recognize_order_table():
    hex64 = "e" * 64
    cases = [
        # (raw, expected)  expected=None 或 (type, value)
        ("1.2.3.4", None),                       # IP → None(IP 路径管)
        ("2001:db8::1", None),                   # IPv6 → None
        ("1.2.3.0/24", None),                    # CIDR → None
        ("example.com/path", None),              # 有 / 无 :// → None
        ("http://1.2.3.4/x#f", ("url", "http://1.2.3.4/x#f")),
        (hex64, ("hash", f"sha256:{'e' * 64}")),
        # 评审 P1-1(#979 修批):recognize 收带前缀哈希(变异靶:去掉
        # recognize 的新前缀分支,这两行落进域名支变 None → 红)。
        ("sha256:" + "e" * 64, ("hash", f"sha256:{'e' * 64}")),
        ("MD5=" + "d" * 32, ("hash", "md5:" + "d" * 32)),
        ("example.com", ("domain", "example.com")),
        ("no valid key!!", None),
        ("", None),
        ("   ", None),
        (None, None),
    ]
    for raw, want in cases:
        got = recognize(raw)
        if want is None:
            assert got is None, (raw, got)
        else:
            assert got == Key(type=want[0], value=want[1], raw=raw), (raw, got, want)


def test_recognize_keeps_stripped_raw():
    k = recognize("  EXAMPLE.COM  ")
    assert k == Key(type="domain", value="example.com", raw="EXAMPLE.COM")

# ── #678 B3(#983):写坏 IP / 孤词不得被当成域名(宁少算)──────────
# 拒绝规则本身(单标签、末段纯数字)在 B1 已入 normalize_domain;本组
# 钉端到端口径:批量识别(经 recognize)与单键端点守同一套。

def test_recognize_rejects_malformed_ip_and_lone_words():
    cases = [
        "999.1.1.1",     # 写坏的 IPv4(末段纯数字)
        "10.0.0.256",    # 越界八位组(末段纯数字)
        "999",           # 孤词(单标签)
        "1.2.3.4.5",     # 五段串(末段纯数字)
        "localhost",     # 单标签
        "example",       # 孤词(单标签)
    ]
    for raw in cases:
        assert normalize_domain(raw) is None, (raw, normalize_domain(raw))
        assert recognize(raw) is None, (raw, recognize(raw))


def test_recognize_accepts_normal_domains_unaffected():
    k = recognize("foo1.example.com")
    assert k is not None and k.type == "domain" and k.value == "foo1.example.com"
    assert normalize_domain("xn--0zwm56d.com") == "xn--0zwm56d.com"
    assert normalize_domain("example.com") == "example.com"


# ── 分型规则绊线(#2195 裁决第 9 条)────────────────────────────
# 这条是绊线:下面 51 条样本钉住 recognize 全部分支与三个 normalize_*
# 的主要收 / 不收边界,合成一份指纹。规则真变了指纹就会对不上——红了
# 不是把规则改回去,而是:①升 _strkeys.KEYS_FORMAT_REV 让存量键库
# 重建;②更新下面两个常量(指纹 + 配对版本)。
# 说实话的边界:这条测试只能逼人动常量——换了指纹却没升版本它拦
# 不住,靠评审看配对版本常量有没有跟着分型规则一起动。

_RECOGNIZE_FINGERPRINT_REV = 2   # 与 _strkeys.KEYS_FORMAT_REV 配对
_RECOGNIZE_FINGERPRINT = "0cd30599b8301030da38c47e7dd339e2beae41532fc73b001c6754d432875e3f"

_FINGERPRINT_FAIL_HINT = (
    "分型或规范化规则变了:同时升 KEYS_FORMAT_REV 让证据索引重建,"
    "再更新这里的两个常量"
)
_FINGERPRINT_REV_HINT = (
    "KEYS_FORMAT_REV 与配对版本对不上(行值格式或分型规则升了版本):"
    "把 _RECOGNIZE_FINGERPRINT_REV 跟到同一版;分型规则没变就不用动指纹"
)

# 样本固定不动:改动规则时这里是旧基线的证据,不是要跟着改的表。
_FINGERPRINT_SAMPLES = [
    # URL 分支(含 ://)
    "https://example.com",
    "HTTP://EXAMPLE.COM",
    "http://example.com:80/x",                     # 缺省端口去除
    "http://example.com:8080/",                    # 自定义端口保留
    "http://user:pass@example.com/x",              # 用户名密码丢弃
    "https://example.com/p/a?b=1&a=2",             # 查询串原样
    "https://example.com/x#sec-2",                 # 片段原样
    "http://a.com\\@b.com/",                       # 反斜杠不收 → None
    "ftp://example.com/",                          # 非 http(s) → None
    "http://example.com/" + "x" * 2100,            # 超长 → None
    # 有 / 无 ://(路径串与 CIDR 同拒)
    "example.com/path",
    "1.2.3.0/24",
    "https://example.com:443/",                     # 缺省端口去除
    "http://example.com:abc/",                      # 非法端口 → None
    # 哈希分支:四种长度裸十六进制 + 前缀
    "d41d8cd98f00b204e9800998ecf8427e",            # 32 位 md5
    "da39a3ee5e6b4b0d3255bfef95601890afd80709",    # 40 位 sha1
    "D41D8CD98F00B204E9800998ECF8427E",             # 哈希正文大写 → 归一小写
    "e" * 64,                                      # 64 位 sha256
    "f" * 128,                                     # 128 位 sha512
    "SHA256:" + "a" * 64,                          # 前缀冒号,与前缀一致
    "md5=" + "d" * 32,                             # 前缀等号
    "md5=" + "d" * 64,                             # 前缀矛盾 → None
    "SHA1=" + "b" * 40,                            # 前缀大写归一
    "e" * 63,                                      # 63 位 → None
    "d41d8cd98f00b204e9800998ecf8427",             # 31 位 → None
    "g41d8cd98f00b204e9800998ecf8427e",            # 非十六进制 → None
    # IP 让路
    "1.2.3.4",
    "2001:db8::1",
    # 域名分支及边界
    "example.com",
    "EXAMPLE.COM.",                                # 大写 + 去一个末尾点
    "163.com",                                     # 数字中间标签合法
    "xn--0zwm56d.com",                             # punycode A-label
    "bücher.example",                              # 非 ASCII → xn--
    "en--coinbase-pro-pag.pages.dev",              # ASCII 连字符回退
    "a..com",                                      # 空标签 → None
    "localhost",                                   # 单标签 → None
    "999.1.1.1",                                   # 写坏 IP(末段纯数字)→ None
    "example.123",                                 # 纯数字 TLD → None
    "-bad.example.com",                            # 标签首连字符 → None
    "no valid key!!",                              # → None
    "",                                            # 空 → None
    "   ",                                         # 纯空白 → None
    # 补充边界(#2198 评审 R1-1):URL 主机是 IP 字面量
    "http://1.2.3.4/x",                             # IPv4 主机原样
    "http://[2001:db8::1]:8080/",                   # IPv6 主机套方括号
    "xn--0000.example",                             # 解不出 punycode 的 xn-- 照收(#1001 回退)
    "http://ex\tample.com/",                        # URL 含制表符 → None
    "a" * 64 + ".com",                              # 64 字节标签 → None
    # 次要同族缺口(评审第 7 条)
    "https://bücher.example/",                      # URL 主机是非 ASCII 域名
    "http:///nohost",                               # 空主机 → None
    "https://example.com/" + "x" * 2028,            # 正好 2048 长,收
    "xn--0000.bücher.example",                      # 非 ASCII 域名里解不出的 xn-- → 整串 None
]


def test_recognize_rules_fingerprint_paired_with_format_rev():
    import hashlib
    import json

    from ipdb._strkeys import KEYS_FORMAT_REV

    pairs = []
    for raw in _FINGERPRINT_SAMPLES:
        k = recognize(raw)
        pairs.append(None if k is None else (k.type, k.value))
    fingerprint = hashlib.sha256(
        json.dumps(pairs, sort_keys=True, ensure_ascii=True).encode("utf-8")
    ).hexdigest()
    assert fingerprint == _RECOGNIZE_FINGERPRINT, _FINGERPRINT_FAIL_HINT
    assert KEYS_FORMAT_REV == _RECOGNIZE_FINGERPRINT_REV, _FINGERPRINT_REV_HINT
