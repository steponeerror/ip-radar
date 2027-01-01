"""统一错误信封(spec 2026-08-28 §5.3)。

所有 HTTP 错误响应统一为 {"error":{code,message,detail?,retry_after?}};
status code 全部透传不变。两层码:
- 语义码 ErrorCode(raise 用):仅收 ApiError 显式 raise 的码;
- 通用兜底码:普通 HTTPException / require_ready 头按字符串映射
  (warming/no_sources/bad_request 等),不经枚举直入 envelope。
"""
from enum import Enum

# warming 503 的建议重试间隔(秒)
RETRY_AFTER_WARMING = 30


class ErrorCode(str, Enum):
    invalid_ip = "invalid_ip"
    invalid_key = "invalid_key"          # 400 GET /api/lookup 认不出的键(#678 契约 §3)
    source_not_found = "source_not_found"
    source_not_removable = "source_not_removable"  # 409 运行期移除被拒(#1797:非数据目录源,或搬走后跨文件检查不过、文件已放回)
    source_still_registered = "source_still_registered"  # 409 清盘对象仍是活源(注册表/仓内源表里有,#1799)
    api_key_not_found = "api_key_not_found"  # 404 密钥行不存在(AS-8:与源 404 分码)
    not_found = "not_found"              # 404 资源不存在(guard 伪装端点不存在等;
                                         # 与 _HTTP_FALLBACK_CODE[404] 同串)
    eval_busy = "eval_busy"
    internal = "internal"
    unauthorized = "unauthorized"        # 401 未登录/凭证失效
    forbidden = "forbidden"              # 403 已登录但非超管
    key_type_disabled = "key_type_disabled"  # 403 按类型总开关关掉的键查询(#1371 decisions.md D8)
    source_license_disabled = "source_license_disabled"  # 403 许可停用(代码钉死)源启用被拒(#1747)
    source_disabled = "source_disabled"      # 409 停用源的手动刷新被拒(#1747 评审 P2-7)
    admin_disabled = "admin_disabled"    # 503 fail-closed:admin 未配置
    rate_limited = "rate_limited"        # 429 限流
    total_deadline = "total_deadline"    # done 事件收尾码:整条流超过总时长帽(#2243;只走流上 done-error,不走 HTTP 信封)


# 语义码 → HTTP 状态(ApiError.status 的唯一真相)
_STATUS: dict = {
    ErrorCode.invalid_ip: 400,
    ErrorCode.invalid_key: 400,
    ErrorCode.source_not_found: 404,
    ErrorCode.source_not_removable: 409,
    ErrorCode.source_still_registered: 409,
    ErrorCode.api_key_not_found: 404,
    ErrorCode.not_found: 404,
    ErrorCode.eval_busy: 409,
    ErrorCode.internal: 500,
    ErrorCode.unauthorized: 401,
    ErrorCode.forbidden: 403,
    ErrorCode.key_type_disabled: 403,
    ErrorCode.source_license_disabled: 403,
    ErrorCode.source_disabled: 409,
    ErrorCode.admin_disabled: 503,
    ErrorCode.rate_limited: 429,
    ErrorCode.total_deadline: 503,   # 服务端主动收尾可重试;现役路径只出现在 done 事件,不出 HTTP 信封(#2243)
}


class ApiError(Exception):
    """路由可 raise 的语义错误;handler 收敛为信封 + 映射状态码。"""

    def __init__(self, code, message, detail=None, retry_after=None):
        self.code = code if isinstance(code, ErrorCode) else ErrorCode(code)
        self.message = message
        self.detail = detail
        self.retry_after = retry_after

    @property
    def status(self) -> int:
        return _STATUS[self.code]

    def envelope(self) -> dict:
        return envelope(self.code.value, self.message,
                        self.detail, self.retry_after)


def envelope(code: str, message: str, detail=None, retry_after=None) -> dict:
    """构造信封 dict(可选字段缺省即不出现)。"""
    err = {"code": code, "message": message}
    if detail is not None:
        err["detail"] = detail
    if retry_after is not None:
        err["retry_after"] = retry_after
    return {"error": err}
