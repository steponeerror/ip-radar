# ── 自带递归解析器(可选 compose 服务,`resolver` profile;#1047 刀 D1)──
# Unbound 钉精确版本:Alpine 仓库只留每个包的最新一版,上游一出新版这个钉
# 就在构建时变红——升级时改这里的版本号 + docker-compose.yml 的 image tag
# 两处(设计稿 cut2-dns/design.md §2.1)。
FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc

# alpine 的 unbound 包自带 unbound 用户(uid=100, gid=101),直接用、不自建。
# 构建期 root 活:DNSSEC 根信任锚(运行期按 RFC 5011 自更新,文件和目录须归
# unbound 可写)、运行期目录、配置检查。
RUN apk add --no-cache unbound=1.26.3-r0
RUN mkdir -p /var/lib/unbound /run/unbound \
    && chown unbound:unbound /var/lib/unbound /run/unbound
# unbound-anchor 在文件还不存在时写完锚、打印 success 仍退出 1(镜像内 -v 实测:
# "/tmp/k.key does not exist / success: the anchor is ok / rc=1";第二跑
# "/tmp/k.key has content / success: the anchor is ok / rc=0")——所以括起来
# 重试一次;两跑都红才是真失败。test -s 兜住空文件。
RUN ( unbound-anchor -a /var/lib/unbound/root.key \
      || unbound-anchor -a /var/lib/unbound/root.key ) \
    && test -s /var/lib/unbound/root.key \
    && chown unbound:unbound /var/lib/unbound/root.key

COPY docker/unbound/unbound.conf /etc/unbound/unbound.conf
RUN unbound-checkconf /etc/unbound/unbound.conf

USER unbound
CMD ["unbound", "-c", "/etc/unbound/unbound.conf"]
