# M2 测试镜像：宿主编译好的 peervpn + 宿主机收集的 ping/依赖库（见 prepare_rootfs.sh）
# 全程离线，无 apt。构建（在仓库根目录）：docker build -f docker/Dockerfile -t pvpn-m2 .
FROM debian:bookworm-slim

COPY build/peervpn /usr/local/bin/peervpn
COPY docker/rootfs/ /

ENTRYPOINT ["/usr/local/bin/peervpn"]
