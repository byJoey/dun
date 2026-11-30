# Podman/NAT 下的 Cloudflare WS 回源

上游 `v1.1.5` 的 CF WS 回源监听器按 TCP 对端地址检查 Cloudflare IP 网段。部分容器端口转发会把 TCP 对端改成容器网关，使原版 dun 在返回 HTTP 响应前关闭连接，Cloudflare 可能因此返回 520。通过外部请求与 `ss` 的时间关联确认这一现象后，再考虑启用兼容模式。

兼容模式默认关闭。启用后，原 CF WS 监听端口改用 HTTPS。Cloudflare IP 网段仍按上游规则放行，其他对端必须同时匹配配置的单个网关 IP、`.ws.host` 和唯一有效的 `X-Dun-Origin-Auth` 密钥。放行的请求进入原有 WS、订阅或伪装站路由前会移除这个请求头。配置缺失或无效时，dun 保留原有 HTTP 监听和 Cloudflare IP 校验，并在提供了无效配置时记录诊断信息。

Cloudflare 使用 Full (strict) 验证回源证书。静态请求头仍是可重放的凭据，能从相同网关发起请求的人在拿到密钥后可冒用它。将密钥和私钥保存在仅管理员可读的位置，发现泄露时及时轮换。

## 部署前检查

本文以已经运行 dun `1.1.5`、使用 systemd 的 Linux amd64 容器为例。服务器仅需预编译文件和现有的轻量工具，配置中的主机名、端口和网关以实际观测为准。

```sh
uname -m
df -h /usr/local/bin /root
/usr/local/bin/dun version
systemctl is-active dun.service dun-sb.service
systemctl show -p ExecStart -p User -p FragmentPath -p DropInPaths dun.service
stat -c '%U:%G %a %n' /usr/local/bin/dun
```

如果已有 `jq`，可用 `jq '.ws | {host, port, pub_port, inner}' /etc/dun/state.json` 查看所需字段。`.ws.port` 是容器内 dun 的监听端口，`.ws.pub_port` 是 Cloudflare Origin Rule 指向的外部转发端口，`.ws.inner` 是本地 sing-box 的监听端口。用 `ss -tan` 观察收到外部域名请求时 `.ws.port` 的 TCP 对端。若显示 `::ffff:` 前缀，可填写其对应的 IPv4 地址。

在切换前记录当前 Cloudflare 代理 DNS、目标主机的 Origin Rule、有效的 SSL Configuration Rule 和请求头规则，便于恢复。用现有客户端验证 Reality、AnyTLS 和订阅的基线，并记录 CF WS 握手结果。保护含有密钥、节点链接或内部地址的记录。

## 准备回源证书和 Cloudflare 规则

1. 为 `.ws.host` 签发 Cloudflare Origin CA 证书，或使用 Cloudflare 信任的公有 CA 证书。证书的 SAN 必须覆盖该主机名，PEM 证书文件应包含所需的中间证书。Cloudflare Origin CA 证书适用于经 Cloudflare 代理的 DNS 记录，DNS-only 访问者的浏览器通常不信任该 CA。现有 Reality/AnyTLS 证书的域名及路径可能不同。为 WS 使用单独的文件并保护好私钥。 [Cloudflare Origin CA](https://developers.cloudflare.com/ssl/origin-configuration/origin-ca/)
2. 在可信设备上用密码学安全随机源生成 32 字节随机值并以 64 个小写十六进制字符保存。可使用可信设备已有的 `openssl rand -hex 32`。通过受保护的编辑器或密码管理器处理密钥，避免出现在命令参数、共享终端输出、日志或 GitHub。
3. 在 Cloudflare 为目标 WS 主机名准备 Request Header Transform Rule，暂时禁用。匹配式示例为 `(http.host eq "ws.example.com" and ssl)`。`ssl` 将凭据限制在经 HTTPS 抵达 Cloudflare 的请求，避免访客以 HTTP 访问时把凭据发往明文回源。使用 **Set static** 设置 `X-Dun-Origin-Auth`，值为上一步的密钥。确认规则顺序使最终值覆盖客户端提供的同名请求头，并应用于 WebSocket 初始 Upgrade 请求。 [Cloudflare 请求头转换规则](https://developers.cloudflare.com/rules/transform/request-header-modification/) · [Cloudflare `ssl` 字段](https://developers.cloudflare.com/ruleset-engine/rules-language/fields/reference/ssl/)
4. 为同一主机准备 Cloudflare Configuration Rule，将 SSL 模式设置为 **Full (strict)**。上游安装 WS 时会为该主机创建 Flexible 规则，应更新原规则或确认新规则生效的优先级。核对现有 Origin Rule 仍指向 `.ws.pub_port`，原始 WS 主机名用于回源 HTTP Host 和 TLS 证书验证。按实际控制面板验证规则可用性，避免改变全域 SSL 模式。 [Cloudflare Full (strict)](https://developers.cloudflare.com/ssl/origin-configuration/ssl-modes/full-strict/) · [Cloudflare Origin Rules](https://developers.cloudflare.com/rules/origin-rules/)

在维护窗口重启 dun 并先启用该主机的 Full (strict) 规则。确认该主机的有效回源模式和 TLS 证书后，再启用包含密钥的请求头规则。切换期间 CF WS 连接可能短暂中断。

## 下载、校验和备份

先在 [指定标签的发布页面](https://github.com/zerys/dun/releases/tag/v1.1.5-podman.1) 核对标签、构建结果和审核过的提交。SHA256 用于核对下载文件与发布资产，发布来源仍需核对。在 root shell 中执行以下命令，并记下最后显示的备份目录。

```sh
(
  set -eu
  umask 077
  test "$(uname -m)" = x86_64
  test -f /usr/local/bin/dun
  test ! -L /usr/local/bin/dun
  test ! -e /etc/dun/nat-origin.env
  test ! -e /etc/systemd/system/dun.service.d/90-nat-origin.conf

  tag=v1.1.5-podman.1
  release="https://github.com/zerys/dun/releases/download/$tag"
  download_dir=$(mktemp -d /root/dun-podman-download.XXXXXX)
  trap 'rm -f -- "$download_dir/dun-linux-amd64" "$download_dir/SHA256SUMS"; rmdir -- "$download_dir"' EXIT
  cd "$download_dir"
  curl -fsSL "$release/dun-linux-amd64" -o dun-linux-amd64
  curl -fsSL "$release/SHA256SUMS" -o SHA256SUMS
  sha256sum --strict -c SHA256SUMS

  backup=$(mktemp -d /root/dun-pre-podman.XXXXXX)
  cp -p -- /usr/local/bin/dun "$backup/dun"
  cp -p -- /etc/dun/state.json /etc/dun/sing-box.json "$backup/"
  systemctl cat dun.service > "$backup/dun.service.txt"
  printf '原版备份目录 %s\n' "$backup"

  staged=$(mktemp /usr/local/bin/.dun-podman.XXXXXX)
  trap 'rm -f -- "$staged" "$download_dir/dun-linux-amd64" "$download_dir/SHA256SUMS"; rmdir -- "$download_dir"' EXIT
  cp -- dun-linux-amd64 "$staged"
  chown --reference=/usr/local/bin/dun "$staged"
  chmod --reference=/usr/local/bin/dun "$staged"
  test "$("$staged" version)" = "dun ${tag#v}"
  printf '已校验版本 %s\n' "$("$staged" version)"
  mv -f -- "$staged" /usr/local/bin/dun
)
```

脚本假定这是该容器首次启用这份兼容配置。遇到同名环境文件或 drop-in 时先核对并备份已有配置，然后按已有部署调整。原服务在后续重启前仍使用旧进程。

## 配置 systemd 后重启

将 PEM 证书和私钥安全地放到 `/etc/dun/nat-origin/`，将目录权限设为 `0700`，文件权限设为 `0600`。上游 `dun.service` 默认以 root 运行，自定义运行用户时需让该用户可读取证书和私钥。确认这些路径未被其他服务占用。

```sh
install -d -m 0700 /etc/dun/nat-origin
install -d -m 0755 /etc/systemd/system/dun.service.d
(umask 077; set -C; : > /etc/dun/nat-origin.env)
```

仅在首次配置时创建环境文件，随后用本机受控编辑器填入四个值。示例中的网关地址和密钥占位符都需要替换。

```ini
DUN_NAT_GATEWAY=192.0.2.1
DUN_ORIGIN_TOKEN=<64个小写十六进制字符>
DUN_ORIGIN_TLS_CERT=/etc/dun/nat-origin/cert.pem
DUN_ORIGIN_TLS_KEY=/etc/dun/nat-origin/key.pem
```

在 `/etc/systemd/system/dun.service.d/90-nat-origin.conf` 写入以下内容。

```ini
[Service]
EnvironmentFile=/etc/dun/nat-origin.env
```

确认 Cloudflare 两项规则已经准备好，然后重启 dun。按前述顺序启用该主机的规则。部署期间无需重建节点或重启 `dun-sb.service`。

```sh
systemctl daemon-reload
systemctl restart dun.service
systemctl is-active dun.service dun-sb.service
journalctl -u dun.service -n 30 --no-pager
```

## 验证回源和节点

1. 先从容器内验证回源端口的 TLS 证书。将下例的主机名和 `.ws.port` 改为实际值。使用 Cloudflare Origin CA 时，增加 `-CAfile /path/to/cloudflare-origin-ca-root.pem`，CA 文件从 Cloudflare 官方文档取得。期望证书校验成功。 [Cloudflare Origin CA 根证书](https://developers.cloudflare.com/ssl/origin-configuration/origin-ca/#cloudflare-origin-ca-root-certificate)

   ```sh
   ws_host=ws.example.com
   ws_port=8443
   openssl s_client -connect "127.0.0.1:$ws_port" -servername "$ws_host" \
     -verify_hostname "$ws_host" -verify_return_error -brief </dev/null
   ```

   可在已具备 `openssl` 的可信环境测试实际转发端口。TLS 证书验证用于确认监听器和证书可用。TLS 握手完成后，来自 localhost 的 HTTPS 请求仍须通过回源来源校验。
2. 从外网用 HTTPS 访问目标域名，核对实际请求抵达回源且 520 消失。`/` 的预期响应取决于伪装站配置。520 仍在时依次核对请求头规则、实际对端地址、有效的 SSL 模式和证书、原有 Origin Rule 端口及代理 DNS。
3. 在专用客户端或 WebSocket 测试工具上访问 `wss://` 的真实主机名和 `.ws.path`，核对 Upgrade 返回 HTTP `101`。也可在可信终端把下例 URL 改为客户端使用的 HTTPS 握手地址，按该地址使用边缘端口。收到 `101` 后等待超时符合该测试的预期。然后用原有节点做一次完整的连接和流量测试，以验证 dun 到 sing-box 的链路。若仅 WS 握手失败，继续核对路径、Upgrade 请求和本地 `.ws.inner` 的监听。

   ```sh
   curl --http1.1 --silent --max-time 8 --dump-header - --output /dev/null \
     -H 'Connection: Upgrade' -H 'Upgrade: websocket' \
     -H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' \
     'https://ws.example.com/replace-with-existing-ws-path'
   ```

4. 在授权的测试环境中，用指定网关来源直接向 HTTPS 回源发送缺失、错误或重复密钥的请求，预期请求被拒绝。核对非 Cloudflare 且非指定网关的请求无法凭 `CF-Connecting-IP` 或 `X-Forwarded-For` 获得访问。可用可控后端确认授权请求中已移除 `X-Dun-Origin-Auth`。
5. 复测现有订阅、Reality 和 AnyTLS。确认两个服务均为 `active`，用 `df -h` 和 `free -h` 核对磁盘与内存。分享问题日志前移除凭据、节点路径、UUID 和订阅链接。

## 回滚与密钥轮换

若部署失败，先关闭本次添加的 Cloudflare 请求头规则，然后将该主机的回源 SSL 恢复到部署前记录的模式。若调整过 Origin Rule，将其恢复到原值。将 `backup` 改为下载步骤记录的目录，恢复原二进制、移走本次新增的 drop-in 和环境文件，然后重新加载配置并重启 dun。原版防护恢复后，原有 NAT 520 可能重新出现。

```sh
(
  set -eu
  umask 077
  backup=/root/dun-pre-podman.REPLACE_ME
  test -f "$backup/dun"
  staged=$(mktemp /usr/local/bin/.dun-rollback.XXXXXX)
  trap 'rm -f -- "$staged"' EXIT
  cp -p -- "$backup/dun" "$staged"
  mv -f -- "$staged" /usr/local/bin/dun
  dropin=/etc/systemd/system/dun.service.d/90-nat-origin.conf
  if [ -f "$dropin" ]; then mv -- "$dropin" "$backup/90-nat-origin.conf.disabled"; fi
  if [ -f /etc/dun/nat-origin.env ]; then
    mv -- /etc/dun/nat-origin.env "$backup/nat-origin.env.disabled"
  fi
  systemctl daemon-reload
  systemctl restart dun.service
  /usr/local/bin/dun version
  systemctl is-active dun.service dun-sb.service
)
```

复测原有协议及订阅。备份目录含私密配置，保留一个可用回滚版本并适时清理废弃密钥。轮换时生成新密钥，在同一维护窗口更新 `nat-origin.env` 和 Cloudflare 静态请求头，重启 `dun.service` 后复测 HTTPS 回源和 WS。切换期间两端密钥短暂不一致会拒绝 NAT 请求。该 WS 证书独立于 dun 自己的证书续期，替换证书和私钥后也需重启 `dun.service`。

`dun upgrade`、菜单中的 dun 自升级和上游安装脚本会从上游发布渠道替换 dun，可能恢复原版监听行为。定制版本使用 Fork 的指定发布标签更新。`dun update` 更新 sing-box。菜单「改端口」中的「重新应用 WS 端口」、重新安装 WS 或更换 Cloudflare 区域会把 dun 管理的主机规则写回 Flexible。执行这些操作前先停用包含密钥的请求头规则，等 Full (strict) 恢复生效后再启用请求头规则。
