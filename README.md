# UnionGate

UnionGate 是基于 [Minekube Gate](https://github.com/minekube/gate) 的 [UnionEntryDocker](https://github.com/MUAlliance/UnionEntryDocker) 实现。

集成 Velocity、frps、ProxiedProxy、mua-proxy-plugin、authlib-injector、MappedDimensionName 的功能，开箱即用。

## Quick Start

从 [Releases](https://github.com/Dainsleif233/UnionGate/releases/tag/latest) 下载最新构建。

生成默认配置:
```shell
gate config --write
```

修改字段:
| 项 | 字段 | 说明 |
| --- | --- | --- |
| 端口 | `config.bind` | 玩家连接地址，默认 `0.0.0.0:25565` |
| frps 端口 | `frps.bindPort` / `frps.kcpBindPort` / `frps.quicBindPort` | TCP / KCP / QUIC，默认 `7001` / `7002` / `7003` |
| frps 令牌 | `frps.token` | 自行设置 |
| 接入点 ID | `union.proxiedProxy.entryId` | 自行设置，如 `SJMC` / `JSUMC-HK` |

初次运行:
```shell
gate --config config.yml
```
将会生成 `PrivateKey.pem`、`PublicKey.pem`、`entry.json` 三个文件。

正常运行后将 `服务器地址`、`frps 端口`、`frps 令牌`、`entry.json` 提交给 Union 管理员。

并开放入站流量: `25565/tcp`、`7001/tcp`、`7002/udp`、`7003/udp`

## Daemon

```ini
# /etc/systemd/system/gate.service
[Unit]
Description=UnionGate
After=network.target

[Service]
User=root
WorkingDirectory=/opt/gate
ExecStart=/opt/gate/gate_linux_amd64 --config config.yml
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

## Update (Beta)

手动更新:
```shell
gate update
```

自动更新:
```yaml
update:
  enabled: true
  manifestUrl: "https://github.com/Dainsleif233/UnionGate/releases/download/latest/manifest.json"
  proxy: "https://gh-proxy.com/"
  schedule: "0 4 * * *"
```
