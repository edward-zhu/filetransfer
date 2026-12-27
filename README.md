# lansend

安全加固、极简配置、跑满局域网带宽的 macOS → Linux (Steam Machine) 文件夹高速传输工具。

## 特性

- **零配置局域网发现 + 确认保护**：同一局域网内自动发现接收端，并在发送前清晰展示接收端主机名、IP、**保存目录**和传输模式供人工确认，防止局域网发现欺骗。
- **强制双向 PIN 认证**：已关闭无认证模式。接收端启动时自动生成 6 位随机 PIN（也支持 `--pin` 自定义），基于随机 Nonce + HMAC-SHA256 双向挑战认证，防重放、防伪造，且连续 5 次输错自动触发限流锁定。
- **可选 TLS 1.3 加密模式（`--encrypt` / `-e`）**：内存即时生成临时证书并通过 PIN 绑定 TLS `ExportKeyingMaterial`，无需配置 CA 即可防窃听和中间人攻击，同时依靠硬件 AES-GCM 保持千兆/2.5G 满速。
- **一键安全安装到 Steam Machine**：内置 `bootstrap` 命令，使用一次性随机路径 + 内置 SHA-256 校验，下载完成后自动关闭服务。
- **文件系统纵深防御**：基于 Go `os.Root` 强制目录隔离，禁止符号链接逃逸、延迟创建软链接、严格校验分块偏移边界、屏蔽特殊权限位（`0777` 掩码）、默认禁止静默覆盖已有文件（需显式 `--overwrite` 或 `--skip-existing`）。
- **跑满局域网带宽**：默认 4 条并行 TCP 流（`-c` 可调），小文件流式批处理，大文件（>16 MiB）自动分块并发传输 + `pwrite` 并行落盘 + 硬件加速 CRC32C 校验。

## 快速开始

### 1. 首次安装到 Steam Machine（只需做一次）

在 **macOS** 上运行：

```bash
./lansend bootstrap
```

终端会打印一条带一次性随机路径的 `curl` 命令及 SHA-256 摘要，在 **Steam Machine**（桌面模式终端 Konsole）里粘贴运行即可，脚本会自动校验 SHA-256 后安装到 `~/lansend`，下载完成后 macOS 端服务会自动退出。

### 2. 传输文件夹

1. 在 **Steam Machine** 上启动接收端（自动生成 6 位 PIN）：

```bash
# 极速明文内网模式（受信任家用路由器推荐）：
~/lansend recv ~/Downloads

# 或开启 TLS 1.3 加密模式（共享 Wi-Fi / 敏感文件推荐）：
~/lansend recv ~/Downloads --encrypt
```

2. 在 **macOS** 上发送文件夹：

```bash
./lansend send /path/to/your/folder
```

终端会显示发现到的接收端信息（含**保存目录**），按回车确认后输入 Steam Machine 终端显示的 6 位 PIN 即可开始满速传输（若接收端开启了 `--encrypt`，发送端会自动协商启用 TLS 1.3）。

## 常用参数

```bash
# 允许覆盖接收端已有文件（默认禁止覆盖以保护数据）
~/lansend recv ~/Downloads --overwrite

# 接收端自定义 PIN
~/lansend recv ~/Downloads --pin 884422

# 发送端跳过确认提示并直接传 PIN
./lansend send ~/Games/MyFolder -y --pin 884422

# 手动指定接收端 IP + 开启 TLS 1.3 加密 + 8 并发流
./lansend send ~/Games/MyFolder --to 192.168.1.50 --encrypt -c 8 --pin 884422

# 增量传输：跳过接收端已存在且大小与修改时间一致的文件
./lansend send ~/Games/MyFolder --skip-existing
```

## 重新编译

```bash
make build
```

会在 `dist/` 目录生成：
- `dist/lansend-darwin-arm64`（当前 macOS Apple Silicon，同时复制到项目根目录 `./lansend`）
- `dist/lansend-linux-amd64`（Steam Machine / x86_64 Linux）
