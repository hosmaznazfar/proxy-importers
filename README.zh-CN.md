# Proxy Importers

**一个用于解析代理和 VPN 配置格式的模块化 Rust 库。**

Proxy Importers 将不同格式的配置转换为统一、便于应用使用的数据模型。它可以嵌入 Rust 应用，通过可选择 Cargo feature 的 facade 使用，也可以按需直接集成单独的 crate。Proxyctl 是它的一个使用方，但不是使用本库的前提。

**语言：** [English](README.md) · [فارسی](README.fa.md) · [Русский](README.ru.md) · 简体中文

---

## 为什么需要它？

代理和 VPN 配置可能以链接、文本订阅、JSON、YAML 或配置文件的形式提供。每种格式都有自己的结构和边界情况。本 workspace 提供统一的 importer API、标准化数据模型和一致的导入报告，帮助应用避免从头实现所有解析器。

## 支持的格式

| Importer / feature | 输入格式 |
|---|---|
| `share-link` | 代理 URI 链接和 Base64 编码的文本订阅 |
| `sing-box` | sing-box JSON outbounds |
| `xray` | Xray JSON outbounds |
| `sip008` | SIP008 Shadowsocks JSON |
| `mihomo` | Mihomo / Clash YAML |
| `ovpn` | OpenVPN `.ovpn` 配置文件 |
| `structured` | 便捷 feature，同时启用 `sing-box`、`xray` 和 `sip008` |

facade 默认启用当前支持的 importer。也可以关闭默认 feature，只编译应用真正需要的格式。

## 添加到 Rust 项目

当前 workspace API 版本的依赖示例：

```toml
[dependencies]
proxy-import = { version = "0.1.0", default-features = false, features = ["ovpn"] }
```

例如，只启用指定格式：

```toml
[dependencies]
proxy-import = { version = "0.1.0", default-features = false, features = [
  "share-link",
  "sing-box",
  "mihomo",
  "ovpn",
] }
```

facade 只注册已启用的 importer crate。也可以直接依赖单个 importer crate，并通过 `ImporterRegistry` 注册。

## Workspace 结构

| Crate | 职责 |
|---|---|
| `proxy-import-model` | 统一的节点和配置文件模型 |
| `proxy-import-report` | 导入报告、警告和安全诊断 |
| `proxy-import-api` | 公共 importer 接口与选项 |
| `proxy-import-core` | 注册表、分发和通用解码 |
| `proxy-import-share-link` | URI 和文本订阅导入 |
| `proxy-import-structured` | sing-box、Xray 和 SIP008 JSON |
| `proxy-import-mihomo` | Mihomo / Clash YAML |
| `proxy-import-openvpn` | OpenVPN 配置文件 |
| `proxy-import` | 可选的 feature 选择 facade |

## 重视输入安全

导入的配置属于不可信输入，可能包含凭据或不安全的外部引用。

- Importer 不会执行配置中的脚本或命令。
- 原始源文件保持只读，不会被修改。
- 普通消息和开发者诊断信息都会隐藏秘密值。
- 警告采用统一结构，应用既可以展示易读消息，也可以保留机器可读的严重级别和位置。
- 解析限制和外部引用规则是安全设计的一部分。

在处理不可信文件前，请先阅读[安全要求](docs/SECURITY.md)。

## 文档

- [架构](docs/ARCHITECTURE.md)
- [Feature 选择](docs/FEATURES.md)
- [Importer 开发](docs/IMPORTER_DEVELOPMENT.md)
- [迁移说明](docs/MIGRATION.md)
- [安全要求](docs/SECURITY.md)

## 构建与测试

这是一个 Rust workspace。在仓库根目录运行：

```sh
cargo check --workspace --all-features
cargo test --workspace --all-features
cargo clippy --workspace --all-features -- -D warnings
```

如果希望减少编译范围，可以只检查应用需要的格式。例如：

```sh
cargo check -p proxy-import --no-default-features --features ovpn
```

## 项目状态

当前 workspace 提供 share-link、结构化 JSON、Mihomo YAML 和 OpenVPN 配置导入器，并配有共享 API、数据模型和报告层。随着更多集成逐步开发，公共 API 和支持的格式可能会继续演进。

## 许可证

请参阅 [LICENSE-MIT](LICENSE-MIT)。
