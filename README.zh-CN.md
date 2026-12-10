# Proxy Importers

**一个模块化 Rust 库，可将代理和 VPN 配置转换为应用程序易于使用的数据。**

Proxy Importers 为 Rust 应用提供统一的配置读取方式。你可以使用支持 Cargo feature 选择的 facade，也可以只集成需要的 importer crate。本库可以独立于 proxyctl 使用。

**阅读其他语言版本：** [English](README.md) · [فارسی](README.fa.md) · [Русский](README.ru.md) · 简体中文

---

## 支持的格式

| Feature | 输入格式 |
|---|---|
| `share-link` | 代理 URI 链接和 Base64 文本订阅 |
| `sing-box` | sing-box JSON outbounds |
| `xray` | Xray JSON outbounds |
| `sip008` | SIP008 Shadowsocks JSON |
| `mihomo` | Mihomo / Clash YAML |
| `ovpn` | OpenVPN `.ovpn` 配置文件 |
| `structured` | 便捷 feature，同时启用 `sing-box`、`xray` 和 `sip008` |

facade 默认启用当前支持的 importer。你也可以关闭默认 feature，只编译应用需要的格式。

## 添加到 Rust 项目

主 facade crate 的名称是 `proxy-import`。下面的示例使用当前 workspace 包版本：

```toml
[dependencies]
proxy-import = { version = "0.1.0", default-features = false, features = ["ovpn"] }
```

例如，启用多个格式：

```toml
[dependencies]
proxy-import = { version = "0.1.0", default-features = false, features = [
  "share-link",
  "sing-box",
  "mihomo",
  "ovpn",
] }
```

上面是 workspace 当前的软件包版本。将它作为已发布依赖使用前，请先确认该版本已在软件包注册表中发布。

## Workspace 结构

| Crate | 用途 |
|---|---|
| `proxy-import-model` | 共享的节点和配置数据类型 |
| `proxy-import-report` | 导入报告、警告和安全诊断 |
| `proxy-import-api` | 公共 importer 接口和选项 |
| `proxy-import-core` | 注册表、分发和通用解码 |
| `proxy-import-share-link` | URI 和文本订阅导入 |
| `proxy-import-structured` | sing-box、Xray 和 SIP008 JSON 导入 |
| `proxy-import-mihomo` | Mihomo / Clash YAML 导入 |
| `proxy-import-openvpn` | OpenVPN 配置文件导入 |
| `proxy-import` | 可选择 feature 的 facade |

你可以使用 facade，也可以直接依赖单个 importer crate，并通过 `ImporterRegistry` 注册。

## 安全处理配置

配置文件可能包含凭据、意外值或外部资源引用。请将来自未知来源的文件视为不可信输入。

- Importer 不会执行导入数据中的脚本或命令。
- 原始源文件只读，不会被修改。
- 普通报告和开发者诊断信息都会隐藏秘密值。
- 警告采用统一结构，应用可以展示易读消息，同时保留严重级别和位置。
- 解析限制和外部引用规则属于安全模型的一部分。

在应用中接收不可信文件前，请阅读[安全要求](docs/SECURITY.md)。

## 从源码构建和测试

这是一个 Rust workspace。请在仓库根目录运行：

```sh
cargo check --workspace --all-features
cargo test --workspace --all-features
cargo clippy --workspace --all-features -- -D warnings
```

如果只想检查部分功能：

```sh
cargo check -p proxy-import --no-default-features --features ovpn
```

运行以下命令可在本地生成 API 文档：

```sh
cargo doc --workspace --no-deps --open
```

## 项目状态

当前 workspace 包含 share-link、结构化 JSON、Mihomo YAML 和 OpenVPN 配置导入器，并提供共享 API、数据模型和报告 crate。随着项目发展，API 和支持格式可能会调整。

## 许可证

请参阅 [LICENSE-MIT](LICENSE-MIT)。
