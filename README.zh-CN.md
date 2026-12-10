# Proxy Importers

**一个用于导入代理和 VPN 配置的模块化 Rust 库工作区。**

Proxy Importers 为 Rust 应用提供统一 API，用于读取受支持的链接、订阅和配置文件。它可以独立于 Proxyctl 使用。你可以选择带 Cargo feature 开关的 `proxy-import` facade，也可以直接集成所需的独立 crate。

**其他语言：** [English](README.md) · [فارسی](README.fa.md) · [Русский](README.ru.md) · 简体中文

## 支持的格式

| Cargo feature | 输入格式 |
|---|---|
| `share-link` | 代理 URI 链接和 Base64 文本订阅 |
| `sing-box` | sing-box JSON outbounds |
| `xray` | Xray JSON outbounds，以及受支持的 TCP HTTP header 子集 |
| `sip008` | SIP008 Shadowsocks JSON |
| `mihomo` | Mihomo / Clash YAML |
| `ovpn` | OpenVPN 客户端配置（`.ovpn`） |
| `wireguard` | WireGuard `.conf` 和符合标准语法的 WGTunnel 导出 |
| `amneziawg` | AmneziaWG `.conf` |
| `mobile-cleartext` | 部分移动端格式的明文 URI/JSON/Base64 数据及 NapsternetV 格式 |
| `mobile-http-injector` | 有限支持已解锁的 HTTP Injector EHI 导出 |
| `mobile-http-custom` | 有限支持 HTTP Custom HC 导出 |
| `mobile-ha-tunnel` | 有限支持 HA Tunnel Plus 导出 |
| `structured` | 便捷 feature，同时启用 `sing-box`、`xray` 和 `sip008` |

facade 默认启用上述 importer 家族。若要减少依赖，可关闭默认 features。具体 feature 关系和示例请参阅[功能选择文档](docs/FEATURES.md)。

## 移动端格式兼容性

常见移动端格式具有较广泛的实际导入支持，尤其是 NapsternetV 和 HTTP Custom 的常见变体，包括 `.nvpm`、`.nvpt` 和 `.hc` 文件。根据用户的实际测试，这些格式在已测试案例中约有 90% 能够成功导入。该比例仅反映这批测试文件的观察结果，并非对所有文件或版本的兼容性保证。

少见变体、受保护或绑定设备的配置、其他解密/解锁方式，以及部分应用专属设置仍可能不受支持或只能部分转换。已知例外包括 NPVTSUB1、部分 NPVS 解锁路径，以及 TLS Tunnel、DARK TUNNEL VPN 和 ZIVPN 的加密容器。成功导入表示配置数据已被提取并转换，并不保证所有设置都被保留，也不保证所有目标代理核心都能运行。被跳过的条目和转换限制会通过导入报告说明。

详细信息请参阅[格式状态](docs/FORMAT_STATUS.md)和[移动端格式研究](docs/MOBILE_FORMAT_RESEARCH.md)。

## 使用 facade

当前 workspace 中的版本为 `1.0.0`。将其作为已发布依赖使用前，请先确认软件包 registry 中存在该版本。

```toml
[dependencies]
proxy-import = { version = "1.0.0", default-features = false, features = [
  "share-link",
  "sing-box",
  "mihomo",
  "ovpn",
] }
```

通过 registry 导入的简单示例：

```rust
use proxy_import::{api::{ImportInput, ImportOptions}, default_registry};

fn import_profile(bytes: &[u8]) -> Result<(), proxy_import::api::ImportError> {
    let registry = default_registry();
    let input = ImportInput { name: Some("profile.conf"), bytes };
    let document = registry.import(&input, &ImportOptions::default())?;
    let _ = document;
    Ok(())
}
```

## Workspace crate

- `proxy-import-model`：共享节点和配置文件数据模型。
- `proxy-import-report`：结构化报告、警告和安全诊断。
- `proxy-import-api`：公开 importer 接口、选项和错误类型。
- `proxy-import-core`：importer registry 和分发逻辑。
- 独立的链接、结构化 JSON、Mihomo、OpenVPN 和 WireGuard importer。
- `proxy-import-mobile-cleartext`：受限的移动端 payload 解析和明文数据提取。
- `proxy-import-mobile-decryptors`：隔离的格式解密基础组件及其许可证声明。
- `proxy-import`：可选的 feature-selectable facade。

## 导入结果与兼容性

导入结果包含标准化节点、可选的共享配置文件数据以及导入报告。警告采用结构化格式，可用于生成简洁的用户提示或更详细的开发者诊断。

成功识别或导入并不保证所有代理核心都能运行该节点。没有专用转换器的协议可能只会作为通用 URL 保存，并附带兼容性警告。数据持久化、目标核心兼容性和运行行为由使用本库的应用负责。Proxyctl 当前只持久化标准化节点记录；无法保存的配置文件级设置会通过有损转换警告指出。

## 安全

请将未知来源的配置文件视为不可信输入。Importer 使用有界解析，不执行导入数据中的脚本或命令，也不得在错误、警告或 debug 输出中泄露秘密。本库不会将导入数据写入数据库，也不会绕过应用或设备锁定。集成前请阅读[安全要求](docs/SECURITY.md)。

## 构建和测试

在 workspace 根目录运行：

```sh
cargo check --workspace --all-features
cargo test --workspace --all-features
cargo clippy --workspace --all-features -- -D warnings
```

## 许可证

请参阅 [LICENSE-MIT](LICENSE-MIT) 以及各独立组件附带的许可证声明。部分移动端 decoder 组件有单独的许可条款；启用或重新分发这些 feature 前，请先阅读对应声明。
