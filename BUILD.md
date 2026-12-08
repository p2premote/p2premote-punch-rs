# p2premote-punch-rs 构建与对接说明

`p2premote-punch`（Go / punchffi）的 Rust 重写。目标：替换 Go punchffi，解决
Go 运行时与 musl 静态链接的运行期错误；与 Go 端（Android gomobile AAR / Go
CLI / 桌面客户端 Go 库）**字节级协议互通**。

## 交付形态（2026-09-11 定稿）：源码集成（唯一主路径）

**主程序（p2premote-desktop-client）以源码 path 依赖方式使用本库**——单一
Rust 世界，无 C ABI、无符号耦合、无独立交付产物。工具链与本库统一为
**1.77.2**（与客户端一致，也是最后一个官方支持 Windows 7 的 stable），
Linux/Windows 客户端已实际走此路径（`core/src/gonc_ffi.rs` 的
`*_native` 函数直接调 `p2premote_punch::api::*`）。

主程序调用面（详见 PROJECT.md §5）：
- `api::start_udp_tunnel(UdpTunnelInput, budget)` / `api::stop_udp_tunnel(handle)`
- `api::exchange(ExchangeInput, timeout)`
- 类型 `p2premote_punch::{UdpTunnelInput, UdpTunnelResult, ExchangeInput, ExchangeResult}`

C ABI（`ffi` feature，属库默认 feature 集，客户端以
default-features = false 关闭）当前**无消费者**，仅作静态库备选保留。
动态库交付（cdylib + dist DLL/.so）已于 2026-09-11 决策回退并删除；
**macOS 亦为源码集成**（2026-09-12 决策，客户端 cfg 已扩展，与 Linux/Windows
同一路径，待 mac 环境编译验证）。

## 源码集成细节（客户端现状）

- `core/Cargo.toml`：`p2premote-punch = { path = "../../p2premote-punch-rs",
  default-features = false, features = ["legacy-mqtt", "port-mapping"] }`
  （关 ffi feature，无 C ABI 导出）。
- `core/src/gonc_ffi.rs` 顶部一行 `#[cfg(target_os = "linux")] use p2premote_punch as _;`
  ——extern "C" 声明不构成 crate 依赖引用，rustc 不会把未使用的依赖带进链接图。
- `gonc_ffi.rs` 的 15 个 extern 声明与本库 `#[no_mangle]` 导出一一对应，
  客户端其余 Rust 代码零改动；core/build.rs 在 Linux 不再要求预构建 `.a`。
- `_build-linux-headless.sh`：service/cli 以
  `cargo build --release --target <arch>-unknown-linux-musl` 构建（默认 thin-LTO），
  musl 静态产物摆脱 glibc 基线；builder 镜像（tag v4）内置 musl rust-std。
- `build-wireguard-go.sh` 未改动：wireguard-go 回退二进制仍从 Go 仓库
  `../p2premote-punch` 构建，Go 仓库仍需在工作区存在。

已验证（WSL Debian）：musl + 默认 LTO 构建通过，`p2premote-service`/`cli`
完全静态（`NEEDED` 条目为 0）、可运行、FFI 符号在位。

如需 Go 式 `.a` 产物（外部消费者、C 宿主冒烟等），本仓库仍可产出：

```bash
# crate 用 rust-toolchain.toml 锁 1.77.2（与客户端 p2premote-desktop-client 一致，
# 也是最后一个官方支持 Windows 7 的 stable）
rustup target add x86_64-unknown-linux-musl --toolchain 1.77.2
rustup target add aarch64-unknown-linux-musl --toolchain 1.77.2   # 交叉 arm64 产物

# 自包含版（供 C 宿主）——必须用普通 cargo build
cargo build --release --lib --target x86_64-unknown-linux-musl
# 产物: target/<triple>/release/libp2premote_punch.a
```

**不要用 `cargo rustc --crate-type staticlib`**：实测它会产出内部不自洽的档案
（tokio 引用的 std 内部符号判别符与捆绑的 std 成员不一致，链接期 undefined）。

供 **Rust 宿主**使用的 `.a` 必须先剥离 rustlib 预编译成员（rustc staticlib 会把
rustlib 的 std/core/alloc/compiler_builtins/memchr/ring 的 C 对象等原样打包，
与宿主自己的拷贝强符号冲突）：

```bash
scripts/strip-rustlib.sh <archive.a> <rust-target-triple>
```

`scripts/strip-rustlib.sh` 按目标 rustlib 目录的实际 `<crate>-<hash>` 精确匹配
剥离（punch 自编译的同名 crate 哈希不同、自动保留），并剔除分配器 shim、
compiler-rt 与 ring 的裸对象。剥离版的约束：两端同版本工具链（都锁 1.77.2）、
宿主有同版本 ring、链接时 `--whole-archive` 且关闭 thin-LTO（thin-LTO 会内部化
仅被原生对象引用的符号）。客户端的
`scripts/build-p2premote-punch-rs.sh` 封装了这套流程（当前未被
build-linux-headless.sh 调用，仅作产物路径保留）。`dist/` 下两份 `.a`
为剥离版（客户端文件名约定）。

## C 链接注意事项

静态库带 unwind 表，链接宿主需提供 `_Unwind_*`：

- **Rust 宿主（客户端即此场景）**：rustc 的 musl target 自带 libunwind/libc，
  直接链接即可，无需额外参数。
- **zig cc**：`zig cc -target x86_64-linux-musl app.c libp2premote-punch.a -lunwind -o app`
- **Debian musl-gcc 不建议**：Debian 的 musl-tools 会把 glibc 版 libgcc_eh
  链进来，其 `_dl_find_object` 符号导致链接失败（glibc 私有符号）。C 冒烟测试
  用 zig cc 或 Rust 宿主做。

## ABI 符号

全部 `char* f(char*)` JSON-in/JSON-out，返回串由 `FreeCString` 释放：

```
StartUdpTunnel StopUdpTunnel StartSubnetRouter StopSubnetRouter
GetSubnetRouterStatus GetWgCapabilities GenerateWgKeypair
StartUserspaceWgPeer StopUserspaceWgPeer GetUserspaceWgPeerStatus
SetUserspaceWgPeerAllowed StopUserspaceWgEngine CleanupUserspaceWgPlatform
Exchange FreeCString
```

旧别名（ABI v1 兼容）已于 2026-09-30 移除（审计 B-3）：desktop extern
自 2026-09-02 起只声明 `Userspace*` 名称，`Windows*` 别名从未被任何
构建消费。另有链接期冲突标记 `P2PremotePunchRsAbiVersion`（返回 2）。

`GetWgCapabilities` 恒返回 `abi_version=2`。

## 与 Go 版的行为差异

- **Windows/macOS userspace WireGuard 未移植**（boringtun+wintun/utun+smoltcp
  为后续任务）：`StartUserspaceWgPeer` 等函数返回与 Go 在 Linux 上相同的
  unsupported 错误；`GenerateWgKeypair` 同样返回错误（与 Go 在 Linux 上一致）；
  caps 中 `userspace_wg=false`。桌面客户端 win/mac 的 WG 数据面在分工终态下
  继续由 go120 wgonly DLL/dylib 承担（决策记录见 ROADMAP §6）。
- **全网络矩阵已移植（2026-09-11/14）**：`StartUdpTunnel` 的 `network` 接受
  gonc NetworksForStun 全矩阵——`udp4/tcp4/udp6/tcp6` 与聚合形式
  `any/any4/any6/tcp/udp`。`any` 探测 tcp6+tcp4+udp4 并按 gonc 优先级逐候选
  打洞，本地前转自动跟随命中传输（TCP 时仍为 UDP 前转口 + 2 字节长度帧，
  FFI JSON 契约零变更）。实测（2026-09-14）：Rust↔Rust `any` 隧道自动回退
  tcp4 打通；Go↔Rust 双 `any` 自动优选 tcp6 打通。
  注意：Go punchffi 已停维护，聚合 network 为 Rust 独有扩展（Go 底层
  `Easy_P2P_MPWithOptions` 同样支持 any，互通无碍）。
- 日志：默认静默（Go 侧 FFI 也是把日志写进丢弃的 buffer）；设
  `P2PREMOTE_PUNCH_LOG=1` 输出 easyp2p 诊断日志到 stderr。
- 已知实现细节差异（不影响协议互通）：STUN 重传节奏、随机数源、rumqttc 与
  paho 的重连细节；均有 burst 重发与 QoS1 保证兜底。

## 备选：静态库产物（`dist/`，非默认）

`dist/{x86_64,aarch64}-unknown-linux-musl/libp2premote-punch.a` 为 std-external
版本（已剥离 rustlib），支持 udp4/tcp4/udp6/tcp6 全网络矩阵与 MQTT 唤醒。
构建链（WSL，1.77.2 工具链）：x86_64 用 musl-gcc；aarch64 用
`aarch64-linux-gnu-gcc` 编译 C 依赖（ring）+ zig 0.13 链接。注意 zig cc 的
`-target` 三元组不接受 `unknown` 段（用 `x86_64-linux-musl`）。
C 宿主冒烟：`zig cc -target x86_64-linux-musl c-tests/harness.c <full .a> -lunwind`。
依赖 pin（1.77.2 兼容）：`base64ct=1.6.0`、`zeroize=1.7.0`（避开 edition2024）。

## 测试

```bash
cargo test                       # 23 lib 单测 + 18 FFI ABI 测试（离线）
cargo test --lib -- --ignored    # 实网测试：STUN 探测（v4/v6）、MQTT Exchange、
                                 # Rust↔Rust 全链路隧道（udp4/tcp4/udp6/tcp6）

# 与 Go 的跨实现互通向量（Go 工具链运行）
go run tests/go-vector/main.go   # 生成向量；Rust 单测内置断言逐字节一致

# 跨实现互通 harness
#   Go 侧（自包含模块，replace 指向 ../p2premote-punch）:
cd go-interop
go run . exchange <exmode> <token> <data>
go run . tunnel <active|passive> <token> [wgPort]
go run . punch-tcp <token> [tcp4|tcp6]      # 底层 Easy_P2P_MPWithOptions 直打
go run . wait <token> / hello <token> [app] [param]   # 唤醒互通
#   Rust 侧:
cargo run --release --example interop -- exchange <exmode> <token> <data>
cargo run --release --example interop -- tunnel <active|passive> <token> [wgPort]
cargo run --release --example interop -- punch-tcp <token> [tcp4|tcp6]
cargo run --release --example interop -- wait <token> / hello <token> [app] [param]
#   两端用同一 token；exchange/tunnel 一端 active 一端 passive

# musl 产物 C 冒烟（WSL 实测通过）
zig cc -target x86_64-linux-musl c-tests/harness.c \
    target/x86_64-unknown-linux-musl/release/libp2premote_punch.a \
    -lunwind -o c-tests/harness-linux
wsl -d Debian -- /path/to/harness-linux
```

## 验证结论（2026-09-06/07 实测）

| 验证项 | 结果 |
|---|---|
| 加密/主题派生向量 vs Go（md5/topic/payload/deriveKey/AES-GCM 互解/ECDH 定标量） | 逐字节一致 |
| FFI ABI 36 项测试（对齐 Go main_test.go） | 全过 |
| 实网 STUN（6 服务器并发） | 5/5 成功，NAT 分类正确 |
| 实网 MQTT Exchange（Rust↔Rust / Go↔Rust 双向 / WSL musl→Go） | 全部互通 |
| 实网打洞隧道（Rust↔Rust 全链路 + Go↔Rust 跨实现） | 打洞+双向转发+幂等停止全通 |
| musl 静态库符号核对（19 导出） | 全部导出 |
| WSL(Debian) C harness 冒烟 + iptables 子网路由实跑（建链/规则/引用计数/清理） | 全过 |
| **客户端实链验证（2026-09-08，WSL Debian）**：源码 path 依赖集成，`p2premote-service`/`p2premote-cli` 以 musl + 默认 thin-LTO 构建 | 构建成功；二进制可运行、FFI 符号在位、`NEEDED` 为 0（完全静态、无 glibc）。产物路径（剥离版 `.a` + whole-archive、LTO off）另经最小 Rust 宿主验证 `GetWgCapabilities` 返回正确 JSON |
| aarch64 musl 产物（WSL 交叉构建 + 剥离） | 21 个导出符号完整（注：历史计数口径；当前 ABI 全集为 22 符号，见上文 ABI 清单） |
| **gonc 实网互通（2026-09-11）**：tcp4 / tcp6（hard×easy，+100 + RSP 生日悖论）/ 唤醒双向 / 单 broker 参数覆盖 | 全通 |
| **动态库（2026-09-11，后随决策回退废弃）**：win .dll P/Invoke 实测；linux .so（GLIBC_2.25 上限）在 18.04.6 chroot dlopen 调用 | 全通 |
| **macOS（2026-09-12，iMac Pro/Sonoma 14.8.9/x86_64，CLT 15.3 + rust 1.77.2）**：punch-rs 23 lib + 18 FFI 测试全过；`--no-default-features`（源码集成形态）check 通过；客户端 core cargo check 通过；与 Windows Go 跨机 tcp4 打洞互通 + udp4 隧道全链路（traversal=lan） | 全通 |
