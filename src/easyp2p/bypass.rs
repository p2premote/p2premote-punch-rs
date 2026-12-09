//! 物理网卡识别与虚拟网卡（Clash/Mihomo/Sing-Box/WireGuard 等 TUN）绕过模块。
//!
//! 分为两层实现：
//! 1. **第一层（网卡识别与过滤）**：遍历本机网卡，结合操作系统底层属性与真实默认路由表
//!    （Windows IP Helper API + `GetIpForwardTable2` + 注册表 `NCF_PHYSICAL`/`NCF_VIRTUAL`、
//!    Linux `/sys/class/net/<iface>/device` + `/proc/net/route` + `systemd-resolved` 链路 DNS、
//!    macOS `en*` + `netstat -rn` 真实默认路由优先级 + `scutil --dns`）筛选真实物理网卡，
//!    剔除 TUN/虚拟网卡和 `198.18.0.0/15` 等 Fake-IP 网段。
//! 2. **第二层（Socket 级出站网卡强制绑定）**：
//!    - Windows: `IP_UNICAST_IF`（IPv4 网络字节序）/ `IPV6_UNICAST_IF`（IPv6 主机字节序）
//!    - Linux: `SO_BINDTODEVICE`
//!    - macOS: `IP_BOUND_IF` / `IPV6_BOUND_IF`
//!    同时在绑定通配地址时替换为物理网卡源 IP，避免 Windows 弱主机模型或系统默认路由
//!    将出站包吸回 TUN 网卡。
//!
//! 并发隔离说明：单次隧道/探测操作在入口处快照或显式固定 `bypass: bool` 策略并沿 `Scope`
//! 透传，不会通过全局覆盖计数器污染其他并发请求。

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use socket2::SockRef;

/// 全局默认“绕过虚拟网卡”开关（每次新操作入口快照到 `Scope` 中）。
static GLOBAL_ENABLED: AtomicBool = AtomicBool::new(false);

/// 网卡枚举缓存有效期，避免打洞突发创建数百个 Socket 时重复查询系统 API/注册表/路由表。
const INTERFACE_CACHE_TTL: Duration = Duration::from_secs(2);

struct CachedInterfaces {
    at: Instant,
    items: Vec<PhysicalInterface>,
}

static INTERFACE_CACHE: OnceLock<Mutex<Option<CachedInterfaces>>> = OnceLock::new();

/// 启用或关闭全局“绕过虚拟网卡”默认策略。
pub fn set_enabled(enabled: bool) {
    let prev = GLOBAL_ENABLED.swap(enabled, Ordering::SeqCst);
    if prev != enabled {
        invalidate_cache();
        super::dns::invalidate_cache();
        tracing::info!("[bypass] virtual NIC bypass toggled: enabled={}", enabled);
    }
}

/// 查询全局默认“绕过虚拟网卡”策略。
pub fn is_enabled() -> bool {
    GLOBAL_ENABLED.load(Ordering::Acquire)
}

/// 清空网卡探测缓存（网络切换或开关变更时调用）。
pub fn invalidate_cache() {
    if let Some(cache) = INTERFACE_CACHE.get() {
        if let Ok(mut guard) = cache.lock() {
            *guard = None;
        }
    }
}

/// 通过物理网卡筛选后得到的候选网卡信息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhysicalInterface {
    pub name: String,
    pub description: String,
    pub index_v4: u32,
    pub index_v6: u32,
    /// 主 IPv4（等同于 `ipv4_addrs.first().copied()`）。
    pub ipv4: Option<Ipv4Addr>,
    /// 主 IPv6（等同于 `ipv6_addrs.first().copied()`）。
    pub ipv6: Option<Ipv6Addr>,
    /// 网卡上的链路本地 IPv6（`fe80::/10`），用于向 RA 下发的 `fe80::` 网关 DNS 发起查询。
    pub link_local_ipv6: Option<Ipv6Addr>,
    /// 网卡上全部可用的 IPv4 单播地址（用于显式 bind 精确匹配）。
    pub ipv4_addrs: Vec<Ipv4Addr>,
    /// 网卡上全部可用的公网 IPv6 单播地址（用于显式 bind 精确匹配）。
    pub ipv6_addrs: Vec<Ipv6Addr>,
    pub ipv4_subnets: Vec<(Ipv4Addr, u8)>,
    pub ipv6_subnets: Vec<(Ipv6Addr, u8)>,
    pub has_gateway_v4: bool,
    pub has_gateway_v6: bool,
    /// 真实路由有效跃点数（含路由表 metric 与接口 metric，越小越优先）。
    pub metric_v4: u32,
    pub metric_v6: u32,
    /// 是否经系统底层明确识别为物理硬件网卡（Windows NCF_PHYSICAL / Linux `/sys/.../device` / macOS `en*`）。
    pub is_physical_hw: bool,
    /// 是否为以太网/Wi-Fi 类常规物理网卡（平局时优先于 PPPoE/WWAN）。
    pub is_ethernet_or_wifi: bool,
    /// 网卡自身上游 IPv4 DNS 服务器（已剔除回环与 Fake-IP）。
    pub dns_servers_v4: Vec<Ipv4Addr>,
    /// 网卡自身上游 IPv6 DNS 服务器（保留 `(ip, scope_id)`，支持全球单播、ULA 与 `fe80::` 链路本地网关 DNS）。
    pub dns_servers_v6: Vec<(Ipv6Addr, u32)>,
}

/// 判断 IPv4 地址是否属于 Clash TUN / Fake-IP 默认保留段 `198.18.0.0/15`（RFC 2544）。
pub fn is_fake_ip_v4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    a == 198 && (b == 18 || b == 19)
}

/// 判断 IPv4 是否适合作为物理出站地址。
pub fn is_usable_physical_ipv4(ip: Ipv4Addr) -> bool {
    !ip.is_loopback()
        && !ip.is_unspecified()
        && !ip.is_link_local()
        && !ip.is_multicast()
        && !ip.is_broadcast()
        && !is_fake_ip_v4(ip)
}

/// 判断 IPv6 是否为可用于公网穿透的全球单播地址（`2000::/3` 且非文档保留段 `2001:db8::/32`）。
pub fn is_usable_physical_ipv6(ip: Ipv6Addr) -> bool {
    let bytes = ip.octets();
    bytes[0] & 0xe0 == 0x20 && bytes[..4] != [0x20, 0x01, 0x0d, 0xb8]
}

/// 判断 IPv6 是否为链路本地单播地址（`fe80::/10`）。
pub fn is_ipv6_link_local(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xffc0) == 0xfe80
}

/// 判断 DNS 服务器地址是否可靠（剔除本机回环、未指定地址、组播与 Clash Fake-IP 段；
/// IPv6 允许全球单播、ULA 以及 RA 下发的 `fe80::` 链路本地网关 DNS）。
pub fn is_usable_dns_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !v4.is_loopback()
                && !v4.is_unspecified()
                && !v4.is_link_local()
                && !v4.is_multicast()
                && !is_fake_ip_v4(v4)
        }
        IpAddr::V6(v6) => {
            let bytes = v6.octets();
            !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_multicast()
                && bytes[..4] != [0x20, 0x01, 0x0d, 0xb8]
        }
    }
}

/// 常见代理/VPN/TUN/宿主机虚拟交换机名称与描述关键词（小写子串匹配）。
const VIRTUAL_KEYWORDS: &[&str] = &[
    "wintun",
    "clash",
    "mihomo",
    "sing-box",
    "singbox",
    "flclash",
    "nekoray",
    "nekobox",
    "v2ray",
    "xray",
    "wireguard",
    "p2premote",
    "tailscale",
    "zerotier",
    "easytier",
    "openvpn",
    "tap-windows",
    "tap-win",
    "wintap",
    "utun",
    "nordlynx",
    "mullvad",
    "cloudflare warp",
    "sangfor",
    "easyconnect",
    "anyconnect",
    "fortinet",
    "globalprotect",
    "pulse secure",
    "teredo",
    "isatap",
    "6to4",
    "km-test",
    "npcap",
    "wi-fi direct",
    "bluetooth",
    "loopback",
    "vmnet",
    "vethernet",
    "virtualbox host-only",
    "vboxnet",
    "wsl",
    "docker",
    "podman",
    "virbr",
    "veth",
    "cni0",
    "flannel",
    "kube-ipvs",
];

/// 按接口名称或描述判断是否为已知虚拟/代理网卡。
pub fn is_virtual_name_or_desc(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    if VIRTUAL_KEYWORDS.iter().any(|kw| lower.contains(kw)) {
        return true;
    }
    let trimmed = lower.trim();
    [
        "tun", "tap", "wg", "br-", "zt", "gif", "stf", "awdl", "llw", "anpi", "feth", "ipsec",
    ]
    .iter()
    .any(|prefix| trimmed.starts_with(prefix))
}

/// 在给定候选列表中按真实默认路由优先级选出最适合指定地址族的物理网卡。
///
/// 排序规则（从高到低）：
/// 1. 具备该地址族默认路由/默认网关
/// 2. 真实路由有效跃点数（metric）更低（如系统首选 PPPoE/WWAN 路由时不被高 metric 以太网覆盖）
/// 3. 平局判定：物理硬件标志 > 以太网/Wi-Fi > 接口索引更小
pub fn select_best_interface<'a>(
    interfaces: &'a [PhysicalInterface],
    ipv6: bool,
) -> Option<&'a PhysicalInterface> {
    interfaces
        .iter()
        .filter(|iface| {
            if ipv6 {
                iface.ipv6.map_or(false, is_usable_physical_ipv6) && iface.index_v6 > 0
            } else {
                iface.ipv4.map_or(false, is_usable_physical_ipv4) && iface.index_v4 > 0
            }
        })
        .min_by_key(|iface| {
            if ipv6 {
                (
                    !iface.has_gateway_v6,
                    iface.metric_v6,
                    !iface.is_physical_hw,
                    !iface.is_ethernet_or_wifi,
                    iface.index_v6,
                )
            } else {
                (
                    !iface.has_gateway_v4,
                    iface.metric_v4,
                    !iface.is_physical_hw,
                    !iface.is_ethernet_or_wifi,
                    iface.index_v4,
                )
            }
        })
}

/// 判断某个 IPv6 是否落在给定网段 `(ip, prefix_len)` 内。
fn ipv6_in_subnet(target: Ipv6Addr, net_ip: Ipv6Addr, prefix_len: u8) -> bool {
    if prefix_len == 0 {
        return true;
    }
    let mask = if prefix_len >= 128 {
        u128::MAX
    } else {
        u128::MAX << (128 - prefix_len)
    };
    (u128::from(target) & mask) == (u128::from(net_ip) & mask)
}

/// 目标路由选路结果：包含选中的物理网卡，以及当命中直连子网时精确匹配到的本机源 IP。
#[derive(Debug, Clone, Copy)]
pub struct TargetRouteMatch<'a> {
    pub iface: &'a PhysicalInterface,
    pub matched_local_ip: Option<IpAddr>,
}

/// 按目标地址的最长直连前缀优先匹配物理网卡，未命中任何直连子网时退回真实默认路由最优网卡。
///
/// 同长度前缀按更低 metric、物理硬件标志、以太网/Wi-Fi、更小接口索引裁决；
/// 命中直连子网时返回该子网对应的精确本机源 IP（避免同网卡多子网时误用首个地址）。
pub fn select_route_for_target<'a>(
    interfaces: &'a [PhysicalInterface],
    target: IpAddr,
) -> Option<TargetRouteMatch<'a>> {
    use std::cmp::Reverse;
    match target {
        IpAddr::V4(v4) => {
            let mut best: Option<(
                (u8, Reverse<u32>, bool, bool, Reverse<u32>),
                &'a PhysicalInterface,
                Ipv4Addr,
            )> = None;
            for iface in interfaces {
                if iface.index_v4 == 0 || iface.ipv4.is_none() {
                    continue;
                }
                for &(net_ip, prefix) in &iface.ipv4_subnets {
                    if prefix > 0 && ipv4_in_subnet(v4, net_ip, prefix) {
                        let key = (
                            prefix,
                            Reverse(iface.metric_v4),
                            iface.is_physical_hw,
                            iface.is_ethernet_or_wifi,
                            Reverse(iface.index_v4),
                        );
                        if best.as_ref().map_or(true, |(bkey, _, _)| key > *bkey) {
                            best = Some((key, iface, net_ip));
                        }
                    }
                }
            }
            if let Some((_, iface, local_ip)) = best {
                Some(TargetRouteMatch {
                    iface,
                    matched_local_ip: Some(IpAddr::V4(local_ip)),
                })
            } else {
                select_best_interface(interfaces, false).map(|iface| TargetRouteMatch {
                    iface,
                    matched_local_ip: None,
                })
            }
        }
        IpAddr::V6(v6) => {
            let mut best: Option<(
                (u8, Reverse<u32>, bool, bool, Reverse<u32>),
                &'a PhysicalInterface,
                Ipv6Addr,
            )> = None;
            for iface in interfaces {
                if iface.index_v6 == 0
                    || (iface.ipv6.is_none() && iface.link_local_ipv6.is_none())
                {
                    continue;
                }
                for &(net_ip, prefix) in &iface.ipv6_subnets {
                    if prefix > 0 && ipv6_in_subnet(v6, net_ip, prefix) {
                        let key = (
                            prefix,
                            Reverse(iface.metric_v6),
                            iface.is_physical_hw,
                            iface.is_ethernet_or_wifi,
                            Reverse(iface.index_v6),
                        );
                        if best.as_ref().map_or(true, |(bkey, _, _)| key > *bkey) {
                            best = Some((key, iface, net_ip));
                        }
                    }
                }
            }
            if let Some((_, iface, local_ip)) = best {
                Some(TargetRouteMatch {
                    iface,
                    matched_local_ip: Some(IpAddr::V6(local_ip)),
                })
            } else {
                select_best_interface(interfaces, true).map(|iface| TargetRouteMatch {
                    iface,
                    matched_local_ip: None,
                })
            }
        }
    }
}

/// 按目标地址选出最匹配的物理网卡（便捷包装）。
pub fn select_interface_for_target<'a>(
    interfaces: &'a [PhysicalInterface],
    target: IpAddr,
) -> Option<&'a PhysicalInterface> {
    select_route_for_target(interfaces, target).map(|m| m.iface)
}

/// 根据具体绑定 IP 查找对应的物理网卡（匹配网卡上的全部单播地址；找不到时退回该地址族最优物理网卡）。
pub fn select_interface_for_ip<'a>(
    interfaces: &'a [PhysicalInterface],
    ip: IpAddr,
) -> Option<&'a PhysicalInterface> {
    match ip {
        IpAddr::V4(v4) if !v4.is_unspecified() => interfaces
            .iter()
            .find(|iface| {
                iface.index_v4 > 0
                    && (iface.ipv4 == Some(v4) || iface.ipv4_addrs.contains(&v4))
            })
            .or_else(|| select_best_interface(interfaces, false)),
        IpAddr::V6(v6) if !v6.is_unspecified() => interfaces
            .iter()
            .find(|iface| {
                iface.index_v6 > 0
                    && (iface.ipv6 == Some(v6)
                        || iface.link_local_ipv6 == Some(v6)
                        || iface.ipv6_addrs.contains(&v6))
            })
            .or_else(|| select_best_interface(interfaces, true)),
        IpAddr::V4(_) => select_best_interface(interfaces, false),
        IpAddr::V6(_) => select_best_interface(interfaces, true),
    }
}

/// 判断某个 IPv4 是否落在给定网段 `(ip, prefix_len)` 内。
fn ipv4_in_subnet(target: Ipv4Addr, net_ip: Ipv4Addr, prefix_len: u8) -> bool {
    if prefix_len == 0 {
        return true;
    }
    let mask = if prefix_len >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - prefix_len)
    };
    (u32::from(target) & mask) == (u32::from(net_ip) & mask)
}

/// 为指定远端 IPv4 选出最长前缀匹配的同网段物理网卡；未命中则返回主物理网卡。
pub fn select_interface_for_remote_v4<'a>(
    interfaces: &'a [PhysicalInterface],
    remote: Ipv4Addr,
) -> Option<&'a PhysicalInterface> {
    select_interface_for_target(interfaces, IpAddr::V4(remote))
}

/// 获取本机物理网卡列表（带短时缓存）。
pub fn physical_interfaces() -> Vec<PhysicalInterface> {
    let cache = INTERFACE_CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(guard) = cache.lock() {
        if let Some(cached) = guard.as_ref() {
            if cached.at.elapsed() < INTERFACE_CACHE_TTL {
                return cached.items.clone();
            }
        }
    }
    let items = enumerate_physical_interfaces();
    if let Ok(mut guard) = cache.lock() {
        *guard = Some(CachedInterfaces {
            at: Instant::now(),
            items: items.clone(),
        });
    }
    items
}

/// 获取当前最优物理网卡的 IPv4 地址。
pub fn primary_physical_ipv4() -> Option<Ipv4Addr> {
    let items = physical_interfaces();
    select_best_interface(&items, false).and_then(|iface| iface.ipv4)
}

/// 获取当前最优物理网卡（按 IPv4 或 IPv6）。
pub fn primary_physical_interface(ipv6: bool) -> Option<PhysicalInterface> {
    let items = physical_interfaces();
    select_best_interface(&items, ipv6).cloned()
}

/// 获取所有物理网卡的有效 IPv4 地址（用于 LAN 组播与 UPnP SSDP 过滤）。
pub fn physical_ipv4_addrs() -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    for iface in physical_interfaces() {
        if iface.ipv4_addrs.is_empty() {
            if let Some(ip) = iface.ipv4 {
                if is_usable_physical_ipv4(ip) && !out.contains(&ip) {
                    out.push(ip);
                }
            }
        } else {
            for ip in iface.ipv4_addrs {
                if is_usable_physical_ipv4(ip) && !out.contains(&ip) {
                    out.push(ip);
                }
            }
        }
    }
    out
}

/// 在绕过虚拟网卡模式下检查物理网卡是否具备可用公网 IPv6。
pub fn physical_ipv6_available() -> Option<bool> {
    let items = physical_interfaces();
    if items.is_empty() {
        return None;
    }
    Some(select_best_interface(&items, true).is_some())
}

/// 为指定远端 IPv4 返回应上报的物理网卡本机 IPv4（命中同网段时返回该网段对应的精确本机地址）。
pub fn physical_local_ipv4_for_remote(remote: Ipv4Addr) -> Option<Ipv4Addr> {
    let items = physical_interfaces();
    select_route_for_target(&items, IpAddr::V4(remote)).and_then(|m| match m.matched_local_ip {
        Some(IpAddr::V4(ip)) => Some(ip),
        _ => m.iface.ipv4,
    })
}

/// 强制将给定 Socket 绑定到物理网卡出站，并返回修正后的本地绑定地址（使用显式 `bypass` 开关）。
///
/// 规则：
/// - `bypass == false`、或本地地址/目标地址为回环地址时，不修改 Socket，原样返回 `bind`。
/// - `bypass == true` 时：
///   1. 选择对应地址族的物理网卡（支持目标最长直连前缀与多单播 IP 精确匹配）；
///   2. 调用操作系统级出站接口绑定选项（`IP_UNICAST_IF` / `IPV6_UNICAST_IF` / `SO_BINDTODEVICE` / `IP_BOUND_IF`）；
///   3. 若 `bind.ip()` 为通配地址（`0.0.0.0` / `::`），将其替换为匹配到的物理网卡源 IP（保留原端口）。
pub fn prepare_outbound_socket_with_bypass(
    sock: SockRef<'_>,
    bind: SocketAddr,
    target: Option<SocketAddr>,
    bypass: bool,
) -> io::Result<SocketAddr> {
    if !bypass {
        return Ok(bind);
    }
    if bind.ip().is_loopback() || target.map_or(false, |t| t.ip().is_loopback()) {
        return Ok(bind);
    }
    let items = physical_interfaces();
    let (iface, matched_local_ip) = if bind.ip().is_unspecified() {
        match target {
            Some(target_addr) => select_route_for_target(&items, target_addr.ip())
                .map(|m| (m.iface, m.matched_local_ip)),
            None => select_best_interface(&items, bind.is_ipv6()).map(|i| (i, None)),
        }
    } else {
        select_interface_for_ip(&items, bind.ip()).map(|i| (i, None))
    }
    .ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!(
                "bypass virtual NIC enabled, but no physical {} interface is available",
                if bind.is_ipv6() { "IPv6" } else { "IPv4" }
            ),
        )
    })?;
    bind_socket_to_interface(sock, iface, bind.is_ipv6())?;

    let effective_bind = if bind.ip().is_unspecified() {
        let phys_ip = if let Some(ip) = matched_local_ip {
            Some(ip)
        } else if bind.is_ipv6() {
            if target.map_or(false, |t| match t.ip() {
                IpAddr::V6(v6) => is_ipv6_link_local(v6),
                _ => false,
            }) {
                iface.link_local_ipv6.or(iface.ipv6).map(IpAddr::V6)
            } else {
                iface.ipv6.map(IpAddr::V6)
            }
        } else {
            iface.ipv4.map(IpAddr::V4)
        };
        match phys_ip {
            Some(ip) => SocketAddr::new(ip, bind.port()),
            None => bind,
        }
    } else {
        bind
    };
    Ok(effective_bind)
}

/// 将指定 Socket 绑定到给定物理网卡的操作系统出站接口选项（不修改 bind 地址）。
pub fn bind_socket_to_interface(
    sock: SockRef<'_>,
    iface: &PhysicalInterface,
    ipv6: bool,
) -> io::Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::Networking::WinSock::{
            setsockopt, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, IP_UNICAST_IF, SOCKET_ERROR,
        };
        let raw = sock.as_raw_socket() as usize;
        if ipv6 {
            // Windows IPV6_UNICAST_IF 要求主机字节序（host byte order）。
            let bytes = iface.index_v6.to_ne_bytes();
            let rc = unsafe {
                setsockopt(
                    raw,
                    IPPROTO_IPV6 as i32,
                    IPV6_UNICAST_IF as i32,
                    bytes.as_ptr(),
                    bytes.len() as i32,
                )
            };
            if rc == SOCKET_ERROR {
                return Err(io::Error::last_os_error());
            }
        } else {
            // Windows IP_UNICAST_IF（IPv4）要求网络字节序（大端 / htonl）。
            let bytes = iface.index_v4.to_be_bytes();
            let rc = unsafe {
                setsockopt(
                    raw,
                    IPPROTO_IP as i32,
                    IP_UNICAST_IF as i32,
                    bytes.as_ptr(),
                    bytes.len() as i32,
                )
            };
            if rc == SOCKET_ERROR {
                return Err(io::Error::last_os_error());
            }
        }
        return Ok(());
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let _ = ipv6;
        if !iface.name.is_empty() {
            if let Err(err) = sock.bind_device(Some(iface.name.as_bytes())) {
                if err.kind() == io::ErrorKind::PermissionDenied {
                    tracing::warn!(
                        "[bypass] SO_BINDTODEVICE({}) denied ({}); falling back to source-IP bind",
                        iface.name,
                        err
                    );
                } else {
                    return Err(err);
                }
            }
        }
        return Ok(());
    }

    #[cfg(target_os = "macos")]
    {
        use std::num::NonZeroU32;
        if ipv6 {
            if let Some(idx) = NonZeroU32::new(iface.index_v6) {
                sock.bind_device_by_index_v6(Some(idx))?;
            }
        } else if let Some(idx) = NonZeroU32::new(iface.index_v4) {
            sock.bind_device_by_index_v4(Some(idx))?;
        }
        return Ok(());
    }

    #[cfg(not(any(
        windows,
        target_os = "linux",
        target_os = "android",
        target_os = "macos"
    )))]
    {
        let _ = (sock, iface, ipv6);
        Ok(())
    }
}

/// 为 LAN 发现创建绑定到指定物理网卡与固定端口的持久 UDP 收发 Socket，
/// 避免在 Linux 上修改共享组播监听 Socket，同时保持源端口为 `LAN_MULTICAST_PORT` 并参与接收回包。
pub fn create_lan_interface_socket(
    iface: &PhysicalInterface,
    local_ip: Ipv4Addr,
    port: u16,
) -> io::Result<std::net::UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    #[cfg(unix)]
    {
        let _ = sock.set_reuse_port(true);
    }
    bind_socket_to_interface(SockRef::from(&sock), iface, false)?;
    sock.bind(&socket2::SockAddr::from(SocketAddr::new(
        IpAddr::V4(local_ip),
        port,
    )))?;
    sock.set_nonblocking(true)?;
    Ok(sock.into())
}

// ============ 跨平台纯文本解析器（便于全平台单元测试） ============

/// 解析 Linux `systemd-resolved` 的 `/run/systemd/resolve/netif/<ifindex>` 文件，提取上游 DNS。
/// 兼容 systemd v255/v256 写入的 `SERVERS=` 以及旧版 `DNS=` / `CURRENT_DNS_SERVER=`。
#[allow(dead_code)]
pub(crate) fn parse_systemd_resolved_netif_dns(
    text: &str,
    if_index: u32,
) -> (Vec<Ipv4Addr>, Vec<(Ipv6Addr, u32)>) {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line
            .strip_prefix("SERVERS=")
            .or_else(|| line.strip_prefix("DNS="))
            .or_else(|| line.strip_prefix("CURRENT_DNS_SERVER="))
        {
            for token in rest.split_whitespace() {
                // systemd-resolved 可能携带 `#sni` 或 `%iface` 后缀
                let raw_ip = token
                    .split('#')
                    .next()
                    .unwrap_or(token)
                    .split('%')
                    .next()
                    .unwrap_or(token);
                if let Ok(ip) = raw_ip.parse::<IpAddr>() {
                    if is_usable_dns_ip(ip) {
                        match ip {
                            IpAddr::V4(addr) if !v4.contains(&addr) => v4.push(addr),
                            IpAddr::V6(addr) => {
                                let scope = if is_ipv6_link_local(addr) { if_index } else { 0 };
                                if !v6.contains(&(addr, scope)) {
                                    v6.push((addr, scope));
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
    }
    (v4, v6)
}

/// 解析 Linux `resolvectl dns <iface>` 输出（兼容 `systemd-networkd` 管理链路不落盘 `netif/<ifindex>` 的场景）。
///
/// 典型格式：`Link 2 (eth0): 192.168.1.1 fe80::1%eth0 2400:3200::1#dns.alidns.com`
#[allow(dead_code)]
pub(crate) fn parse_resolvectl_dns(
    text: &str,
    if_index: u32,
) -> (Vec<Ipv4Addr>, Vec<(Ipv6Addr, u32)>) {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        let rhs = if let Some((_, after)) = trimmed.split_once("):") {
            after
        } else if let Some(rest) = trimmed.strip_prefix("Global:") {
            rest
        } else {
            trimmed
        };
        for token in rhs.split_whitespace() {
            let without_sni = token.split('#').next().unwrap_or(token);
            let raw_ip = without_sni.split('%').next().unwrap_or(without_sni);
            if let Ok(ip) = raw_ip.parse::<IpAddr>() {
                if is_usable_dns_ip(ip) {
                    match ip {
                        IpAddr::V4(addr) if !v4.contains(&addr) => v4.push(addr),
                        IpAddr::V6(addr) => {
                            let scope = if is_ipv6_link_local(addr) { if_index } else { 0 };
                            if !is_ipv6_link_local(addr) || scope > 0 {
                                if !v6.contains(&(addr, scope)) {
                                    v6.push((addr, scope));
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    (v4, v6)
}

/// 解析 Unix `resolv.conf` 格式文本，提取可用 DNS（对 `fe80::...%zone` 通过 `resolve_scope` 保留作用域 ID）。
#[allow(dead_code)]
pub(crate) fn parse_resolv_conf_dns_with_scope<F>(
    text: &str,
    default_scope: u32,
    mut resolve_scope: F,
) -> (Vec<Ipv4Addr>, Vec<(Ipv6Addr, u32)>)
where
    F: FnMut(&str) -> u32,
{
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("nameserver") {
            if let Some(token) = rest.split_whitespace().next() {
                let (raw_ip, zone) = match token.split_once('%') {
                    Some((ip_part, zone_part)) => (ip_part, Some(zone_part)),
                    None => (token, None),
                };
                if let Ok(ip) = raw_ip.parse::<IpAddr>() {
                    if is_usable_dns_ip(ip) {
                        match ip {
                            IpAddr::V4(addr) if !v4.contains(&addr) => v4.push(addr),
                            IpAddr::V6(addr) => {
                                let scope = if is_ipv6_link_local(addr) {
                                    zone.map(&mut resolve_scope)
                                        .filter(|&s| s > 0)
                                        .unwrap_or(default_scope)
                                } else {
                                    0
                                };
                                if !is_ipv6_link_local(addr) || scope > 0 {
                                    if !v6.contains(&(addr, scope)) {
                                        v6.push((addr, scope));
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
    }
    (v4, v6)
}

#[allow(dead_code)]
pub(crate) fn parse_resolv_conf_dns(
    text: &str,
    default_scope: u32,
) -> (Vec<Ipv4Addr>, Vec<(Ipv6Addr, u32)>) {
    parse_resolv_conf_dns_with_scope(text, default_scope, |zone| {
        if let Ok(n) = zone.parse::<u32>() {
            return n;
        }
        #[cfg(unix)]
        {
            std::ffi::CString::new(zone)
                .ok()
                .map(|c| unsafe { libc::if_nametoindex(c.as_ptr()) })
                .unwrap_or(0)
        }
        #[cfg(not(unix))]
        {
            0
        }
    })
}

/// 解析 macOS `netstat -rn -f inet` / `-f inet6` 输出中的 `default` 路由优先级（返回 `Netif -> 顺序号`）。
///
/// 跳过虚拟/代理接口（如 `utun*`），保留真实物理接口的默认路由顺序；非 scoped 的全局 default 优先于带 `I` 标志的 scoped 路由。
#[allow(dead_code)]
pub(crate) fn parse_macos_netstat_default_routes(text: &str) -> HashMap<String, u32> {
    let mut out = HashMap::new();
    let mut rank: u32 = 0;
    for line in text.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let dst = cols[0];
        if dst != "default" && dst != "0.0.0.0/0" && dst != "::/0" {
            continue;
        }
        let flags = cols[2];
        let netif = cols[3];
        if is_virtual_name_or_desc(netif) {
            continue;
        }
        // 非 scoped 默认路由（不含 `I` 标志）给更高优先级；scoped 路由按出现次序排在其后
        let score = if flags.contains('I') {
            1000u32.saturating_add(rank)
        } else {
            rank
        };
        rank = rank.saturating_add(1);
        let entry = out.entry(netif.to_string()).or_insert(u32::MAX);
        if score < *entry {
            *entry = score;
        }
    }
    out
}

/// 解析 macOS `scutil --dns` 输出，按 `if_index` 提取每个物理网卡的上游 DNS（保留 IPv6 scope_id）。
#[allow(dead_code)]
pub(crate) fn parse_macos_scutil_dns(
    text: &str,
) -> (
    HashMap<u32, (Vec<Ipv4Addr>, Vec<(Ipv6Addr, u32)>)>,
    Vec<Ipv4Addr>,
    Vec<(Ipv6Addr, u32)>,
) {
    let mut per_if: HashMap<u32, (Vec<Ipv4Addr>, Vec<(Ipv6Addr, u32)>)> = HashMap::new();
    let mut global_v4 = Vec::new();
    let mut global_v6 = Vec::new();

    let mut cur_v4: Vec<Ipv4Addr> = Vec::new();
    let mut cur_v6: Vec<Ipv6Addr> = Vec::new();
    let mut cur_if_idx: Option<u32> = None;
    let mut cur_if_name: Option<String> = None;

    let flush = |per_if: &mut HashMap<u32, (Vec<Ipv4Addr>, Vec<(Ipv6Addr, u32)>)>,
                 global_v4: &mut Vec<Ipv4Addr>,
                 global_v6: &mut Vec<(Ipv6Addr, u32)>,
                 cur_if_idx: &mut Option<u32>,
                 cur_if_name: &mut Option<String>,
                 cur_v4: &mut Vec<Ipv4Addr>,
                 cur_v6: &mut Vec<Ipv6Addr>| {
        let is_virtual = cur_if_name
            .as_deref()
            .map_or(false, is_virtual_name_or_desc);
        if !is_virtual {
            let scope_for_if = cur_if_idx.unwrap_or(0);
            if let Some(idx) = *cur_if_idx {
                let entry = per_if.entry(idx).or_default();
                for ip in cur_v4.iter().copied() {
                    if !entry.0.contains(&ip) {
                        entry.0.push(ip);
                    }
                }
                for ip in cur_v6.iter().copied() {
                    let scope = if is_ipv6_link_local(ip) { idx } else { 0 };
                    if !entry.1.contains(&(ip, scope)) {
                        entry.1.push((ip, scope));
                    }
                }
            }
            for ip in cur_v4.iter().copied() {
                if !global_v4.contains(&ip) {
                    global_v4.push(ip);
                }
            }
            for ip in cur_v6.iter().copied() {
                let scope = if is_ipv6_link_local(ip) {
                    scope_for_if
                } else {
                    0
                };
                if !is_ipv6_link_local(ip) || scope > 0 {
                    if !global_v6.contains(&(ip, scope)) {
                        global_v6.push((ip, scope));
                    }
                }
            }
        }
        cur_v4.clear();
        cur_v6.clear();
        *cur_if_idx = None;
        *cur_if_name = None;
    };

    for raw in text.lines() {
        let line = raw.trim();
        if line.starts_with("resolver #") {
            flush(
                &mut per_if,
                &mut global_v4,
                &mut global_v6,
                &mut cur_if_idx,
                &mut cur_if_name,
                &mut cur_v4,
                &mut cur_v6,
            );
            continue;
        }
        if let Some(rest) = line.strip_prefix("nameserver[") {
            if let Some((_, val)) = rest.split_once(':') {
                let raw_ip = val.trim().split('%').next().unwrap_or("");
                if let Ok(ip) = raw_ip.parse::<IpAddr>() {
                    if is_usable_dns_ip(ip) {
                        match ip {
                            IpAddr::V4(v4) if !cur_v4.contains(&v4) => cur_v4.push(v4),
                            IpAddr::V6(v6) if !cur_v6.contains(&v6) => cur_v6.push(v6),
                            _ => {}
                        }
                    }
                }
            }
        } else if let Some(rest) = line.strip_prefix("if_index :") {
            // 形如 "if_index : 6 (en0)"
            let rest = rest.trim();
            if let Some(num) = rest.split_whitespace().next() {
                cur_if_idx = num.parse::<u32>().ok();
            }
            if let Some(start) = rest.find('(') {
                if let Some(end) = rest[start + 1..].find(')') {
                    cur_if_name = Some(rest[start + 1..start + 1 + end].to_string());
                }
            }
        }
    }
    flush(
        &mut per_if,
        &mut global_v4,
        &mut global_v6,
        &mut cur_if_idx,
        &mut cur_if_name,
        &mut cur_v4,
        &mut cur_v6,
    );

    (per_if, global_v4, global_v6)
}

// ============ 平台底层网卡枚举实现 ============

#[cfg(windows)]
fn enumerate_physical_interfaces() -> Vec<PhysicalInterface> {
    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetAdaptersAddresses, GetIpForwardTable2, GAA_FLAG_INCLUDE_GATEWAYS,
        GAA_FLAG_INCLUDE_PREFIX, IF_TYPE_ETHERNET_CSMACD, IF_TYPE_IEEE80211, IF_TYPE_PPP,
        IF_TYPE_PROP_VIRTUAL, IF_TYPE_SOFTWARE_LOOPBACK, IF_TYPE_TUNNEL, IP_ADAPTER_ADDRESSES_LH,
        MIB_IPFORWARD_TABLE2,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6,
    };

    const IF_TYPE_WWANPP: u32 = 243;
    const IF_TYPE_WWANPP2: u32 = 244;
    const NCF_VIRTUAL: u32 = 0x01;
    const NCF_PHYSICAL: u32 = 0x04;

    unsafe fn sockaddr_to_ip(sa: *const SOCKADDR) -> Option<IpAddr> {
        if sa.is_null() {
            return None;
        }
        match (*sa).sa_family {
            AF_INET => {
                let sin = &*(sa as *const SOCKADDR_IN);
                let bytes = sin.sin_addr.S_un.S_addr.to_ne_bytes();
                Some(IpAddr::V4(Ipv4Addr::from(bytes)))
            }
            AF_INET6 => {
                let sin6 = &*(sa as *const SOCKADDR_IN6);
                Some(IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.u.Byte)))
            }
            _ => None,
        }
    }

    unsafe fn pwstr_to_string(ptr: *const u16) -> String {
        if ptr.is_null() {
            return String::new();
        }
        let mut len = 0usize;
        while *ptr.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
    }

    unsafe fn pstr_to_string(ptr: *const u8) -> String {
        if ptr.is_null() {
            return String::new();
        }
        let mut len = 0usize;
        while *ptr.add(len) != 0 {
            len += 1;
        }
        String::from_utf8_lossy(std::slice::from_raw_parts(ptr, len)).into_owned()
    }

    /// 读取 Windows 实际路由表中 `PrefixLength == 0` 的默认路由最小路由 metric（区分 IPv4/IPv6）。
    fn read_windows_default_route_metrics() -> (HashMap<u32, u32>, HashMap<u32, u32>) {
        let mut v4: HashMap<u32, u32> = HashMap::new();
        let mut v6: HashMap<u32, u32> = HashMap::new();
        let mut table_ptr: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
        let rc = unsafe { GetIpForwardTable2(AF_UNSPEC, &mut table_ptr) };
        if rc != NO_ERROR || table_ptr.is_null() {
            return (v4, v6);
        }
        unsafe {
            let count = (*table_ptr).NumEntries as usize;
            let rows = std::slice::from_raw_parts((*table_ptr).Table.as_ptr(), count);
            for row in rows {
                if row.DestinationPrefix.PrefixLength != 0 {
                    continue;
                }
                let family = row.DestinationPrefix.Prefix.si_family;
                if family == AF_INET {
                    let next_hop_bytes = row.NextHop.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes();
                    let next_hop = Ipv4Addr::from(next_hop_bytes);
                    if is_fake_ip_v4(next_hop) {
                        continue;
                    }
                    let entry = v4.entry(row.InterfaceIndex).or_insert(u32::MAX);
                    if row.Metric < *entry {
                        *entry = row.Metric;
                    }
                } else if family == AF_INET6 {
                    let entry = v6.entry(row.InterfaceIndex).or_insert(u32::MAX);
                    if row.Metric < *entry {
                        *entry = row.Metric;
                    }
                }
            }
            FreeMibTable(table_ptr as *const core::ffi::c_void);
        }
        (v4, v6)
    }

    /// 一次性读取注册表网卡类子项，建立 `NetCfgInstanceId -> (Characteristics, ComponentId)` 映射。
    fn read_registry_adapter_traits() -> HashMap<String, (Option<u32>, String)> {
        use windows_sys::Win32::Foundation::ERROR_SUCCESS;
        use windows_sys::Win32::System::Registry::{
            RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE,
            KEY_READ, REG_DWORD, REG_SZ,
        };

        fn to_wide(s: &str) -> Vec<u16> {
            s.encode_utf16().chain(std::iter::once(0)).collect()
        }

        unsafe fn query_sz(hkey: HKEY, name: &str) -> Option<String> {
            let wname = to_wide(name);
            let mut value_type: u32 = 0;
            let mut buf_bytes: u32 = 0;
            let rc = RegQueryValueExW(
                hkey,
                wname.as_ptr(),
                std::ptr::null(),
                &mut value_type,
                std::ptr::null_mut(),
                &mut buf_bytes,
            );
            if rc != ERROR_SUCCESS || value_type != REG_SZ || buf_bytes < 2 {
                return None;
            }
            let mut buf = vec![0u16; (buf_bytes as usize + 1) / 2];
            let mut size = (buf.len() * 2) as u32;
            let rc = RegQueryValueExW(
                hkey,
                wname.as_ptr(),
                std::ptr::null(),
                &mut value_type,
                buf.as_mut_ptr() as *mut u8,
                &mut size,
            );
            if rc != ERROR_SUCCESS {
                return None;
            }
            let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
            Some(String::from_utf16_lossy(&buf[..end]))
        }

        unsafe fn query_dword(hkey: HKEY, name: &str) -> Option<u32> {
            let wname = to_wide(name);
            let mut value_type: u32 = 0;
            let mut val: u32 = 0;
            let mut size: u32 = std::mem::size_of::<u32>() as u32;
            let rc = RegQueryValueExW(
                hkey,
                wname.as_ptr(),
                std::ptr::null(),
                &mut value_type,
                &mut val as *mut u32 as *mut u8,
                &mut size,
            );
            if rc == ERROR_SUCCESS && value_type == REG_DWORD {
                Some(val)
            } else {
                None
            }
        }

        let mut map = HashMap::new();
        let class_path = to_wide(
            r"SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}",
        );
        let mut root_key: HKEY = std::ptr::null_mut();
        let rc = unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                class_path.as_ptr(),
                0,
                KEY_READ,
                &mut root_key,
            )
        };
        if rc != ERROR_SUCCESS {
            return map;
        }

        let mut idx: u32 = 0;
        loop {
            let mut name_buf = [0u16; 256];
            let mut name_len = name_buf.len() as u32;
            let rc = unsafe {
                RegEnumKeyExW(
                    root_key,
                    idx,
                    name_buf.as_mut_ptr(),
                    &mut name_len,
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            if rc != ERROR_SUCCESS {
                break;
            }
            idx += 1;
            let mut sub_key: HKEY = std::ptr::null_mut();
            let open_rc =
                unsafe { RegOpenKeyExW(root_key, name_buf.as_ptr(), 0, KEY_READ, &mut sub_key) };
            if open_rc != ERROR_SUCCESS {
                continue;
            }
            if let Some(guid) = unsafe { query_sz(sub_key, "NetCfgInstanceId") } {
                let characteristics = unsafe { query_dword(sub_key, "Characteristics") };
                let component_id =
                    unsafe { query_sz(sub_key, "ComponentId") }.unwrap_or_default();
                map.insert(guid.to_ascii_lowercase(), (characteristics, component_id));
            }
            unsafe {
                RegCloseKey(sub_key);
            }
        }
        unsafe {
            RegCloseKey(root_key);
        }
        map
    }

    let flags = GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_INCLUDE_GATEWAYS;
    let mut size: u32 = 16 * 1024;
    let mut buf = vec![0u8; size as usize];
    for _ in 0..3 {
        let rc = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC as u32,
                flags,
                std::ptr::null(),
                buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut size,
            )
        };
        if rc == NO_ERROR {
            break;
        }
        if rc == ERROR_BUFFER_OVERFLOW {
            buf.resize(size as usize, 0);
            continue;
        }
        return Vec::new();
    }

    let reg_traits = read_registry_adapter_traits();
    let (route_metrics_v4, route_metrics_v6) = read_windows_default_route_metrics();
    let mut tier1 = Vec::new();
    let mut tier2 = Vec::new();

    let mut cur = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    while !cur.is_null() {
        let adapter = unsafe { &*cur };
        cur = adapter.Next;

        if adapter.OperStatus != IfOperStatusUp {
            continue;
        }
        if matches!(
            adapter.IfType,
            IF_TYPE_SOFTWARE_LOOPBACK | IF_TYPE_TUNNEL | IF_TYPE_PROP_VIRTUAL
        ) {
            continue;
        }

        let friendly = unsafe { pwstr_to_string(adapter.FriendlyName) };
        let desc = unsafe { pwstr_to_string(adapter.Description) };
        let guid = unsafe { pstr_to_string(adapter.AdapterName) }.to_ascii_lowercase();

        if is_virtual_name_or_desc(&friendly) || is_virtual_name_or_desc(&desc) {
            continue;
        }

        let mut is_physical_hw = false;
        if let Some((characteristics, component_id)) = reg_traits.get(&guid) {
            let comp_lower = component_id.to_ascii_lowercase();
            if is_virtual_name_or_desc(&comp_lower)
                || comp_lower.starts_with("root\\")
                || comp_lower.starts_with("swd\\")
            {
                continue;
            }
            if let Some(ch) = characteristics {
                let has_physical = (ch & NCF_PHYSICAL) != 0;
                let has_virtual = (ch & NCF_VIRTUAL) != 0;
                if has_virtual && !has_physical {
                    continue;
                }
                is_physical_hw = has_physical;
            }
        }

        let is_ppp_or_wwan = matches!(adapter.IfType, IF_TYPE_PPP | IF_TYPE_WWANPP | IF_TYPE_WWANPP2);
        let has_mac = adapter.PhysicalAddressLength == 6
            && adapter.PhysicalAddress[..6].iter().any(|&b| b != 0);

        if !has_mac && !is_ppp_or_wwan {
            continue;
        }

        // 收集网卡全部有效单播地址与网段（含链路本地 IPv6 与 IPv6 子网前缀）
        let mut ipv4_addrs = Vec::new();
        let mut ipv6_addrs = Vec::new();
        let mut link_local_ipv6: Option<Ipv6Addr> = None;
        let mut ipv4_subnets = Vec::new();
        let mut ipv6_subnets = Vec::new();
        let mut ua = adapter.FirstUnicastAddress;
        while !ua.is_null() {
            let unicast = unsafe { &*ua };
            ua = unicast.Next;
            match unsafe { sockaddr_to_ip(unicast.Address.lpSockaddr) } {
                Some(IpAddr::V4(v4)) if is_usable_physical_ipv4(v4) => {
                    if !ipv4_addrs.contains(&v4) {
                        ipv4_addrs.push(v4);
                    }
                    ipv4_subnets.push((v4, unicast.OnLinkPrefixLength));
                }
                Some(IpAddr::V6(v6)) if is_usable_physical_ipv6(v6) => {
                    if !ipv6_addrs.contains(&v6) {
                        ipv6_addrs.push(v6);
                    }
                    ipv6_subnets.push((v6, unicast.OnLinkPrefixLength));
                }
                Some(IpAddr::V6(v6)) if is_ipv6_link_local(v6) => {
                    if link_local_ipv6.is_none() {
                        link_local_ipv6 = Some(v6);
                    }
                }
                _ => {}
            }
        }
        if ipv4_addrs.is_empty() && ipv6_addrs.is_empty() {
            continue;
        }

        let index_v4 = unsafe { adapter.Anonymous1.Anonymous.IfIndex };
        let index_v6 = adapter.Ipv6IfIndex;

        // 结合适配器默认网关与真实路由表默认路由计算有效跃点数
        let mut has_gateway_v4 = route_metrics_v4.contains_key(&index_v4);
        let mut has_gateway_v6 = route_metrics_v6.contains_key(&index_v6);
        let mut gw = adapter.FirstGatewayAddress;
        while !gw.is_null() {
            let gateway = unsafe { &*gw };
            gw = gateway.Next;
            match unsafe { sockaddr_to_ip(gateway.Address.lpSockaddr) } {
                Some(IpAddr::V4(v4)) if !v4.is_unspecified() && !is_fake_ip_v4(v4) => {
                    has_gateway_v4 = true;
                }
                Some(IpAddr::V6(v6)) if !v6.is_unspecified() => {
                    has_gateway_v6 = true;
                }
                _ => {}
            }
        }
        let metric_v4 = route_metrics_v4
            .get(&index_v4)
            .map(|r| r.saturating_add(adapter.Ipv4Metric))
            .unwrap_or(adapter.Ipv4Metric);
        let metric_v6 = route_metrics_v6
            .get(&index_v6)
            .map(|r| r.saturating_add(adapter.Ipv6Metric))
            .unwrap_or(adapter.Ipv6Metric);

        // 收集物理网卡自身 DNS（过滤回环和 198.18.0.0/15，保留 fe80:: 的 scope_id）
        let mut dns_servers_v4 = Vec::new();
        let mut dns_servers_v6 = Vec::new();
        let mut dns = adapter.FirstDnsServerAddress;
        while !dns.is_null() {
            let server = unsafe { &*dns };
            dns = server.Next;
            match unsafe { sockaddr_to_ip(server.Address.lpSockaddr) } {
                Some(IpAddr::V4(v4)) if is_usable_dns_ip(IpAddr::V4(v4)) => {
                    if !dns_servers_v4.contains(&v4) {
                        dns_servers_v4.push(v4);
                    }
                }
                Some(IpAddr::V6(v6)) if is_usable_dns_ip(IpAddr::V6(v6)) => {
                    let scope = if is_ipv6_link_local(v6) { index_v6 } else { 0 };
                    if !is_ipv6_link_local(v6) || scope > 0 {
                        if !dns_servers_v6.contains(&(v6, scope)) {
                            dns_servers_v6.push((v6, scope));
                        }
                    }
                }
                _ => {}
            }
        }

        let is_ethernet_or_wifi =
            matches!(adapter.IfType, IF_TYPE_ETHERNET_CSMACD | IF_TYPE_IEEE80211);

        let entry = PhysicalInterface {
            name: friendly,
            description: desc,
            index_v4,
            index_v6,
            ipv4: ipv4_addrs.first().copied(),
            ipv6: ipv6_addrs.first().copied(),
            link_local_ipv6,
            ipv4_addrs,
            ipv6_addrs,
            ipv4_subnets,
            ipv6_subnets,
            has_gateway_v4,
            has_gateway_v6,
            metric_v4,
            metric_v6,
            is_physical_hw,
            is_ethernet_or_wifi,
            dns_servers_v4,
            dns_servers_v6,
        };

        if has_mac {
            tier1.push(entry);
        } else if has_gateway_v4 || has_gateway_v6 {
            tier2.push(entry);
        }
    }

    if !tier1.is_empty() {
        tier1.extend(tier2);
        tier1
    } else {
        tier2
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn enumerate_physical_interfaces() -> Vec<PhysicalInterface> {
    use std::ffi::CString;
    use std::path::Path;

    let (gw_v4, gw_v6) = read_linux_default_routes();
    let (global_dns_v4, global_dns_v6) = read_linux_global_upstream_dns();

    let ifaces = match if_addrs::get_if_addrs() {
        Ok(list) => list,
        Err(_) => return Vec::new(),
    };

    let mut grouped: HashMap<String, PhysicalInterface> = HashMap::new();
    let mut fallback: HashMap<String, PhysicalInterface> = HashMap::new();

    for iface in ifaces {
        if iface.is_loopback() || is_virtual_name_or_desc(&iface.name) {
            continue;
        }
        let sys_net = Path::new("/sys/class/net").join(&iface.name);
        if let Ok(state) = std::fs::read_to_string(sys_net.join("operstate")) {
            let st = state.trim();
            if st == "down" || st == "lowerlayerdown" {
                continue;
            }
        }
        let has_device = sys_net.join("device").exists();
        let if_index = CString::new(iface.name.as_str())
            .ok()
            .map(|c| unsafe { libc::if_nametoindex(c.as_ptr()) })
            .unwrap_or(0);
        if if_index == 0 {
            continue;
        }

        let target_map = if has_device {
            &mut grouped
        } else {
            &mut fallback
        };

        let entry = target_map.entry(iface.name.clone()).or_insert_with(|| {
            let (mut link_v4, mut link_v6) = read_linux_link_dns(&iface.name, if_index);
            for ip in &global_dns_v4 {
                if !link_v4.contains(ip) {
                    link_v4.push(*ip);
                }
            }
            for ip in &global_dns_v6 {
                if !link_v6.contains(ip) {
                    link_v6.push(*ip);
                }
            }
            PhysicalInterface {
                name: iface.name.clone(),
                description: iface.name.clone(),
                index_v4: if_index,
                index_v6: if_index,
                ipv4: None,
                ipv6: None,
                link_local_ipv6: None,
                ipv4_addrs: Vec::new(),
                ipv6_addrs: Vec::new(),
                ipv4_subnets: Vec::new(),
                ipv6_subnets: Vec::new(),
                has_gateway_v4: gw_v4.contains_key(&iface.name),
                has_gateway_v6: gw_v6.contains_key(&iface.name),
                metric_v4: *gw_v4.get(&iface.name).unwrap_or(&u32::MAX),
                metric_v6: *gw_v6.get(&iface.name).unwrap_or(&u32::MAX),
                is_physical_hw: has_device,
                is_ethernet_or_wifi: has_device,
                dns_servers_v4: link_v4,
                dns_servers_v6: link_v6,
            }
        });

        match iface.addr {
            if_addrs::IfAddr::V4(v4) if is_usable_physical_ipv4(v4.ip) => {
                if entry.ipv4.is_none() {
                    entry.ipv4 = Some(v4.ip);
                }
                if !entry.ipv4_addrs.contains(&v4.ip) {
                    entry.ipv4_addrs.push(v4.ip);
                }
                let prefix = v4
                    .netmask
                    .octets()
                    .iter()
                    .map(|b| b.count_ones())
                    .sum::<u32>() as u8;
                entry.ipv4_subnets.push((v4.ip, prefix));
            }
            if_addrs::IfAddr::V6(v6) if is_usable_physical_ipv6(v6.ip) => {
                if entry.ipv6.is_none() {
                    entry.ipv6 = Some(v6.ip);
                }
                if !entry.ipv6_addrs.contains(&v6.ip) {
                    entry.ipv6_addrs.push(v6.ip);
                }
                let prefix = v6
                    .netmask
                    .octets()
                    .iter()
                    .map(|b| b.count_ones())
                    .sum::<u32>() as u8;
                entry.ipv6_subnets.push((v6.ip, prefix));
            }
            if_addrs::IfAddr::V6(v6) if is_ipv6_link_local(v6.ip) => {
                if entry.link_local_ipv6.is_none() {
                    entry.link_local_ipv6 = Some(v6.ip);
                }
            }
            _ => {}
        }
    }

    let mut result: Vec<PhysicalInterface> = grouped
        .into_values()
        .filter(|i| i.ipv4.is_some() || i.ipv6.is_some())
        .collect();
    if result.is_empty() {
        result = fallback
            .into_values()
            .filter(|i| {
                (i.ipv4.is_some() || i.ipv6.is_some()) && (i.has_gateway_v4 || i.has_gateway_v6)
            })
            .collect();
    }
    result
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn read_linux_link_dns(if_name: &str, if_index: u32) -> (Vec<Ipv4Addr>, Vec<(Ipv6Addr, u32)>) {
    let path = format!("/run/systemd/resolve/netif/{}", if_index);
    if let Ok(text) = std::fs::read_to_string(&path) {
        let parsed = parse_systemd_resolved_netif_dns(&text, if_index);
        if !parsed.0.is_empty() || !parsed.1.is_empty() {
            return parsed;
        }
    }
    // systemd-networkd 管理的链路可能不保留 netif/<ifindex> 文件，改由 resolvectl 查询实际链路 DNS。
    if let Ok(output) = std::process::Command::new("resolvectl")
        .args(["dns", if_name])
        .output()
    {
        if output.status.success() {
            return parse_resolvectl_dns(&String::from_utf8_lossy(&output.stdout), if_index);
        }
    }
    (Vec::new(), Vec::new())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn read_linux_global_upstream_dns() -> (Vec<Ipv4Addr>, Vec<(Ipv6Addr, u32)>) {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for path in ["/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"] {
        if let Ok(text) = std::fs::read_to_string(path) {
            let (p4, p6) = parse_resolv_conf_dns(&text, 0);
            for ip in p4 {
                if !v4.contains(&ip) {
                    v4.push(ip);
                }
            }
            for item in p6 {
                if !v6.contains(&item) {
                    v6.push(item);
                }
            }
        }
    }
    (v4, v6)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn read_linux_default_routes() -> (HashMap<String, u32>, HashMap<String, u32>) {
    let mut v4 = HashMap::new();
    let mut v6 = HashMap::new();

    if let Ok(text) = std::fs::read_to_string("/proc/net/route") {
        for line in text.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 8 && cols[1] == "00000000" && cols[7] == "00000000" {
                let metric = cols[6].parse::<u32>().unwrap_or(u32::MAX);
                let entry = v4.entry(cols[0].to_string()).or_insert(u32::MAX);
                if metric < *entry {
                    *entry = metric;
                }
            }
        }
    }

    if let Ok(text) = std::fs::read_to_string("/proc/net/ipv6_route") {
        for line in text.lines() {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 10
                && cols[0] == "00000000000000000000000000000000"
                && cols[1] == "00"
            {
                let metric = u32::from_str_radix(cols[5], 16).unwrap_or(u32::MAX);
                let entry = v6.entry(cols[9].to_string()).or_insert(u32::MAX);
                if metric < *entry {
                    *entry = metric;
                }
            }
        }
    }

    (v4, v6)
}

#[cfg(target_os = "macos")]
fn enumerate_physical_interfaces() -> Vec<PhysicalInterface> {
    use std::ffi::CString;
    use std::process::Command;

    let gw_v4 = Command::new("/usr/sbin/netstat")
        .args(["-rn", "-f", "inet"])
        .output()
        .ok()
        .map(|o| parse_macos_netstat_default_routes(&String::from_utf8_lossy(&o.stdout)))
        .unwrap_or_default();
    let gw_v6 = Command::new("/usr/sbin/netstat")
        .args(["-rn", "-f", "inet6"])
        .output()
        .ok()
        .map(|o| parse_macos_netstat_default_routes(&String::from_utf8_lossy(&o.stdout)))
        .unwrap_or_default();
    let (per_if_dns, scutil_v4, scutil_v6) = Command::new("/usr/sbin/scutil")
        .arg("--dns")
        .output()
        .ok()
        .map(|o| parse_macos_scutil_dns(&String::from_utf8_lossy(&o.stdout)))
        .unwrap_or_default();
    let (resolv_v4, resolv_v6) = std::fs::read_to_string("/etc/resolv.conf")
        .map(|t| parse_resolv_conf_dns(&t, 0))
        .unwrap_or_default();

    let ifaces = match if_addrs::get_if_addrs() {
        Ok(list) => list,
        Err(_) => return Vec::new(),
    };

    let mut grouped: HashMap<String, PhysicalInterface> = HashMap::new();
    for iface in ifaces {
        if iface.is_loopback() || is_virtual_name_or_desc(&iface.name) {
            continue;
        }
        let is_en = iface.name.starts_with("en")
            && iface.name[2..].chars().all(|c| c.is_ascii_digit());
        if !is_en {
            continue;
        }
        let if_index = CString::new(iface.name.as_str())
            .ok()
            .map(|c| unsafe { libc::if_nametoindex(c.as_ptr()) })
            .unwrap_or(0);
        if if_index == 0 {
            continue;
        }

        let entry = grouped.entry(iface.name.clone()).or_insert_with(|| {
            let mut dns_v4 = per_if_dns
                .get(&if_index)
                .map(|(v, _)| v.clone())
                .unwrap_or_default();
            let mut dns_v6 = per_if_dns
                .get(&if_index)
                .map(|(_, v)| v.clone())
                .unwrap_or_default();
            for ip in scutil_v4.iter().chain(resolv_v4.iter()) {
                if !dns_v4.contains(ip) {
                    dns_v4.push(*ip);
                }
            }
            for ip in scutil_v6.iter().chain(resolv_v6.iter()) {
                if !dns_v6.contains(ip) {
                    dns_v6.push(*ip);
                }
            }
            PhysicalInterface {
                name: iface.name.clone(),
                description: iface.name.clone(),
                index_v4: if_index,
                index_v6: if_index,
                ipv4: None,
                ipv6: None,
                link_local_ipv6: None,
                ipv4_addrs: Vec::new(),
                ipv6_addrs: Vec::new(),
                ipv4_subnets: Vec::new(),
                ipv6_subnets: Vec::new(),
                has_gateway_v4: gw_v4.contains_key(&iface.name),
                has_gateway_v6: gw_v6.contains_key(&iface.name),
                metric_v4: *gw_v4.get(&iface.name).unwrap_or(&u32::MAX),
                metric_v6: *gw_v6.get(&iface.name).unwrap_or(&u32::MAX),
                is_physical_hw: true,
                is_ethernet_or_wifi: true,
                dns_servers_v4: dns_v4,
                dns_servers_v6: dns_v6,
            }
        });

        match iface.addr {
            if_addrs::IfAddr::V4(v4) if is_usable_physical_ipv4(v4.ip) => {
                if entry.ipv4.is_none() {
                    entry.ipv4 = Some(v4.ip);
                }
                if !entry.ipv4_addrs.contains(&v4.ip) {
                    entry.ipv4_addrs.push(v4.ip);
                }
                let prefix = v4
                    .netmask
                    .octets()
                    .iter()
                    .map(|b| b.count_ones())
                    .sum::<u32>() as u8;
                entry.ipv4_subnets.push((v4.ip, prefix));
            }
            if_addrs::IfAddr::V6(v6) if is_usable_physical_ipv6(v6.ip) => {
                if entry.ipv6.is_none() {
                    entry.ipv6 = Some(v6.ip);
                }
                if !entry.ipv6_addrs.contains(&v6.ip) {
                    entry.ipv6_addrs.push(v6.ip);
                }
                let prefix = v6
                    .netmask
                    .octets()
                    .iter()
                    .map(|b| b.count_ones())
                    .sum::<u32>() as u8;
                entry.ipv6_subnets.push((v6.ip, prefix));
            }
            if_addrs::IfAddr::V6(v6) if is_ipv6_link_local(v6.ip) => {
                if entry.link_local_ipv6.is_none() {
                    entry.link_local_ipv6 = Some(v6.ip);
                }
            }
            _ => {}
        }
    }

    grouped
        .into_values()
        .filter(|i| i.ipv4.is_some() || i.ipv6.is_some())
        .collect()
}

#[cfg(not(any(
    windows,
    target_os = "linux",
    target_os = "android",
    target_os = "macos"
)))]
fn enumerate_physical_interfaces() -> Vec<PhysicalInterface> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_iface(
        name: &str,
        index: u32,
        ipv4: Option<Ipv4Addr>,
        has_gw: bool,
        is_hw: bool,
        metric: u32,
    ) -> PhysicalInterface {
        PhysicalInterface {
            name: name.into(),
            description: name.into(),
            index_v4: index,
            index_v6: index,
            ipv4,
            ipv6: None,
            link_local_ipv6: None,
            ipv4_addrs: ipv4.into_iter().collect(),
            ipv6_addrs: Vec::new(),
            ipv4_subnets: ipv4.map(|ip| vec![(ip, 24)]).unwrap_or_default(),
            ipv6_subnets: Vec::new(),
            has_gateway_v4: has_gw,
            has_gateway_v6: false,
            metric_v4: metric,
            metric_v6: metric,
            is_physical_hw: is_hw,
            is_ethernet_or_wifi: is_hw,
            dns_servers_v4: Vec::new(),
            dns_servers_v6: Vec::new(),
        }
    }

    #[test]
    fn filters_clash_fake_ip_and_virtual_keywords() {
        assert!(is_fake_ip_v4(Ipv4Addr::new(198, 18, 0, 1)));
        assert!(is_fake_ip_v4(Ipv4Addr::new(198, 19, 255, 254)));
        assert!(!is_fake_ip_v4(Ipv4Addr::new(198, 20, 0, 1)));
        assert!(!is_usable_physical_ipv4(Ipv4Addr::new(198, 18, 0, 1)));
        assert!(!is_usable_physical_ipv4(Ipv4Addr::new(169, 254, 1, 2)));
        assert!(!is_usable_physical_ipv4(Ipv4Addr::new(127, 0, 0, 1)));
        assert!(is_usable_physical_ipv4(Ipv4Addr::new(192, 168, 1, 10)));

        for virtual_name in [
            "Clash",
            "Mihomo",
            "Wintun Userspace Tunnel",
            "WireGuard Tunnel",
            "vEthernet (WSL)",
            "VMware Virtual Ethernet Adapter for VMnet8",
            "VirtualBox Host-Only Ethernet Adapter",
            "utun3",
            "tailscale0",
            "docker0",
            "TAP-Windows Adapter V9",
        ] {
            assert!(
                is_virtual_name_or_desc(virtual_name),
                "should classify as virtual: {}",
                virtual_name
            );
        }

        for physical_name in [
            "Ethernet",
            "WLAN",
            "Intel(R) Wi-Fi 6 AX201 160MHz",
            "Realtek PCIe GbE Family Controller",
            "vmxnet3 Ethernet Adapter",
            "Microsoft Hyper-V Network Adapter",
            "en0",
            "eth0",
        ] {
            assert!(
                !is_virtual_name_or_desc(physical_name),
                "should NOT classify as virtual: {}",
                physical_name
            );
        }
    }

    #[test]
    fn prefers_gateway_physical_and_lower_metric() {
        let lan_only = sample_iface("en0", 2, Some(Ipv4Addr::new(10, 0, 0, 5)), false, true, 5);
        let wifi = sample_iface("Wi-Fi", 5, Some(Ipv4Addr::new(192, 168, 1, 20)), true, true, 35);
        let usb_eth = sample_iface(
            "en5",
            8,
            Some(Ipv4Addr::new(192, 168, 1, 10)),
            true,
            true,
            10,
        );
        let fake = sample_iface(
            "Clash",
            1,
            Some(Ipv4Addr::new(198, 18, 0, 1)),
            true,
            false,
            1,
        );

        let list = [lan_only, wifi, usb_eth, fake];
        let picked = select_best_interface(&list, false).unwrap();
        assert_eq!(picked.name, "en5");
        assert_eq!(picked.ipv4, Some(Ipv4Addr::new(192, 168, 1, 10)));

        // 真实路由 metric 优先于硬件/接口类别（如 PPPoE 默认出口 metric 更低时胜出）
        let eth_high_metric = sample_iface(
            "Ethernet",
            2,
            Some(Ipv4Addr::new(192, 168, 1, 10)),
            true,
            true,
            50,
        );
        let pppoe_low_metric = sample_iface(
            "Broadband",
            9,
            Some(Ipv4Addr::new(100, 64, 1, 2)),
            true,
            false,
            5,
        );
        let list2 = [eth_high_metric, pppoe_low_metric];
        assert_eq!(select_best_interface(&list2, false).unwrap().name, "Broadband");
    }

    #[test]
    fn target_selector_prefers_longest_on_link_prefix() {
        let mut default_eth = sample_iface(
            "Ethernet",
            2,
            Some(Ipv4Addr::new(192, 168, 1, 10)),
            true,
            true,
            10,
        );
        default_eth.ipv4_subnets = vec![(Ipv4Addr::new(10, 0, 0, 1), 8)];
        let mut corp_nic = sample_iface(
            "CorpLAN",
            5,
            Some(Ipv4Addr::new(10, 20, 30, 5)),
            false,
            true,
            50,
        );
        corp_nic.ipv4_subnets = vec![(Ipv4Addr::new(10, 20, 30, 5), 24)];
        let list = [default_eth, corp_nic];
        // 最长前缀 /24 胜过 /8
        assert_eq!(
            select_interface_for_target(&list, IpAddr::V4(Ipv4Addr::new(10, 20, 30, 88)))
                .unwrap()
                .name,
            "CorpLAN"
        );
        // 公网目标回退真实默认路由出口
        assert_eq!(
            select_interface_for_target(&list, IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)))
                .unwrap()
                .name,
            "Ethernet"
        );

        // 同长度直连前缀时，必须选择 metric 更小的接口（验证 Reverse(metric) 方向正确）
        let mut nic_a = sample_iface("NIC-A", 2, Some(Ipv4Addr::new(10, 50, 0, 10)), true, true, 10);
        nic_a.ipv4_subnets = vec![(Ipv4Addr::new(10, 50, 0, 10), 24)];
        let mut nic_b = sample_iface("NIC-B", 3, Some(Ipv4Addr::new(10, 50, 0, 20)), true, true, 90);
        nic_b.ipv4_subnets = vec![(Ipv4Addr::new(10, 50, 0, 20), 24)];
        let tie_list = [nic_b, nic_a];
        let tie_match =
            select_route_for_target(&tie_list, IpAddr::V4(Ipv4Addr::new(10, 50, 0, 99))).unwrap();
        assert_eq!(tie_match.iface.name, "NIC-A");
        assert_eq!(
            tie_match.matched_local_ip,
            Some(IpAddr::V4(Ipv4Addr::new(10, 50, 0, 10)))
        );

        // 同物理网卡配置两个 IPv4 子网时，命中第二个子网必须返回第二个源 IP
        let mut dual_subnet = sample_iface(
            "DualNIC",
            4,
            Some(Ipv4Addr::new(192, 168, 1, 10)),
            true,
            true,
            10,
        );
        dual_subnet.ipv4_addrs.push(Ipv4Addr::new(172, 16, 8, 5));
        dual_subnet
            .ipv4_subnets
            .push((Ipv4Addr::new(172, 16, 8, 5), 24));
        let dual_list = [dual_subnet];
        let matched =
            select_route_for_target(&dual_list, IpAddr::V4(Ipv4Addr::new(172, 16, 8, 42))).unwrap();
        assert_eq!(
            matched.matched_local_ip,
            Some(IpAddr::V4(Ipv4Addr::new(172, 16, 8, 5)))
        );
    }

    #[test]
    fn parses_resolvectl_and_scoped_resolv_conf_dns() {
        let out = "Link 4 (enp3s0): 192.168.10.1 fe80::1%enp3s0\n                 2400:3200::1#dns.alidns.com\n";
        let (v4, v6) = parse_resolvectl_dns(out, 4);
        assert_eq!(v4, vec![Ipv4Addr::new(192, 168, 10, 1)]);
        assert_eq!(
            v6,
            vec![
                (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1), 4),
                (Ipv6Addr::new(0x2400, 0x3200, 0, 0, 0, 0, 0, 1), 0),
            ]
        );

        let resolv = "nameserver fe80::2%enp3s0\nnameserver 1.1.1.1\n";
        let (rv4, rv6) = parse_resolv_conf_dns_with_scope(resolv, 0, |z| if z == "enp3s0" { 4 } else { 0 });
        assert_eq!(rv4, vec![Ipv4Addr::new(1, 1, 1, 1)]);
        assert_eq!(rv6, vec![(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2), 4)]);
    }

    #[test]
    fn explicit_bind_matches_secondary_unicast_ip() {
        let mut eth = sample_iface(
            "Ethernet",
            4,
            Some(Ipv4Addr::new(192, 168, 1, 10)),
            true,
            true,
            10,
        );
        let secondary = Ipv4Addr::new(192, 168, 1, 99);
        eth.ipv4_addrs.push(secondary);
        let wifi = sample_iface(
            "Wi-Fi",
            6,
            Some(Ipv4Addr::new(10, 0, 0, 2)),
            true,
            true,
            5,
        );
        let list = [wifi, eth];
        let matched = select_interface_for_ip(&list, IpAddr::V4(secondary)).unwrap();
        assert_eq!(matched.name, "Ethernet");
        assert_eq!(matched.index_v4, 4);
    }

    #[test]
    fn parses_macos_netstat_and_scutil_and_linux_systemd_dns() {
        let netstat = "\
Routing tables
Internet:
Destination        Gateway            Flags               Netif Expire
default            198.18.0.1         UGScg               utun3
default            10.0.0.1           UGScIg                en0
default            192.168.1.1        UGScg                 en5
";
        let routes = parse_macos_netstat_default_routes(netstat);
        assert!(!routes.contains_key("utun3"));
        assert!(routes["en5"] < routes["en0"]);

        let scutil = "\
resolver #1
  nameserver[0] : 198.18.0.2
  if_index : 12 (utun3)
resolver #2
  nameserver[0] : 192.168.1.1
  nameserver[1] : 223.5.5.5
  if_index : 8 (en5)
";
        let (per_if, gv4, _) = parse_macos_scutil_dns(scutil);
        assert!(!per_if.contains_key(&12));
        assert_eq!(
            per_if[&8].0,
            vec![Ipv4Addr::new(192, 168, 1, 1), Ipv4Addr::new(223, 5, 5, 5)]
        );
        assert_eq!(
            gv4,
            vec![Ipv4Addr::new(192, 168, 1, 1), Ipv4Addr::new(223, 5, 5, 5)]
        );

        let netif = "\
# This is private data. Do not parse.
LLMNR=yes
SERVERS=127.0.0.53 198.18.0.2 10.10.0.53 fe80::1 2400:3200::1#dns.alidns.com
CURRENT_DNS_SERVER=10.10.0.53
";
        let (lv4, lv6) = parse_systemd_resolved_netif_dns(netif, 7);
        assert_eq!(lv4, vec![Ipv4Addr::new(10, 10, 0, 53)]);
        assert_eq!(
            lv6,
            vec![
                (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1), 7),
                (Ipv6Addr::new(0x2400, 0x3200, 0, 0, 0, 0, 0, 1), 0),
            ]
        );
    }

    #[test]
    fn remote_v4_selector_matches_subnet_first() {
        let eth = sample_iface(
            "Ethernet",
            2,
            Some(Ipv4Addr::new(192, 168, 1, 10)),
            true,
            true,
            10,
        );
        let nas = sample_iface(
            "NAS-LAN",
            4,
            Some(Ipv4Addr::new(10, 20, 30, 1)),
            false,
            true,
            50,
        );
        let list = [eth, nas];
        assert_eq!(
            select_interface_for_remote_v4(&list, Ipv4Addr::new(10, 20, 30, 99))
                .and_then(|i| i.ipv4),
            Some(Ipv4Addr::new(10, 20, 30, 1))
        );
        assert_eq!(
            select_interface_for_remote_v4(&list, Ipv4Addr::new(8, 8, 8, 8)).and_then(|i| i.ipv4),
            Some(Ipv4Addr::new(192, 168, 1, 10))
        );
    }

    #[test]
    fn windows_live_socket_bind_smoke_test() {
        let items = enumerate_physical_interfaces();
        if let Some(iface) = select_best_interface(&items, false) {
            let sock = socket2::Socket::new(
                socket2::Domain::IPV4,
                socket2::Type::DGRAM,
                Some(socket2::Protocol::UDP),
            )
            .unwrap();
            bind_socket_to_interface(SockRef::from(&sock), iface, false)
                .expect("OS interface bind should succeed on physical IPv4 interface");
            if let Some(ip) = iface.ipv4 {
                sock.bind(&socket2::SockAddr::from(SocketAddr::new(
                    IpAddr::V4(ip),
                    0,
                )))
                .expect("binding physical IPv4 address should succeed");
            }
        }
    }
}
