//! 物理网卡直连 DNS 解析器（RFC 1035 / EDNS0 RFC 6891 / TCP 回退 RFC 7766）。
//!
//! 开启“绕过虚拟网卡”后，如果继续调用系统默认 `getaddrinfo`/`lookup_host`，
//! Clash TUN 会劫持 53 端口并返回 Fake-IP（`198.18.x.x`）；随后通过物理网卡向
//! Fake-IP 发包必然无法路由。本模块直接通过绑定到物理网卡的 Socket 发起 A/AAAA 查询：
//! - 支持双栈传输（同时利用可用的物理 IPv4 与 IPv6 链路，不会因 IPv4 53 端口不可达而跳过 IPv6 DNS）；
//! - 优先查询所选物理链路自身上游 DNS（含 Linux `systemd-resolved`、macOS `scutil --dns`、Windows 适配器 DNS），
//!   再在预算内并行回退公共 DNS（AliDNS / DNSPod / Google DNS）；
//! - 携带 EDNS0（1232 字节），并在收到截断标志 `TC=1` 时于同一物理接口改用 TCP 重试，仅缓存完整响应。

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use socket2::{Domain, Protocol, SockRef, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, UdpSocket};

use super::bypass::{self, PhysicalInterface};

const QTYPE_A: u16 = 1;
const QTYPE_AAAA: u16 = 28;
const QTYPE_OPT: u16 = 41;
const QCLASS_IN: u16 = 1;
const EDNS_UDP_PAYLOAD: u16 = 1232;

const DNS_CACHE_MIN_TTL: Duration = Duration::from_secs(15);
const DNS_CACHE_MAX_TTL: Duration = Duration::from_secs(120);
const DNS_QUERY_TIMEOUT: Duration = Duration::from_millis(2500);
/// 链路自身 DNS 优先窗口：若 250ms 内未返回，并行启动公共 DNS 兜底。
const LINK_DNS_HEAD_START: Duration = Duration::from_millis(250);

/// 公共兜底 DNS 服务器（国内优先 + 国际保底）。
const PUBLIC_DNS_V4: &[Ipv4Addr] = &[
    Ipv4Addr::new(223, 5, 5, 5),     // AliDNS
    Ipv4Addr::new(119, 29, 29, 29),  // DNSPod
    Ipv4Addr::new(8, 8, 8, 8),       // Google Public DNS
];

const PUBLIC_DNS_V6: &[Ipv6Addr] = &[
    Ipv6Addr::new(0x2400, 0x3200, 0, 0, 0, 0, 0, 1),          // AliDNS IPv6
    Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888), // Google IPv6
];

struct CacheEntry {
    expires_at: Instant,
    ips: Vec<IpAddr>,
}

static DNS_CACHE: OnceLock<Mutex<HashMap<(String, bool), CacheEntry>>> = OnceLock::new();

/// 清空绕过模式 DNS 解析缓存。
pub fn invalidate_cache() {
    if let Some(cache) = DNS_CACHE.get() {
        if let Ok(mut guard) = cache.lock() {
            guard.clear();
        }
    }
}

/// 按显式 `bypass` 策略解析 `host:port`（限定 IPv4 或 IPv6）。
pub async fn resolve_host_with_bypass(
    host: &str,
    port: u16,
    ipv6: bool,
    bypass: bool,
) -> io::Result<Vec<SocketAddr>> {
    let trimmed = host.trim().trim_matches(['[', ']']);
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return if ip.is_ipv6() == ipv6 {
            Ok(vec![SocketAddr::new(ip, port)])
        } else {
            Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "IP literal does not match requested address family",
            ))
        };
    }

    if trimmed.eq_ignore_ascii_case("localhost") {
        let ip = if ipv6 {
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        } else {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        };
        return Ok(vec![SocketAddr::new(ip, port)]);
    }

    if !bypass {
        let target = format!("{}:{}", trimmed, port);
        let addrs: Vec<SocketAddr> = tokio::net::lookup_host(target)
            .await?
            .filter(|a| a.is_ipv6() == ipv6)
            .collect();
        if addrs.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "no address for network family",
            ));
        }
        return Ok(addrs);
    }

    let ips = resolve_bypass_ips(trimmed, ipv6).await?;
    Ok(ips
        .into_iter()
        .map(|ip| SocketAddr::new(ip, port))
        .collect())
}

#[derive(Clone)]
struct DnsTarget {
    iface: PhysicalInterface,
    transport_v6: bool,
    server: SocketAddr,
}

/// 通过绑定物理网卡的 Socket 并发查询真实 DNS（支持双栈传输与 TC=1 TCP 重试）。
pub async fn resolve_bypass_ips(host: &str, want_ipv6: bool) -> io::Result<Vec<IpAddr>> {
    let key = (host.to_ascii_lowercase(), want_ipv6);
    let cache = DNS_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock() {
        if let Some(entry) = guard.get(&key) {
            if Instant::now() < entry.expires_at {
                return Ok(entry.ips.clone());
            }
        }
    }

    let (link_targets, public_targets) = build_dns_targets();
    if link_targets.is_empty() && public_targets.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "no physical interface available for bypass DNS",
        ));
    }

    let qtype = if want_ipv6 { QTYPE_AAAA } else { QTYPE_A };
    let deadline = Instant::now() + DNS_QUERY_TIMEOUT;
    let (ips, ttl) = race_tiered_dns(&link_targets, &public_targets, host, qtype, deadline).await?;
    if ips.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!("bypass DNS returned no usable records for {}", host),
        ));
    }

    let clamped_ttl = ttl.clamp(DNS_CACHE_MIN_TTL, DNS_CACHE_MAX_TTL);
    if let Ok(mut guard) = cache.lock() {
        guard.insert(
            key,
            CacheEntry {
                expires_at: Instant::now() + clamped_ttl,
                ips: ips.clone(),
            },
        );
    }
    Ok(ips)
}

/// 构建双栈 DNS 候选列表：
/// - `link_targets`：所选物理 IPv4 与 IPv6 网卡各自配置的上游 DNS（优先查询，保障内网/网关域名）
/// - `public_targets`：双栈公共 DNS 兜底（防止单一地址族 53 端口被防火墙拦截）
fn build_dns_targets() -> (Vec<DnsTarget>, Vec<DnsTarget>) {
    let mut link = Vec::new();
    let mut public = Vec::new();

    if let Some(iface_v4) = bypass::primary_physical_interface(false) {
        for &ip in iface_v4
            .dns_servers_v4
            .iter()
            .filter(|ip| bypass::is_usable_dns_ip(IpAddr::V4(**ip)))
            .take(2)
        {
            let sa = SocketAddr::new(IpAddr::V4(ip), 53);
            if !link.iter().any(|t: &DnsTarget| t.server == sa) {
                link.push(DnsTarget {
                    iface: iface_v4.clone(),
                    transport_v6: false,
                    server: sa,
                });
            }
        }
        for &pub_ip in PUBLIC_DNS_V4 {
            let sa = SocketAddr::new(IpAddr::V4(pub_ip), 53);
            if !link.iter().any(|t: &DnsTarget| t.server == sa)
                && !public.iter().any(|t: &DnsTarget| t.server == sa)
            {
                public.push(DnsTarget {
                    iface: iface_v4.clone(),
                    transport_v6: false,
                    server: sa,
                });
            }
        }
    }

    if let Some(iface_v6) = bypass::primary_physical_interface(true) {
        for &(ip, scope_id) in iface_v6
            .dns_servers_v6
            .iter()
            .filter(|(ip, _)| bypass::is_usable_dns_ip(IpAddr::V6(*ip)))
            .take(2)
        {
            let eff_scope = if bypass::is_ipv6_link_local(ip) {
                if scope_id > 0 { scope_id } else { iface_v6.index_v6 }
            } else {
                0
            };
            if bypass::is_ipv6_link_local(ip) && eff_scope == 0 {
                continue;
            }
            let sa = SocketAddr::V6(SocketAddrV6::new(ip, 53, 0, eff_scope));
            if !link.iter().any(|t: &DnsTarget| t.server == sa) {
                link.push(DnsTarget {
                    iface: iface_v6.clone(),
                    transport_v6: true,
                    server: sa,
                });
            }
        }
        for &pub_ip in PUBLIC_DNS_V6 {
            let sa = SocketAddr::new(IpAddr::V6(pub_ip), 53);
            if !link.iter().any(|t: &DnsTarget| t.server == sa)
                && !public.iter().any(|t: &DnsTarget| t.server == sa)
            {
                public.push(DnsTarget {
                    iface: iface_v6.clone(),
                    transport_v6: true,
                    server: sa,
                });
            }
        }
    }

    // 即使物理网卡没有全球单播 IPv6（仅 IPv4 出口），只要网卡存在 fe80:: 链路本地 IPv6 与 RA 下发的 fe80:: 网关 DNS，也可作为链路 DNS 参与查询。
    if let Some(iface_v4) = bypass::primary_physical_interface(false) {
        if iface_v4.index_v6 > 0 && iface_v4.link_local_ipv6.is_some() {
            for &(ip, scope_id) in iface_v4
                .dns_servers_v6
                .iter()
                .filter(|(ip, _)| bypass::is_ipv6_link_local(*ip))
                .take(2)
            {
                let eff_scope = if scope_id > 0 { scope_id } else { iface_v4.index_v6 };
                let sa = SocketAddr::V6(SocketAddrV6::new(ip, 53, 0, eff_scope));
                if !link.iter().any(|t: &DnsTarget| t.server == sa) {
                    link.push(DnsTarget {
                        iface: iface_v4.clone(),
                        transport_v6: true,
                        server: sa,
                    });
                }
            }
        }
    }

    (link, public)
}

async fn race_tiered_dns(
    link_targets: &[DnsTarget],
    public_targets: &[DnsTarget],
    host: &str,
    qtype: u16,
    deadline: Instant,
) -> io::Result<(Vec<IpAddr>, Duration)> {
    let mut set = tokio::task::JoinSet::new();
    let spawn_batch = |set: &mut tokio::task::JoinSet<io::Result<(Vec<IpAddr>, Duration)>>,
                       targets: &[DnsTarget]| {
        for target in targets {
            let target = target.clone();
            let host = host.to_string();
            set.spawn(async move { query_dns_over_interface(&target, &host, qtype, deadline).await });
        }
    };

    let mut public_launched = false;
    if !link_targets.is_empty() {
        spawn_batch(&mut set, link_targets);
    } else {
        spawn_batch(&mut set, public_targets);
        public_launched = true;
    }

    let head_start_deadline = Instant::now() + LINK_DNS_HEAD_START;
    let mut last_err = io::Error::new(io::ErrorKind::TimedOut, "all bypass DNS queries failed");

    loop {
        if set.is_empty() {
            if !public_launched && !public_targets.is_empty() && Instant::now() < deadline {
                spawn_batch(&mut set, public_targets);
                public_launched = true;
                continue;
            }
            return Err(last_err);
        }

        if !public_launched && !public_targets.is_empty() {
            let wait = head_start_deadline.saturating_duration_since(Instant::now());
            match tokio::time::timeout(wait, set.join_next()).await {
                Ok(Some(joined)) => match joined {
                    Ok(Ok((ips, ttl))) if !ips.is_empty() => {
                        set.abort_all();
                        return Ok((ips, ttl));
                    }
                    Ok(Ok(_)) => {
                        last_err = io::Error::new(
                            io::ErrorKind::AddrNotAvailable,
                            "no matching DNS record",
                        );
                    }
                    Ok(Err(err)) => last_err = err,
                    Err(_) => {}
                },
                Ok(None) => {
                    spawn_batch(&mut set, public_targets);
                    public_launched = true;
                }
                Err(_) => {
                    // 链路 DNS 在优先窗口内尚未返回，并行启动公共 DNS 兜底（保留链路任务继续竞争）
                    spawn_batch(&mut set, public_targets);
                    public_launched = true;
                }
            }
        } else {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                set.abort_all();
                return Err(last_err);
            }
            match tokio::time::timeout(rem, set.join_next()).await {
                Ok(Some(joined)) => match joined {
                    Ok(Ok((ips, ttl))) if !ips.is_empty() => {
                        set.abort_all();
                        return Ok((ips, ttl));
                    }
                    Ok(Ok(_)) => {
                        last_err = io::Error::new(
                            io::ErrorKind::AddrNotAvailable,
                            "no matching DNS record",
                        );
                    }
                    Ok(Err(err)) => last_err = err,
                    Err(_) => {}
                },
                Ok(None) => return Err(last_err),
                Err(_) => {
                    set.abort_all();
                    return Err(last_err);
                }
            }
        }
    }
}

fn local_bind_for_dns_target(target: &DnsTarget) -> SocketAddr {
    if target.transport_v6 {
        let target_is_ll = match target.server {
            SocketAddr::V6(v6) => bypass::is_ipv6_link_local(*v6.ip()),
            _ => false,
        };
        if target_is_ll {
            let ll_ip = target.iface.link_local_ipv6.unwrap_or(Ipv6Addr::UNSPECIFIED);
            let scope = if ll_ip.is_unspecified() {
                0
            } else {
                target.iface.index_v6
            };
            SocketAddr::V6(SocketAddrV6::new(ll_ip, 0, 0, scope))
        } else {
            SocketAddr::V6(SocketAddrV6::new(
                target.iface.ipv6.unwrap_or(Ipv6Addr::UNSPECIFIED),
                0,
                0,
                0,
            ))
        }
    } else {
        SocketAddr::new(IpAddr::V4(target.iface.ipv4.unwrap_or(Ipv4Addr::UNSPECIFIED)), 0)
    }
}

async fn query_dns_over_interface(
    target: &DnsTarget,
    host: &str,
    qtype: u16,
    deadline: Instant,
) -> io::Result<(Vec<IpAddr>, Duration)> {
    let domain = if target.transport_v6 {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    bypass::bind_socket_to_interface(SockRef::from(&sock), &target.iface, target.transport_v6)?;
    let local_bind = local_bind_for_dns_target(target);
    if target.transport_v6 {
        sock.set_only_v6(true)?;
    }
    sock.bind(&socket2::SockAddr::from(local_bind))?;
    sock.set_nonblocking(true)?;
    let std_sock: std::net::UdpSocket = sock.into();
    let udp = UdpSocket::from_std(std_sock)?;

    match query_dns_udp_on_socket(&udp, target.server, host, qtype, deadline).await? {
        UdpQueryOutcome::Complete(ips, ttl) => Ok((ips, ttl)),
        UdpQueryOutcome::Truncated(use_edns) => {
            // RFC 7766: 收到 TC=1 截断响应，在同一物理接口和剩余预算内改用 TCP 重试。
            query_dns_tcp_over_interface(target, host, qtype, use_edns, deadline).await
        }
    }
}

async fn query_dns_tcp_over_interface(
    target: &DnsTarget,
    host: &str,
    qtype: u16,
    use_edns: bool,
    deadline: Instant,
) -> io::Result<(Vec<IpAddr>, Duration)> {
    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "DNS TCP fallback budget exhausted",
        ));
    }
    let tcp_sock = if target.transport_v6 {
        TcpSocket::new_v6()?
    } else {
        TcpSocket::new_v4()?
    };
    bypass::bind_socket_to_interface(
        SockRef::from(&tcp_sock),
        &target.iface,
        target.transport_v6,
    )?;
    tcp_sock.bind(local_bind_for_dns_target(target))?;
    let mut stream = tokio::time::timeout(rem, tcp_sock.connect(target.server))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS TCP connect timed out"))??;
    query_dns_tcp_on_stream(&mut stream, host, qtype, use_edns, deadline).await
}

#[derive(Debug, PartialEq, Eq)]
enum UdpQueryOutcome {
    Complete(Vec<IpAddr>, Duration),
    Truncated(bool),
}

/// 在给定 UDP Socket 上执行一次 RFC 1035/EDNS0 查询（支持 EDNS0 FORMERR 降级与超时重传）。
async fn query_dns_udp_on_socket(
    udp: &UdpSocket,
    server: SocketAddr,
    host: &str,
    qtype: u16,
    deadline: Instant,
) -> io::Result<UdpQueryOutcome> {
    let mut use_edns = true;
    let mut txid: u16 = rand::random();
    let mut packet = encode_dns_query(txid, host, qtype, use_edns)?;

    udp.send_to(&packet, server).await?;
    let mut resent = false;
    let mut retry_at = Instant::now() + Duration::from_millis(600);
    let mut buf = [0u8; 2048];

    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("DNS query to {} timed out", server),
            ));
        }
        let step_wait = if !resent && now < retry_at {
            (retry_at - now).min(deadline - now)
        } else {
            deadline - now
        };

        match tokio::time::timeout(step_wait, udp.recv_from(&mut buf)).await {
            Ok(Ok((len, src))) => {
                if src.ip() != server.ip() {
                    continue;
                }
                match parse_dns_response(&buf[..len], txid, qtype) {
                    DnsParseResult::Ignore => continue,
                    DnsParseResult::FormErr if use_edns => {
                        // RFC 6891 §7: 旧 DNS 不支持 EDNS0 返回 FORMERR，立即在同一预算内退回不带 OPT 的标准查询。
                        use_edns = false;
                        txid = rand::random();
                        packet = encode_dns_query(txid, host, qtype, false)?;
                        resent = false;
                        retry_at = Instant::now() + Duration::from_millis(500);
                        udp.send_to(&packet, server).await?;
                    }
                    DnsParseResult::FormErr => {
                        return Ok(UdpQueryOutcome::Complete(Vec::new(), Duration::ZERO));
                    }
                    DnsParseResult::Truncated => return Ok(UdpQueryOutcome::Truncated(use_edns)),
                    DnsParseResult::Complete(ips, ttl) => {
                        return Ok(UdpQueryOutcome::Complete(
                            ips,
                            Duration::from_secs(u64::from(ttl)),
                        ));
                    }
                }
            }
            Ok(Err(err)) => return Err(err),
            Err(_) => {
                if !resent && Instant::now() < deadline {
                    resent = true;
                    let _ = udp.send_to(&packet, server).await;
                }
            }
        }
    }
}

/// 在给定 TCP 流上执行 RFC 7766 DNS over TCP 查询。
async fn query_dns_tcp_on_stream(
    stream: &mut tokio::net::TcpStream,
    host: &str,
    qtype: u16,
    use_edns: bool,
    deadline: Instant,
) -> io::Result<(Vec<IpAddr>, Duration)> {
    let txid: u16 = rand::random();
    let payload = encode_dns_query(txid, host, qtype, use_edns)?;
    let len_prefix = u16::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "DNS query too large"))?;
    let mut framed = Vec::with_capacity(2 + payload.len());
    framed.extend_from_slice(&len_prefix.to_be_bytes());
    framed.extend_from_slice(&payload);

    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        return Err(io::Error::new(io::ErrorKind::TimedOut, "DNS TCP timed out"));
    }

    tokio::time::timeout(rem, async {
        stream.write_all(&framed).await?;
        let mut hdr = [0u8; 2];
        stream.read_exact(&mut hdr).await?;
        let resp_len = u16::from_be_bytes(hdr) as usize;
        if resp_len < 12 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "DNS TCP response too short",
            ));
        }
        let mut resp = vec![0u8; resp_len];
        stream.read_exact(&mut resp).await?;
        match parse_dns_response(&resp, txid, qtype) {
            DnsParseResult::Complete(ips, ttl) => Ok((ips, Duration::from_secs(u64::from(ttl)))),
            DnsParseResult::FormErr => Ok((Vec::new(), Duration::ZERO)),
            DnsParseResult::Truncated => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "DNS TCP response unexpectedly truncated",
            )),
            DnsParseResult::Ignore => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid DNS TCP response",
            )),
        }
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS TCP exchange timed out"))?
}

/// 编码标准 RFC 1035 DNS 查询报文（`use_edns=true` 时附带 EDNS0 OPT 1232 字节载荷）。
pub(crate) fn encode_dns_query(
    txid: u16,
    host: &str,
    qtype: u16,
    use_edns: bool,
) -> io::Result<Vec<u8>> {
    let host = host.trim_end_matches('.');
    if host.is_empty() || host.len() > 253 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid DNS host name",
        ));
    }

    let arcount: u16 = if use_edns { 1 } else { 0 };
    let mut out = Vec::with_capacity(12 + host.len() + 6 + if use_edns { 11 } else { 0 });
    out.extend_from_slice(&txid.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // Standard query, Recursion Desired
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    out.extend_from_slice(&arcount.to_be_bytes());

    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid DNS label length",
            ));
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0); // Root label
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&QCLASS_IN.to_be_bytes());

    if use_edns {
        // EDNS0 OPT RR (RFC 6891): NAME=0, TYPE=41, CLASS=UDP payload size, TTL=0, RDLEN=0
        out.push(0);
        out.extend_from_slice(&QTYPE_OPT.to_be_bytes());
        out.extend_from_slice(&EDNS_UDP_PAYLOAD.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
    }
    Ok(out)
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum DnsParseResult {
    /// 交易号不匹配或报文损坏，应忽略。
    Ignore,
    /// `RCODE=1 (FORMERR)`，若前一次查询带 EDNS0，应降级为不带 OPT 的标准查询重试。
    FormErr,
    /// 报文设置了 `TC=1`（截断），需改用 TCP 重试且绝不缓存。
    Truncated,
    /// 完整响应（`ips` 为空表示 NXDOMAIN 或该地址族无记录）。
    Complete(Vec<IpAddr>, u32),
}

/// 解析 RFC 1035 DNS 响应报文，检查 `TC` 截断位、`FORMERR` 并过滤 Fake-IP。
pub(crate) fn parse_dns_response(
    pkt: &[u8],
    expected_txid: u16,
    want_qtype: u16,
) -> DnsParseResult {
    if pkt.len() < 12 {
        return DnsParseResult::Ignore;
    }
    let txid = u16::from_be_bytes([pkt[0], pkt[1]]);
    if txid != expected_txid {
        return DnsParseResult::Ignore;
    }
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    if (flags & 0x8000) == 0 {
        return DnsParseResult::Ignore;
    }
    if (flags & 0x0200) != 0 {
        return DnsParseResult::Truncated;
    }
    let rcode = flags & 0x000F;
    if rcode == 1 {
        return DnsParseResult::FormErr;
    }
    if rcode != 0 {
        return DnsParseResult::Complete(Vec::new(), 0);
    }

    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;

    let mut offset = 12usize;
    for _ in 0..qdcount {
        let Some(next) = skip_dns_name(pkt, offset) else {
            return DnsParseResult::Ignore;
        };
        offset = next;
        if offset + 4 > pkt.len() {
            return DnsParseResult::Ignore;
        }
        offset += 4;
    }

    let mut ips = Vec::new();
    let mut min_ttl = u32::MAX;
    for _ in 0..ancount {
        let Some(next) = skip_dns_name(pkt, offset) else {
            return DnsParseResult::Ignore;
        };
        offset = next;
        if offset + 10 > pkt.len() {
            return DnsParseResult::Ignore;
        }
        let rtype = u16::from_be_bytes([pkt[offset], pkt[offset + 1]]);
        let rclass = u16::from_be_bytes([pkt[offset + 2], pkt[offset + 3]]);
        let ttl = u32::from_be_bytes([
            pkt[offset + 4],
            pkt[offset + 5],
            pkt[offset + 6],
            pkt[offset + 7],
        ]);
        let rdlength = u16::from_be_bytes([pkt[offset + 8], pkt[offset + 9]]) as usize;
        offset += 10;
        if offset + rdlength > pkt.len() {
            return DnsParseResult::Ignore;
        }
        let rdata = &pkt[offset..offset + rdlength];
        offset += rdlength;

        if rclass != QCLASS_IN || rtype != want_qtype {
            continue;
        }
        match (rtype, rdata.len()) {
            (QTYPE_A, 4) => {
                let ip = Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]);
                if !bypass::is_fake_ip_v4(ip) && !ip.is_loopback() && !ip.is_unspecified() {
                    let addr = IpAddr::V4(ip);
                    if !ips.contains(&addr) {
                        ips.push(addr);
                    }
                    min_ttl = min_ttl.min(ttl);
                }
            }
            (QTYPE_AAAA, 16) => {
                let Ok(bytes): Result<[u8; 16], _> = rdata.try_into() else {
                    return DnsParseResult::Ignore;
                };
                let ip = Ipv6Addr::from(bytes);
                if !ip.is_loopback() && !ip.is_unspecified() {
                    let addr = IpAddr::V6(ip);
                    if !ips.contains(&addr) {
                        ips.push(addr);
                    }
                    min_ttl = min_ttl.min(ttl);
                }
            }
            _ => {}
        }
    }

    let ttl = if min_ttl == u32::MAX { 30 } else { min_ttl };
    DnsParseResult::Complete(ips, ttl)
}

fn skip_dns_name(pkt: &[u8], mut offset: usize) -> Option<usize> {
    let mut jumped = 0usize;
    loop {
        if offset >= pkt.len() || jumped > 64 {
            return None;
        }
        let len = pkt[offset];
        if len == 0 {
            return Some(offset + 1);
        }
        if (len & 0xC0) == 0xC0 {
            if offset + 2 > pkt.len() {
                return None;
            }
            return Some(offset + 2);
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        offset += 1 + (len as usize);
        jumped += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_mock_response(
        txid: u16,
        qname: &str,
        qtype: u16,
        truncated: bool,
        rcode: u8,
        answers: &[(u16, u32, Vec<u8>)],
    ) -> Vec<u8> {
        let mut resp = encode_dns_query(txid, qname, qtype, false).unwrap();
        resp[2] = if truncated { 0x83 } else { 0x81 }; // QR=1, (TC=1), RD=1
        resp[3] = 0x80 | (rcode & 0x0F); // RA=1 + rcode
        let ancount = answers.len() as u16;
        resp[6..8].copy_from_slice(&ancount.to_be_bytes());
        for (rtype, ttl, rdata) in answers {
            resp.extend_from_slice(&0xC00Cu16.to_be_bytes());
            resp.extend_from_slice(&rtype.to_be_bytes());
            resp.extend_from_slice(&QCLASS_IN.to_be_bytes());
            resp.extend_from_slice(&ttl.to_be_bytes());
            resp.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            resp.extend_from_slice(rdata);
        }
        resp
    }

    #[test]
    fn encodes_edns_parses_a_aaaa_filters_fake_ip_and_detects_tc() {
        let query = encode_dns_query(0x1111, "stun.gonc.cc", QTYPE_A, true).unwrap();
        assert_eq!(u16::from_be_bytes([query[10], query[11]]), 1); // ARCOUNT = 1 (EDNS0)
        let plain = encode_dns_query(0x1111, "stun.gonc.cc", QTYPE_A, false).unwrap();
        assert_eq!(u16::from_be_bytes([plain[10], plain[11]]), 0); // ARCOUNT = 0

        let fake = vec![198, 18, 0, 42];
        let real = vec![119, 29, 29, 29];
        let cname = vec![1, b'a', 0];
        let resp = build_mock_response(
            0x1234,
            "stun.gonc.cc",
            QTYPE_A,
            false,
            0,
            &[(5, 60, cname), (QTYPE_A, 120, fake), (QTYPE_A, 45, real.clone())],
        );
        assert_eq!(
            parse_dns_response(&resp, 0x1234, QTYPE_A),
            DnsParseResult::Complete(vec![IpAddr::V4(Ipv4Addr::new(119, 29, 29, 29))], 45)
        );
        assert_eq!(
            parse_dns_response(&resp, 0x9999, QTYPE_A),
            DnsParseResult::Ignore
        );

        let truncated = build_mock_response(
            0x1234,
            "stun.gonc.cc",
            QTYPE_A,
            true,
            0,
            &[(QTYPE_A, 45, real)],
        );
        assert_eq!(
            parse_dns_response(&truncated, 0x1234, QTYPE_A),
            DnsParseResult::Truncated
        );

        let v6 = Ipv6Addr::new(0x2400, 0x3200, 0, 0, 0, 0, 0, 1);
        let resp6 = build_mock_response(
            0x5678,
            "stun.gonc.cc",
            QTYPE_AAAA,
            false,
            0,
            &[(QTYPE_AAAA, 90, v6.octets().to_vec())],
        );
        assert_eq!(
            parse_dns_response(&resp6, 0x5678, QTYPE_AAAA),
            DnsParseResult::Complete(vec![IpAddr::V6(v6)], 90)
        );
    }

    #[tokio::test]
    async fn edns_formerr_retries_plain_rfc1035_query() {
        let udp_server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_addr = udp_server.local_addr().unwrap();

        let task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            // 首次收到带 EDNS0（ARCOUNT=1）的查询，模拟旧路由器返回 FORMERR (RCODE=1)
            let (len, peer) = udp_server.recv_from(&mut buf).await.unwrap();
            assert!(len >= 12);
            let txid1 = u16::from_be_bytes([buf[0], buf[1]]);
            assert_eq!(u16::from_be_bytes([buf[10], buf[11]]), 1);
            let formerr = build_mock_response(txid1, "legacy.example.com", QTYPE_A, false, 1, &[]);
            udp_server.send_to(&formerr, peer).await.unwrap();

            // 第二次收到不带 OPT（ARCOUNT=0）的标准查询，返回正常 A 记录
            let (len2, peer2) = udp_server.recv_from(&mut buf).await.unwrap();
            assert!(len2 >= 12);
            let txid2 = u16::from_be_bytes([buf[0], buf[1]]);
            assert_eq!(u16::from_be_bytes([buf[10], buf[11]]), 0);
            let ok = build_mock_response(
                txid2,
                "legacy.example.com",
                QTYPE_A,
                false,
                0,
                &[(QTYPE_A, 60, vec![203, 0, 113, 55])],
            );
            udp_server.send_to(&ok, peer2).await.unwrap();
        });

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let outcome = query_dns_udp_on_socket(
            &client,
            udp_addr,
            "legacy.example.com",
            QTYPE_A,
            deadline,
        )
        .await
        .unwrap();
        assert_eq!(
            outcome,
            UdpQueryOutcome::Complete(
                vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55))],
                Duration::from_secs(60)
            )
        );
        task.await.unwrap();
    }

    #[tokio::test]
    async fn udp_truncated_response_falls_back_to_tcp() {
        let udp_server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_addr = udp_server.local_addr().unwrap();
        let tcp_server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_addr = tcp_server.local_addr().unwrap();

        let udp_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (len, peer) = udp_server.recv_from(&mut buf).await.unwrap();
            assert!(len >= 12);
            let txid = u16::from_be_bytes([buf[0], buf[1]]);
            let resp = build_mock_response(txid, "big.example.com", QTYPE_A, true, 0, &[]);
            udp_server.send_to(&resp, peer).await.unwrap();
        });

        let tcp_task = tokio::spawn(async move {
            let (mut stream, _) = tcp_server.accept().await.unwrap();
            let mut len_buf = [0u8; 2];
            stream.read_exact(&mut len_buf).await.unwrap();
            let qlen = u16::from_be_bytes(len_buf) as usize;
            let mut qbuf = vec![0u8; qlen];
            stream.read_exact(&mut qbuf).await.unwrap();
            let txid = u16::from_be_bytes([qbuf[0], qbuf[1]]);
            let resp = build_mock_response(
                txid,
                "big.example.com",
                QTYPE_A,
                false,
                0,
                &[(QTYPE_A, 60, vec![203, 0, 113, 9])],
            );
            let rlen = (resp.len() as u16).to_be_bytes();
            stream.write_all(&rlen).await.unwrap();
            stream.write_all(&resp).await.unwrap();
        });

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let udp_outcome = query_dns_udp_on_socket(
            &client,
            udp_addr,
            "big.example.com",
            QTYPE_A,
            deadline,
        )
        .await
        .unwrap();
        assert_eq!(udp_outcome, UdpQueryOutcome::Truncated(true));

        let mut tcp_client = tokio::net::TcpStream::connect(tcp_addr).await.unwrap();
        let (ips, ttl) =
            query_dns_tcp_on_stream(&mut tcp_client, "big.example.com", QTYPE_A, true, deadline)
                .await
                .unwrap();
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9))]);
        assert_eq!(ttl, Duration::from_secs(60));

        udp_task.await.unwrap();
        tcp_task.await.unwrap();
    }
}
