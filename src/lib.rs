//! p2premote-punch-rs: Rust rewrite of the p2premote-punch punchffi C ABI.
//!
//! The ABI is JSON-string-in / JSON-string-out: every exported function takes
//! a NUL-terminated C string and returns a malloc'd C string that the caller
//! releases with [`FreeCString`]. See punchffi/main.go in the Go project for
//! the contract this mirrors.

pub mod easyp2p;
mod handles;
mod platform;
mod runtime;
mod subnet_router;
pub mod types;

#[cfg(feature = "ffi")]
use std::ffi::{CStr, CString};
#[cfg(feature = "ffi")]
use std::os::raw::c_char;
use std::os::raw::c_int;

#[cfg(feature = "ffi")]
use types::*;

/// Public request/result types for native Rust integrations.
pub use types::{
    ExchangeInput, ExchangeResult, GetSubnetRouterStatusInput, StartSubnetRouterInput,
    StopSubnetRouterInput, StopTunnelInput, SubnetRouterResult, UdpTunnelInput, UdpTunnelResult,
};

#[cfg(feature = "ffi")]
const NULL_INPUT: &str =
    r#"{"ok":false,"error_code":"native.input.invalid_argument","message":"input is null"}"#;

#[cfg(feature = "ffi")]
fn alloc_cstring(s: String) -> *mut c_char {
    CString::new(s)
        .unwrap_or_else(|_| {
            CString::new(r#"{"ok":false,"error_code":"native.encode.failed","message":"result contains NUL byte"}"#).unwrap()
        })
        .into_raw()
}

#[cfg(feature = "ffi")]
unsafe fn input_to_string(input: *const c_char) -> Option<String> {
    if input.is_null() {
        return None;
    }
    let bytes = CStr::from_ptr(input).to_bytes();
    Some(String::from_utf8_lossy(bytes).into_owned())
}

#[cfg(feature = "ffi")]
fn json_err(prefix: &str, err: serde_json::Error) -> String {
    format!("{}: {}", prefix, err)
}

// ============ UDP tunnel ============

#[cfg(feature = "ffi")]
fn handle_start_udp_tunnel_json(input: &str) -> String {
    let req: UdpTunnelInput = match serde_json::from_str(input) {
        Ok(req) => req,
        Err(err) => {
            let result = UdpTunnelResult {
                ok: false,
                error: json_err("invalid input json", err),
                error_code: error::ErrorCode::NativeInputInvalidArgument
                    .as_str()
                    .to_owned(),
                ..Default::default()
            };
            return encode_tunnel_result(&result);
        }
    };
    // Go: ctx deadline = timeout + 10s. The `timeout_secs <= 0` default is
    // owned by start_udp_tunnel; this deadline only adds the +10s margin and
    // must never undercut that floor (max()), so every path keeps the same
    // effective scope (min(deadline, effective timeout)).
    let deadline = std::time::Duration::from_secs(
        req.timeout_secs
            .max(easyp2p::udp_tunnel::DEFAULT_TUNNEL_TIMEOUT_SECS) as u64
            + 10,
    );

    match runtime::block_on(easyp2p::udp_tunnel::start_udp_tunnel(req, deadline)) {
        Ok(tunnel) => {
            let mut result = tunnel.result;
            let stop = tunnel.stop;
            let handle_id = handles::register_udp_tunnel(result.clone(), stop);
            result.handle_id = handle_id;
            encode_tunnel_result(&result)
        }
        Err(err) => match err.tunnel_result {
            Some(result) => encode_tunnel_result(&result),
            None => encode_tunnel_result(&UdpTunnelResult {
                ok: false,
                error: err.to_string(),
                error_code: err.code().as_str().to_owned(),
                ..Default::default()
            }),
        },
    }
}

#[cfg(feature = "ffi")]
fn encode_tunnel_result(result: &UdpTunnelResult) -> String {
    match serde_json::to_string(result) {
        Ok(s) => s,
        Err(_) => r#"{"ok":false,"error_code":"native.encode.failed","message":"failed to encode tunnel result"}"#.to_string(),
    }
}

#[cfg(feature = "ffi")]
fn encode_stop_tunnel_result(ok: bool, error: &str) -> String {
    let result = StopTunnelResult {
        ok,
        error: error.to_string(),
    };
    match serde_json::to_string(&result) {
        Ok(s) => s,
        Err(_) => r#"{"ok":false,"error":"failed to encode stop tunnel result"}"#.to_string(),
    }
}

#[cfg(feature = "ffi")]
fn handle_stop_udp_tunnel_json(input: &str) -> String {
    let req: StopTunnelInput = match serde_json::from_str(input) {
        Ok(req) => req,
        Err(err) => return encode_stop_tunnel_result(false, &json_err("invalid input json", err)),
    };
    if req.handle_id.is_empty() {
        return encode_stop_tunnel_result(false, "handle_id is required");
    }
    handles::stop_udp_tunnel(&req.handle_id);
    encode_stop_tunnel_result(true, "")
}

// ============ subnet router ============

#[cfg(feature = "ffi")]
fn encode_subnet_router_result(result: &SubnetRouterResult) -> String {
    match serde_json::to_string(result) {
        Ok(s) => s,
        Err(_) => r#"{"ok":false,"error":"failed to encode subnet router result"}"#.to_string(),
    }
}

#[cfg(feature = "ffi")]
fn handle_start_subnet_router_json(input: &str) -> String {
    let req: StartSubnetRouterInput = match serde_json::from_str(input) {
        Ok(req) => req,
        Err(err) => {
            return encode_subnet_router_result(&SubnetRouterResult {
                ok: false,
                error: json_err("invalid input json", err),
                ..Default::default()
            })
        }
    };
    if req.session_id <= 0 {
        return encode_subnet_router_result(&SubnetRouterResult {
            ok: false,
            error: "session_id must be positive".into(),
            ..Default::default()
        });
    }
    if req.peer_device_id <= 0 {
        return encode_subnet_router_result(&SubnetRouterResult {
            ok: false,
            error: "peer_device_id must be positive".into(),
            ..Default::default()
        });
    }
    if req.exposed_lan_cidrs.is_empty() {
        return encode_subnet_router_result(&SubnetRouterResult {
            ok: false,
            error: "exposed_lan_cidrs is required".into(),
            ..Default::default()
        });
    }
    if req.listen_port <= 0 || req.listen_port > 65535 {
        return encode_subnet_router_result(&SubnetRouterResult {
            ok: false,
            error: "listen_port must be 1..65535".into(),
            ..Default::default()
        });
    }
    if !req.snat {
        return encode_subnet_router_result(&SubnetRouterResult {
            ok: false,
            error: "snat=false is not supported".into(),
            ..Default::default()
        });
    }
    if req.listen_ip != "127.0.0.1" {
        return encode_subnet_router_result(&SubnetRouterResult {
            ok: false,
            error: "listen_ip must be 127.0.0.1".into(),
            ..Default::default()
        });
    }
    if !req.allow_tcp || !req.allow_udp || !req.allow_icmp_echo {
        return encode_subnet_router_result(&SubnetRouterResult {
            ok: false,
            error: "TCP, UDP, and ICMP echo must all be enabled".into(),
            ..Default::default()
        });
    }
    encode_subnet_router_result(&subnet_router::start_subnet_router(req))
}

#[cfg(feature = "ffi")]
fn handle_stop_subnet_router_json(input: &str) -> String {
    let req: StopSubnetRouterInput = match serde_json::from_str(input) {
        Ok(req) => req,
        Err(err) => {
            return encode_subnet_router_result(&SubnetRouterResult {
                ok: false,
                error: json_err("invalid input json", err),
                ..Default::default()
            })
        }
    };
    if req.handle_id.is_empty() {
        return encode_subnet_router_result(&SubnetRouterResult {
            ok: false,
            error: "handle_id is required".into(),
            ..Default::default()
        });
    }
    encode_subnet_router_result(&subnet_router::stop_subnet_router(&req.handle_id))
}

#[cfg(feature = "ffi")]
fn handle_get_subnet_router_status_json(input: &str) -> String {
    let req: GetSubnetRouterStatusInput = match serde_json::from_str(input) {
        Ok(req) => req,
        Err(err) => {
            return encode_subnet_router_result(&SubnetRouterResult {
                ok: false,
                error: json_err("invalid input json", err),
                ..Default::default()
            })
        }
    };
    if req.handle_id.is_empty() {
        return encode_subnet_router_result(&SubnetRouterResult {
            ok: false,
            error: "handle_id is required".into(),
            ..Default::default()
        });
    }
    encode_subnet_router_result(&subnet_router::get_subnet_router_status(&req.handle_id))
}

// ============ userspace WireGuard peers ============

#[cfg(feature = "ffi")]
fn encode_json(value: &impl serde::Serialize) -> String {
    match serde_json::to_string(value) {
        Ok(s) => s,
        Err(_) => r#"{"ok":false,"error":"failed to encode result"}"#.to_string(),
    }
}

#[cfg(feature = "ffi")]
fn handle_start_windows_wg_peer_json(input: &str) -> String {
    let req: StartWindowsWgPeerInput = match serde_json::from_str(input) {
        Ok(req) => req,
        Err(err) => {
            return encode_json(&WindowsWgPeerResult {
                ok: false,
                error: json_err("invalid input json", err),
                ..Default::default()
            })
        }
    };
    if req.session_id <= 0 || req.peer_device_id <= 0 {
        return encode_json(&WindowsWgPeerResult {
            ok: false,
            error: "session_id and peer_device_id must be positive".into(),
            ..Default::default()
        });
    }
    encode_json(&platform::start_userspace_wg_peer())
}

#[cfg(feature = "ffi")]
fn handle_windows_wg_peer_json(input: &str, action: fn() -> WindowsWgPeerResult) -> String {
    let req: WindowsWgPeerHandleInput = match serde_json::from_str(input) {
        Ok(req) => req,
        Err(err) => {
            return encode_json(&WindowsWgPeerResult {
                ok: false,
                error: json_err("invalid input json", err),
                ..Default::default()
            })
        }
    };
    if req.handle_id.is_empty() {
        return encode_json(&WindowsWgPeerResult {
            ok: false,
            error: "handle_id is required".into(),
            ..Default::default()
        });
    }
    encode_json(&action())
}

#[cfg(feature = "ffi")]
fn handle_windows_wg_peer_allowed_json(input: &str) -> String {
    let req: WindowsWgPeerAllowedInput = match serde_json::from_str(input) {
        Ok(req) => req,
        Err(err) => {
            return encode_json(&WindowsWgPeerResult {
                ok: false,
                error: json_err("invalid input json", err),
                ..Default::default()
            })
        }
    };
    if req.handle_id.is_empty() {
        return encode_json(&WindowsWgPeerResult {
            ok: false,
            error: "handle_id is required".into(),
            ..Default::default()
        });
    }
    encode_json(&platform::set_userspace_wg_peer_allowed())
}

// ============ wgvpn key/IP exchange ============
//
// exmode (aligned with easyp2p EXMODE_*):
//   0 = mutual   active side: broadcast sendData + receive peer
//   1 = waitOnly passive side step 1: only receive, no broadcast
//   2 = reply    passive side step 2: broadcast sendData + receive confirmation

const WGVPN_EXCHANGE_TOPIC_SALT: &str = "wgvpn-kx/";

#[cfg(feature = "ffi")]
fn handle_exchange_json(input: &str) -> String {
    let req: ExchangeInput = match serde_json::from_str(input) {
        Ok(req) => req,
        Err(err) => {
            return encode_exchange_result(&ExchangeResult {
                ok: false,
                error: json_err("invalid input json", err),
                error_code: error::ErrorCode::NativeInputInvalidArgument
                    .as_str()
                    .to_owned(),
                ..Default::default()
            })
        }
    };
    if req.token.is_empty() {
        return encode_exchange_result(&ExchangeResult {
            ok: false,
            error: "token is required".into(),
            ..Default::default()
        });
    }
    if !req.role_hint.is_empty() && req.role_hint != "active" && req.role_hint != "passive" {
        return encode_exchange_result(&ExchangeResult {
            ok: false,
            error: format!("unsupported role_hint: {}", req.role_hint),
            ..Default::default()
        });
    }
    let timeout_secs = if req.timeout_secs <= 0 {
        60
    } else {
        req.timeout_secs
    };
    let deadline = std::time::Duration::from_secs(timeout_secs as u64 + 10);
    let timeout = std::time::Duration::from_secs(timeout_secs as u64);

    let result = match runtime::block_on(easyp2p::exchange::mqtt_exchange_payload(
        req.exmode,
        &req.send_data,
        &req.token,
        WGVPN_EXCHANGE_TOPIC_SALT,
        timeout,
        deadline,
    )) {
        Ok(recv) => ExchangeResult {
            ok: true,
            recv_data: recv,
            error: String::new(),
            error_code: String::new(),
        },
        Err(err) => ExchangeResult {
            ok: false,
            error_code: err.code().as_str().to_owned(),
            error: err.to_string(),
            recv_data: String::new(),
        },
    };
    encode_exchange_result(&result)
}

/// Blocking, allocation-owned Rust entry points for native Rust consumers.
///
/// These wrappers intentionally use the existing JSON contract while the
/// desktop client migrates away from the Go DLL. They are separate from the
/// exported C ABI and can be replaced by strongly typed APIs in the complete
/// gonc parity milestone.
pub mod error;
pub mod progress;
#[rustfmt::skip]
pub mod error_codes;

pub mod api {
    use std::time::Duration;

    use super::{easyp2p, handles, types};

    pub fn udp_tunnel_diagnostics(
        handle_id: &str,
    ) -> Option<easyp2p::udp_tunnel::ForwardDiagnostics> {
        handles::udp_tunnel_diagnostics(handle_id)
    }

    pub async fn start_udp_tunnel_with_signal(
        request: types::UdpTunnelInput,
        budget: Duration,
        call: std::sync::Arc<easyp2p::signal::SignalCall>,
    ) -> Result<types::UdpTunnelResult, easyp2p::udp_tunnel::StartError> {
        super::progress::report_port_collision(false);
        let tunnel =
            easyp2p::udp_tunnel::start_udp_tunnel_with_signal(request, budget, Some(call)).await;
        super::progress::report_port_collision(false);
        let tunnel = tunnel?;
        let mut result = tunnel.result;
        let stop = tunnel.stop;
        result.handle_id = handles::register_udp_tunnel(result.clone(), stop);
        Ok(result)
    }

    pub async fn exchange_with_signal(
        request: types::ExchangeInput,
        timeout: Duration,
        call: std::sync::Arc<easyp2p::signal::SignalCall>,
    ) -> Result<types::ExchangeResult, easyp2p::P2pError> {
        let recv_data = easyp2p::exchange::exchange_with_signal(
            request.exmode,
            &request.send_data,
            &request.token,
            timeout,
            call,
        )
        .await?;
        Ok(types::ExchangeResult {
            ok: true,
            recv_data,
            error: String::new(),
            error_code: String::new(),
        })
    }

    /// Start a UDP4 tunnel without crossing the C ABI or creating a nested
    /// runtime. The returned result contains the registered handle ID.
    pub async fn start_udp_tunnel(
        request: types::UdpTunnelInput,
        budget: Duration,
    ) -> Result<types::UdpTunnelResult, easyp2p::udp_tunnel::StartError> {
        super::progress::report_port_collision(false);
        let tunnel = easyp2p::udp_tunnel::start_udp_tunnel(request, budget).await;
        super::progress::report_port_collision(false);
        let tunnel = tunnel?;
        let mut result = tunnel.result;
        let stop = tunnel.stop;
        result.handle_id = handles::register_udp_tunnel(result.clone(), stop);
        Ok(result)
    }

    /// Stop a native Rust tunnel by its registered handle ID.
    pub fn stop_udp_tunnel(handle_id: &str) {
        handles::stop_udp_tunnel(handle_id);
    }

    /// Manage the Linux subnet-router backend without crossing the C ABI.
    /// On platforms without a backend the returned result contains `ok=false`
    /// and the platform-specific explanation.
    pub fn start_subnet_router(
        request: types::StartSubnetRouterInput,
    ) -> types::SubnetRouterResult {
        super::subnet_router::start_subnet_router(request)
    }

    /// Stop a subnet-router session. Unknown handles retain the FFI's
    /// idempotent-success behavior.
    pub fn stop_subnet_router(handle_id: &str) -> types::SubnetRouterResult {
        super::subnet_router::stop_subnet_router(handle_id)
    }

    /// Return the latest status for a subnet-router session.
    pub fn get_subnet_router_status(handle_id: &str) -> types::SubnetRouterResult {
        super::subnet_router::get_subnet_router_status(handle_id)
    }

    /// Execute the MQTT key/address exchange without the C ABI.
    pub async fn exchange(
        request: types::ExchangeInput,
        timeout: Duration,
    ) -> Result<types::ExchangeResult, easyp2p::P2pError> {
        let budget = timeout + Duration::from_secs(10);
        let recv = easyp2p::exchange::mqtt_exchange_payload(
            request.exmode,
            &request.send_data,
            &request.token,
            super::WGVPN_EXCHANGE_TOPIC_SALT,
            timeout,
            budget,
        )
        .await?;
        Ok(types::ExchangeResult {
            ok: true,
            recv_data: recv,
            error: String::new(),
            error_code: String::new(),
        })
    }

    /// NAT classification entry for the caller (gonc -nat-checker
    /// equivalent): probe STUN and return the analyzed addresses.
    #[derive(Debug, Clone, serde::Serialize)]
    pub struct NatAddressInfo {
        pub network: String,
        pub nat_type: String,
        pub lan: String,
        pub nat: String,
    }

    /// 开启或关闭“绕过虚拟网卡”（忽略 Clash/TUN 虚拟网卡，强制 Socket 走物理网卡出站并使用物理直连 DNS）。
    pub fn set_bypass_virtual_nic(enabled: bool) {
        easyp2p::bypass::set_enabled(enabled);
    }

    /// 查询当前是否已开启“绕过虚拟网卡”。
    pub fn bypass_virtual_nic_enabled() -> bool {
        easyp2p::bypass::is_enabled()
    }

    /// 获取当前最优物理网卡的 IPv4 地址（已过滤虚拟网卡及 198.18.0.0/15）。
    pub fn physical_ipv4() -> Option<std::net::Ipv4Addr> {
        easyp2p::bypass::primary_physical_ipv4()
    }

    /// 检查物理网卡是否具备可用公网 IPv6。
    pub fn physical_ipv6_available() -> Option<bool> {
        easyp2p::bypass::physical_ipv6_available()
    }

    /// 在启用绕过虚拟网卡时经物理网卡直连 DNS 解析域名。
    pub async fn resolve_host_bypass(
        host: &str,
        port: u16,
        ipv6: bool,
    ) -> std::io::Result<Vec<std::net::SocketAddr>> {
        easyp2p::dns::resolve_host_with_bypass(host, port, ipv6, true).await
    }

    /// 通过绑定物理网卡的 TCP Socket 建立直连（供信令 WebSocket 绕过 TUN 使用）。
    pub async fn connect_tcp_bypass(
        target: std::net::SocketAddr,
    ) -> std::io::Result<tokio::net::TcpStream> {
        easyp2p::netx::connect_tcp_bind_with_bypass(target, None, false, true).await
    }

    /// Classify the local NAT for the given networks (any of
    /// "udp4"/"tcp4"/"udp6"/"tcp6").
    pub async fn detect_nat(
        networks: &[&str],
        budget: Duration,
    ) -> Result<Vec<NatAddressInfo>, easyp2p::P2pError> {
        let scope = easyp2p::Scope::from_timeout(budget);
        let network_list: Vec<String> = networks.iter().map(|s| s.to_string()).collect();
        let results = easyp2p::stun::get_networks_public_ips(
            &scope,
            &network_list,
            "",
            std::time::Duration::from_millis(2828),
        )
        .await?;
        Ok(easyp2p::stun::analyze_stun_results(&results)
            .into_iter()
            .map(|a| NatAddressInfo {
                network: a.network,
                nat_type: a.nattype,
                lan: a.lan,
                nat: a.nat,
            })
            .collect())
    }
}

#[cfg(feature = "ffi")]
fn encode_exchange_result(result: &ExchangeResult) -> String {
    match serde_json::to_string(result) {
        Ok(s) => s,
        Err(_) => r#"{"ok":false,"error_code":"native.encode.failed","message":"failed to encode exchange result"}"#.to_string(),
    }
}

#[cfg(test)]
mod native_api_tests {
    #[tokio::test]
    async fn native_api_keeps_a_typed_failure() {
        let error = crate::api::start_udp_tunnel(
            crate::UdpTunnelInput::default(),
            std::time::Duration::from_secs(1),
        )
        .await
        .unwrap_err();
        assert_eq!(
            error.code(),
            crate::error::ErrorCode::NativeInputInvalidArgument
        );
        assert_eq!(
            crate::error::effective_code(&error),
            crate::error::ErrorCode::NativeInputInvalidArgument
        );
    }
    #[test]
    fn subnet_router_status_is_available_without_c_abi() {
        let result = crate::api::get_subnet_router_status("missing-native-router");
        assert!(!result.ok);
        assert!(result.error.contains("not found"));
    }
}

// ============ exported C ABI ============

/// Panic-guarded FFI dispatcher: a Rust panic must never unwind across the
/// C ABI (UB for the DLL host). Every JSON-in/JSON-out export goes through
/// this wrapper.
#[cfg(feature = "ffi")]
fn ffi_guard<F: FnOnce(&str) -> String>(input: *const c_char, body: F) -> *mut c_char {
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        match unsafe { input_to_string(input) } {
            Some(s) => body(&s),
            None => NULL_INPUT.to_string(),
        }
    }));
    alloc_cstring(match outcome {
        Ok(out) => out,
        Err(_) => r#"{"ok":false,"error_code":"runtime.execution.panicked","message":"internal error: punch library panicked"}"#.to_string(),
    })
}

/// Panic-guarded wrapper for exports that ignore their input entirely (Go
/// semantics: null input still returns the result).
#[cfg(feature = "ffi")]
fn ffi_guard_body<F: FnOnce() -> String>(body: F) -> *mut c_char {
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(body));
    alloc_cstring(match outcome {
        Ok(out) => out,
        Err(_) => r#"{"ok":false,"error_code":"runtime.execution.panicked","message":"internal error: punch library panicked"}"#.to_string(),
    })
}

#[cfg(feature = "ffi")]
#[no_mangle]
pub extern "C" fn StartUdpTunnel(input: *const c_char) -> *mut c_char {
    ffi_guard(input, handle_start_udp_tunnel_json)
}

#[cfg(feature = "ffi")]
#[no_mangle]
pub extern "C" fn StopUdpTunnel(input: *const c_char) -> *mut c_char {
    ffi_guard(input, handle_stop_udp_tunnel_json)
}

#[cfg(feature = "ffi")]
#[no_mangle]
pub extern "C" fn StartSubnetRouter(input: *const c_char) -> *mut c_char {
    ffi_guard(input, handle_start_subnet_router_json)
}

#[cfg(feature = "ffi")]
#[no_mangle]
pub extern "C" fn StopSubnetRouter(input: *const c_char) -> *mut c_char {
    ffi_guard(input, handle_stop_subnet_router_json)
}

#[cfg(feature = "ffi")]
#[no_mangle]
pub extern "C" fn GetSubnetRouterStatus(input: *const c_char) -> *mut c_char {
    ffi_guard(input, handle_get_subnet_router_status_json)
}

#[cfg(feature = "ffi")]
#[no_mangle]
pub extern "C" fn GetWgCapabilities(_input: *const c_char) -> *mut c_char {
    ffi_guard_body(|| encode_json(&platform::platform_wg_capabilities()))
}

#[cfg(feature = "ffi")]
#[no_mangle]
pub extern "C" fn GenerateWgKeypair(_input: *const c_char) -> *mut c_char {
    ffi_guard_body(|| encode_json(&platform::generate_wg_keypair()))
}

#[cfg(feature = "ffi")]
#[no_mangle]
pub extern "C" fn StartUserspaceWgPeer(input: *const c_char) -> *mut c_char {
    ffi_guard(input, handle_start_windows_wg_peer_json)
}

#[cfg(feature = "ffi")]
#[no_mangle]
pub extern "C" fn StopUserspaceWgPeer(input: *const c_char) -> *mut c_char {
    ffi_guard(input, |s| {
        handle_windows_wg_peer_json(s, platform::stop_userspace_wg_peer)
    })
}

#[cfg(feature = "ffi")]
#[no_mangle]
pub extern "C" fn GetUserspaceWgPeerStatus(input: *const c_char) -> *mut c_char {
    ffi_guard(input, |s| {
        handle_windows_wg_peer_json(s, platform::get_userspace_wg_peer_status)
    })
}

#[cfg(feature = "ffi")]
#[no_mangle]
pub extern "C" fn SetUserspaceWgPeerAllowed(input: *const c_char) -> *mut c_char {
    ffi_guard(input, handle_windows_wg_peer_allowed_json)
}

#[cfg(feature = "ffi")]
#[no_mangle]
pub extern "C" fn StopUserspaceWgEngine(_input: *const c_char) -> *mut c_char {
    ffi_guard_body(|| encode_json(&platform::stop_userspace_wg_engine()))
}

#[cfg(feature = "ffi")]
#[no_mangle]
pub extern "C" fn CleanupUserspaceWgPlatform(_input: *const c_char) -> *mut c_char {
    ffi_guard_body(|| encode_json(&platform::cleanup_userspace_wg_platform()))
}

#[cfg(feature = "ffi")]
#[no_mangle]
pub extern "C" fn FreeCString(ptr: *mut c_char) {
    if !ptr.is_null() {
        drop(unsafe { CString::from_raw(ptr) });
    }
}

#[cfg(feature = "ffi")]
#[no_mangle]
pub extern "C" fn Exchange(input: *const c_char) -> *mut c_char {
    ffi_guard(input, handle_exchange_json)
}

// Keep a C-visible marker so accidental double-definition with the Go library
// fails at link time with a clear symbol clash.
#[no_mangle]
pub extern "C" fn P2PremotePunchRsAbiVersion() -> c_int {
    2
}
