use std::{future::Future, sync::Arc};

pub type UdpProbeObserver = Arc<dyn Fn(bool) + Send + Sync>;

tokio::task_local! {
    static UDP_PROBE_OBSERVER: UdpProbeObserver;
}

/// Observe random-port probing during one tunnel operation without sharing state across peers.
pub async fn observe_udp_probes<F: Future>(observer: UdpProbeObserver, operation: F) -> F::Output {
    UDP_PROBE_OBSERVER.scope(observer, operation).await
}

pub(crate) fn report_port_collision(active: bool) {
    let _ = UDP_PROBE_OBSERVER.try_with(|observer| observer(active));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[tokio::test]
    async fn observers_are_isolated_between_concurrent_operations() {
        let first = Arc::new(Mutex::new(Vec::new()));
        let second = Arc::new(Mutex::new(Vec::new()));
        let left = first.clone();
        let right = second.clone();
        tokio::join!(
            observe_udp_probes(
                Arc::new(move |value| left.lock().unwrap().push(value)),
                async {
                    report_port_collision(true);
                    tokio::task::yield_now().await;
                    report_port_collision(false);
                }
            ),
            observe_udp_probes(
                Arc::new(move |value| right.lock().unwrap().push(value)),
                async {
                    report_port_collision(false);
                    tokio::task::yield_now().await;
                    report_port_collision(true);
                }
            )
        );
        assert_eq!(*first.lock().unwrap(), vec![true, false]);
        assert_eq!(*second.lock().unwrap(), vec![false, true]);
        report_port_collision(true);
        assert_eq!(first.lock().unwrap().len(), 2);
    }
}
