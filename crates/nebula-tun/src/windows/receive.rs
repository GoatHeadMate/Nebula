//! Cancellation-safe reads from the Wintun ring. Only the event wait blocks.
use std::io;
use std::sync::Arc;
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

pub(super) trait ReadRing: Send + Sync + 'static {
    fn try_read(&self, spares: &mut Vec<Vec<u8>>) -> io::Result<Option<Vec<u8>>>;
    fn wait_readable(&self) -> io::Result<()>;
}

pub(super) fn copy_packet(bytes: &[u8], spares: &mut Vec<Vec<u8>>) -> Vec<u8> {
    let mut packet = spares.pop().unwrap_or_default();
    packet.clear();
    packet.extend_from_slice(bytes);
    packet
}

#[derive(Default)]
struct ReadState {
    wait: Option<JoinHandle<io::Result<()>>>,
    deferred_error: Option<io::Error>,
}

pub(super) struct RingReader<R> {
    pub(super) ring: Arc<R>,
    state: Mutex<ReadState>,
}

impl<R: ReadRing> RingReader<R> {
    pub(super) fn new(ring: R) -> Self {
        Self {
            ring: Arc::new(ring),
            state: Mutex::default(),
        }
    }

    async fn first(&self, state: &mut ReadState, spares: &mut Vec<Vec<u8>>) -> io::Result<Vec<u8>> {
        if let Some(err) = state.deferred_error.take() {
            return Err(err);
        }
        loop {
            // select! may drop this future when another branch wins. Keep the
            // task on the device so the next call resumes the same event wait.
            if let Some(wait) = &mut state.wait {
                let result = wait.await;
                state.wait = None;
                result.map_err(io::Error::other)??;
            }
            if let Some(packet) = self.ring.try_read(spares)? {
                return Ok(packet);
            }
            let ring = Arc::clone(&self.ring);
            state.wait = Some(tokio::task::spawn_blocking(move || ring.wait_readable()));
        }
    }

    pub(super) async fn recv_one(&self) -> io::Result<Vec<u8>> {
        let mut state = self.state.lock().await;
        self.first(&mut state, &mut Vec::new()).await
    }

    pub(super) async fn recv(
        &self,
        batch: &mut Vec<Vec<u8>>,
        max: usize,
        spares: &mut Vec<Vec<u8>>,
    ) -> io::Result<usize> {
        if max == 0 {
            return Ok(0);
        }
        let mut state = self.state.lock().await;
        let start = batch.len();
        // No suspension point after consuming the first packet. Dropping
        // the future can never discard a partially consumed batch.
        batch.push(self.first(&mut state, spares).await?);
        for _ in 1..max {
            match self.ring.try_read(spares) {
                Ok(Some(packet)) => batch.push(packet),
                Ok(None) => break,
                Err(e) => {
                    state.deferred_error = Some(e);
                    break;
                }
            }
        }
        Ok(batch.len() - start)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::{
        Mutex as StdMutex,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    };
    use std::time::Duration;

    // In-memory stand-in for the ring and read event. No driver or socket required.
    struct MockRing {
        packets: StdMutex<VecDeque<io::Result<Vec<u8>>>>,
        waits: AtomicUsize,
        signal: StdMutex<mpsc::Receiver<()>>,
        started: tokio::sync::Notify,
    }

    fn reader() -> (RingReader<MockRing>, mpsc::Sender<()>) {
        let (tx, rx) = mpsc::channel();
        (
            RingReader::new(MockRing {
                packets: StdMutex::default(),
                waits: AtomicUsize::new(0),
                signal: StdMutex::new(rx),
                started: tokio::sync::Notify::new(),
            }),
            tx,
        )
    }

    impl ReadRing for MockRing {
        fn try_read(&self, spares: &mut Vec<Vec<u8>>) -> io::Result<Option<Vec<u8>>> {
            let Some(bytes) = self.packets.lock().unwrap().pop_front().transpose()? else {
                return Ok(None);
            };
            Ok(Some(copy_packet(&bytes, spares)))
        }

        fn wait_readable(&self) -> io::Result<()> {
            self.waits.fetch_add(1, Ordering::SeqCst);
            self.started.notify_one();
            self.signal
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(3))
                .map_err(io::Error::other)
        }
    }

    #[tokio::test]
    async fn burst_preserves_order_without_blocking_tasks() {
        let (rx, _tx) = reader();
        rx.ring
            .packets
            .lock()
            .unwrap()
            .extend((0..65).map(|n| Ok(vec![n])));
        let mut batch = vec![vec![255]];
        let mut spares = vec![vec![42; 1500]];
        let ptr = spares[0].as_ptr();
        assert_eq!(rx.recv(&mut batch, 0, &mut Vec::new()).await.unwrap(), 0);
        assert_eq!(rx.recv(&mut batch, 64, &mut spares).await.unwrap(), 64);
        assert!(spares.is_empty());
        assert_eq!(batch[1].as_ptr(), ptr);
        assert_eq!(batch[0], [255]);
        for (i, pkt) in batch[1..].iter().enumerate() {
            assert_eq!(pkt, &[i as u8]);
        }
        assert_eq!(rx.recv_one().await.unwrap(), [64]);
        assert_eq!(rx.ring.waits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn cancelled_reads_resume_the_same_wait_and_do_not_consume_packets() {
        let (rx, tx) = reader();
        let mut batch = Vec::new();
        let mut spares = Vec::new();
        tokio::select! {
            _ = rx.ring.started.notified() => {}
            res = rx.recv(&mut batch, 64, &mut spares) => panic!("unexpected read: {res:?}"),
        }
        for _ in 0..32 {
            tokio::select! {
                biased;
                res = rx.recv_one() => panic!("unexpected read: {res:?}"),
                _ = std::future::ready(()) => {}
            }
        }
        rx.ring
            .packets
            .lock()
            .unwrap()
            .extend([Ok(vec![1]), Ok(vec![2])]);
        tx.send(()).unwrap();
        assert_eq!(rx.recv(&mut batch, 64, &mut Vec::new()).await.unwrap(), 2);
        assert_eq!(batch, [vec![1], vec![2]]);
        assert_eq!(rx.ring.waits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn session_outlives_cancelled_event_wait() {
        let (rx, tx) = reader();
        let weak = Arc::downgrade(&rx.ring);
        tokio::select! {
            _ = rx.ring.started.notified() => {}
            res = rx.recv_one() => panic!("unexpected read: {res:?}"),
        }
        drop(rx);
        assert!(weak.upgrade().is_some());
        tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while weak.upgrade().is_some() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn error_after_packet_is_reported_on_next_read() {
        let (rx, _tx) = reader();
        rx.ring
            .packets
            .lock()
            .unwrap()
            .extend([Ok(vec![1]), Err(io::ErrorKind::InvalidData.into())]);
        let mut batch = Vec::new();
        assert_eq!(rx.recv(&mut batch, 64, &mut Vec::new()).await.unwrap(), 1);
        assert_eq!(batch, [vec![1]]);
        assert_eq!(
            rx.recv_one().await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(rx.ring.waits.load(Ordering::SeqCst), 0);
    }
}
