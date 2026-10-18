use parking_lot::Mutex;
use smoltcp::{
    iface::{SocketHandle as InnerSocketHandle, SocketSet},
    socket::{tcp, udp},
    time::Duration,
    wire::IpEndpoint,
};
use std::{
    ops::{Deref, DerefMut},
    sync::Arc,
};
use tokio::sync::Notify;

pub(super) const TCP_TIMEOUT: Duration = Duration::from_secs(60);
pub(super) const TCP_LISTENER_TIMEOUT: Duration = Duration::from_secs(5);

/// `BufferSize` is used to configure the size of the socket buffer.
#[derive(Debug, Clone, Copy)]
pub struct BufferSize {
    pub tcp_rx_size: usize,
    pub tcp_tx_size: usize,

    pub udp_rx_size: usize,
    pub udp_tx_size: usize,
    pub udp_rx_meta_size: usize,
    pub udp_tx_meta_size: usize,
}

impl Default for BufferSize {
    fn default() -> Self {
        BufferSize {
            tcp_rx_size: 8192,
            tcp_tx_size: 8192,

            udp_rx_size: 8192,
            udp_tx_size: 8192,
            udp_rx_meta_size: 32,
            udp_tx_meta_size: 32,
        }
    }
}

type SharedSocketSet = Arc<Mutex<SocketSet<'static>>>;

// LoopTier patch: the TCP sockets that a handle drop aborted. Each one stays
// in the set until the reactor has sent its RST, then the reactor removes it.
struct ResetSockets {
    handles: Mutex<Vec<InnerSocketHandle>>,
    notify: Arc<Notify>,
}

#[derive(Clone)]
pub struct SocketAlloctor {
    sockets: SharedSocketSet,
    buffer_size: BufferSize,
    resets: Arc<ResetSockets>,
}

impl SocketAlloctor {
    pub(crate) fn new(buffer_size: BufferSize, notify: Arc<Notify>) -> SocketAlloctor {
        let sockets = Arc::new(Mutex::new(SocketSet::new(Vec::new())));
        SocketAlloctor {
            sockets,
            buffer_size,
            resets: Arc::new(ResetSockets {
                handles: Mutex::new(Vec::new()),
                notify,
            }),
        }
    }
    pub(crate) fn sockets(&self) -> &SharedSocketSet {
        &self.sockets
    }
    pub fn new_tcp_socket(&self) -> SocketHandle {
        let mut set = self.sockets.lock();
        let handle = set.add(self.alloc_tcp_socket());
        SocketHandle::new_tcp(handle, self.sockets.clone(), self.resets.clone())
    }
    /// LoopTier patch: removes each aborted socket whose RST has left.
    ///
    /// smoltcp forgets the remote endpoint of an aborted socket after it
    /// dispatches the single RST. The reactor calls this after its poll.
    pub(super) fn remove_reset_sockets(&self, sockets: &mut SocketSet<'static>) {
        self.resets.handles.lock().retain(|&handle| {
            let sent = sockets
                .get::<tcp::Socket>(handle)
                .remote_endpoint()
                .is_none();
            if sent {
                sockets.remove(handle);
            }
            !sent
        });
    }
    pub(super) fn add_tcp_listener_socket(
        &self,
        sockets: &mut SocketSet<'static>,
        local_endpoint: IpEndpoint,
    ) -> Result<InnerSocketHandle, tcp::ListenError> {
        let mut socket = self.alloc_tcp_socket();
        socket.set_timeout(Some(TCP_LISTENER_TIMEOUT));
        socket.listen(local_endpoint)?;
        Ok(sockets.add(socket))
    }
    pub(super) fn own_socket(&self, handle: InnerSocketHandle) -> SocketHandle {
        SocketHandle::new_tcp(handle, self.sockets.clone(), self.resets.clone())
    }
    fn alloc_tcp_socket(&self) -> tcp::Socket<'static> {
        let rx_buffer = tcp::SocketBuffer::new(vec![0; self.buffer_size.tcp_rx_size]);
        let tx_buffer = tcp::SocketBuffer::new(vec![0; self.buffer_size.tcp_tx_size]);
        let mut tcp = tcp::Socket::new(rx_buffer, tx_buffer);
        tcp.set_nagle_enabled(false);
        tcp.set_keep_alive(Some(Duration::from_secs(10)));
        tcp.set_timeout(Some(TCP_TIMEOUT));

        tcp
    }

    pub fn new_udp_socket(&self) -> SocketHandle {
        let mut set = self.sockets.lock();
        let handle = set.add(self.alloc_udp_socket());
        SocketHandle::new(handle, self.sockets.clone())
    }

    fn alloc_udp_socket(&self) -> udp::Socket<'static> {
        let rx_buffer = udp::PacketBuffer::new(
            vec![udp::PacketMetadata::EMPTY; self.buffer_size.udp_rx_meta_size],
            vec![0; self.buffer_size.udp_rx_size],
        );
        let tx_buffer = udp::PacketBuffer::new(
            vec![udp::PacketMetadata::EMPTY; self.buffer_size.udp_tx_meta_size],
            vec![0; self.buffer_size.udp_tx_size],
        );

        udp::Socket::new(rx_buffer, tx_buffer)
    }
}

// LoopTier patch: the third field is set for a TCP socket only.
pub struct SocketHandle(
    InnerSocketHandle,
    SharedSocketSet,
    Option<Arc<ResetSockets>>,
);

impl SocketHandle {
    fn new(inner: InnerSocketHandle, set: SharedSocketSet) -> SocketHandle {
        SocketHandle(inner, set, None)
    }
    fn new_tcp(
        inner: InnerSocketHandle,
        set: SharedSocketSet,
        resets: Arc<ResetSockets>,
    ) -> SocketHandle {
        SocketHandle(inner, set, Some(resets))
    }
}

// LoopTier patch: an open connection is aborted, not removed in silence.
// The removal waits for the reactor, so smoltcp sends one RST to the peer.
// A socket in TIME-WAIT or without a remote endpoint goes at once.
impl Drop for SocketHandle {
    fn drop(&mut self) {
        let mut sockets = self.1.lock();
        if let Some(resets) = &self.2 {
            let socket = sockets.get_mut::<tcp::Socket>(self.0);
            if socket.remote_endpoint().is_some() && socket.state() != tcp::State::TimeWait {
                socket.abort();
                resets.handles.lock().push(self.0);
                drop(sockets);
                resets.notify.notify_one();
                return;
            }
        }
        sockets.remove(self.0);
    }
}

impl Deref for SocketHandle {
    type Target = InnerSocketHandle;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for SocketHandle {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}
