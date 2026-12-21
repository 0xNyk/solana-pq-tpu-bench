//! Suite A: Real quinn loopback QUIC TPU ingress + exact Agave PacketAccumulator
//! coalescing benchmark (MAX_EXPECTED_TRANSACTION_CHUNKS = 8 vs 12 vs 16;
//! max_stream_data_bytes = 4096 / 8192 / 12288) plus 9x 1-byte tiny-chunk DoS flood.

use crate::alloc_tracker::TrackingAllocator;
use crate::constants::{
    CONNECTION_RECEIVE_WINDOW_BYTES, QUIC_MAX_STAKED_CONCURRENT_STREAMS,
    TX_SIZE_ED25519_LEGACY, TX_SIZE_MLDSA44_1SIG, TX_SIZE_MLDSA44_2SIG, TX_SIZE_MLDSA44_3SIG,
    TX_SIZE_SLHDSA128S_1SIG,
};
use bytes::{BufMut, Bytes, BytesMut};
use quinn::{ClientConfig, Endpoint, ServerConfig, TransportConfig, VarInt};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::DigitallySignedStruct;
use serde::Serialize;
use smallvec::SmallVec;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

/// Exact Agave PacketAccumulator (streamer/src/nonblocking/quic.rs:83-143),
/// parameterized by const MAX_CHUNKS to compare 8 (current Agave) vs 12 vs 16.
pub struct PacketAccumulator<const MAX_CHUNKS: usize>
where
    [Bytes; MAX_CHUNKS]: smallvec::Array<Item = Bytes>,
{
    pub chunks: SmallVec<[Bytes; MAX_CHUNKS]>,
    pub coalesced: Option<BytesMut>,
    pub total_bytes: usize,
    pub chunk_count: usize,
}

impl<const MAX_CHUNKS: usize> PacketAccumulator<MAX_CHUNKS>
where
    [Bytes; MAX_CHUNKS]: smallvec::Array<Item = Bytes>,
{
    pub fn new() -> Self {
        Self {
            chunks: SmallVec::new(),
            coalesced: None,
            total_bytes: 0,
            chunk_count: 0,
        }
    }

    /// Mirrors Agave's PacketAccumulator::push:
    /// Once chunks.len() >= MAX_CHUNKS, allocates BytesMut::with_capacity(max_size)
    /// and retains that cap-sized allocation unshrunk for the packet's lifetime.
    pub fn push(&mut self, chunk: Bytes, max_size: usize) -> bool {
        if self.total_bytes + chunk.len() > max_size {
            return false;
        }
        self.total_bytes += chunk.len();
        self.chunk_count += 1;
        if self.coalesced.is_none() && self.chunks.len() >= MAX_CHUNKS {
            let mut buf = BytesMut::with_capacity(max_size);
            for c in self.chunks.drain(..) {
                buf.put_slice(&c);
            }
            self.coalesced = Some(buf);
        }
        match &mut self.coalesced {
            Some(buf) => buf.put_slice(&chunk),
            None => self.chunks.push(chunk),
        }
        true
    }

    /// Finalize stream into a BytesPacket payload, returning:
    /// (payload_bytes, was_coalesced, retained_backing_capacity_bytes).
    pub fn finish(self) -> (Bytes, bool, usize) {
        if let Some(buf) = self.coalesced {
            let cap = buf.capacity();
            (buf.freeze(), true, cap)
        } else if self.chunks.len() == 1 {
            let b = self.chunks.into_iter().next().unwrap();
            let len = b.len();
            (b, false, len)
        } else {
            let mut out = BytesMut::with_capacity(self.total_bytes);
            for c in self.chunks {
                out.put_slice(&c);
            }
            let cap = out.capacity();
            (out.freeze(), false, cap)
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SuiteAQuicResult {
    pub label: String,
    pub max_stream_data_bytes: usize,
    pub chunk_cap: usize,
    pub tx_size_bytes: usize,
    pub connections: usize,
    pub total_txs: usize,
    pub elapsed_ms: f64,
    pub tx_per_sec: f64,
    pub throughput_mb_s: f64,
    pub avg_chunks_per_tx: f64,
    pub coalesced_pct: f64,
    pub alloc_peak_delta_bytes: u64,
    pub alloc_total_bytes: u64,
    pub avg_retained_bytes_per_tx: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SuiteADosResult {
    pub label: String,
    pub max_stream_data_bytes: usize,
    pub chunk_cap: usize,
    pub chunks_per_stream: usize,
    pub payload_bytes_per_stream: usize,
    pub streams: usize,
    pub coalesced_pct: f64,
    pub total_payload_bytes: usize,
    pub total_retained_capacity_bytes: usize,
    pub heap_peak_delta_bytes: u64,
    pub memory_amplification_x: f64,
}

#[derive(Debug)]
struct SkipServerVerification;

impl ServerCertVerifier for SkipServerVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    #[allow(deprecated)]
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[allow(deprecated)]
fn make_quic_configs(max_stream_data_bytes: usize) -> (ServerConfig, ClientConfig) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
        .expect("generate self-signed cert");
    let cert_der = CertificateDer::from(cert.cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));

    let mut transport = TransportConfig::default();
    transport.receive_window(VarInt::from_u32(CONNECTION_RECEIVE_WINDOW_BYTES));
    transport.stream_receive_window(VarInt::from_u32(max_stream_data_bytes as u32));
    transport.max_concurrent_uni_streams(VarInt::from_u32(QUIC_MAX_STAKED_CONCURRENT_STREAMS));
    // Pin MTU to 1,200 B so loopback QUIC datagrams match internet-realistic ~1,150 B chunks
    transport.initial_mtu(1_200);
    transport.mtu_discovery_config(None);

    let mut server_config =
        ServerConfig::with_single_cert(vec![cert_der], key_der).expect("server config");
    server_config.transport_config(Arc::new(transport));

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let crypto = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(SkipServerVerification))
        .with_no_client_auth();

    let mut client_transport = TransportConfig::default();
    client_transport.initial_mtu(1_200);
    client_transport.mtu_discovery_config(None);

    let mut client_config = ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(crypto).expect("quic client crypto"),
    ));
    client_config.transport_config(Arc::new(client_transport));

    (server_config, client_config)
}

async fn run_quic_case<const MAX_CHUNKS: usize>(
    label: &str,
    max_stream_data_bytes: usize,
    tx_size_bytes: usize,
    connections: usize,
    txs_per_conn: usize,
) -> SuiteAQuicResult
where
    [Bytes; MAX_CHUNKS]: smallvec::Array<Item = Bytes>,
{
    let (server_cfg, client_cfg) = make_quic_configs(max_stream_data_bytes);
    let server_ep = Endpoint::server(server_cfg, "127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .expect("bind quic server");
    let server_addr = server_ep.local_addr().unwrap();

    let total_expected = connections * txs_per_conn;
    let payload = Bytes::from(vec![0xab_u8; tx_size_bytes]);

    // Server task: accept connections and drain uni streams through Agave PacketAccumulator
    let server_ep_clone = server_ep.clone();
    let server_handle = tokio::spawn(async move {
        let mut conn_handles = Vec::with_capacity(connections);
        for _ in 0..connections {
            let incoming = server_ep_clone.accept().await.expect("incoming conn");
            let conn = incoming.await.expect("accept conn");
            let handle = tokio::spawn(async move {
                let mut rx_count = 0usize;
                let mut total_chunks = 0usize;
                let mut coalesced_count = 0usize;
                let mut retained_sum = 0usize;

                while let Ok(mut recv) = conn.accept_uni().await {
                    let mut acc = PacketAccumulator::<MAX_CHUNKS>::new();
                    let mut ok = true;
                    while let Ok(Some(chunk)) = recv.read_chunk(max_stream_data_bytes, true).await {
                        if !acc.push(chunk.bytes, max_stream_data_bytes) {
                            ok = false;
                            break;
                        }
                    }
                    if ok && acc.total_bytes > 0 {
                        total_chunks += acc.chunk_count;
                        let (_buf, was_coalesced, cap) = acc.finish();
                        if was_coalesced {
                            coalesced_count += 1;
                        }
                        retained_sum += cap;
                        rx_count += 1;
                        if rx_count >= txs_per_conn {
                            break;
                        }
                    }
                }
                (rx_count, total_chunks, coalesced_count, retained_sum)
            });
            conn_handles.push(handle);
        }
        let mut rx_total = 0usize;
        let mut chunks_total = 0usize;
        let mut coal_total = 0usize;
        let mut ret_total = 0usize;
        for h in conn_handles {
            let (r, ch, co, rt) = h.await.expect("join conn task");
            rx_total += r;
            chunks_total += ch;
            coal_total += co;
            ret_total += rt;
        }
        (rx_total, chunks_total, coal_total, ret_total)
    });

    // Establish client connections before starting the timed window
    let mut client_ep =
        Endpoint::client("127.0.0.1:0".parse::<SocketAddr>().unwrap()).expect("bind client");
    client_ep.set_default_client_config(client_cfg);

    let mut conns = Vec::with_capacity(connections);
    for _ in 0..connections {
        let c = client_ep
            .connect(server_addr, "localhost")
            .expect("start connect")
            .await
            .expect("connect");
        conns.push(c);
    }

    TrackingAllocator::reset_window();
    let t0 = Instant::now();

    let mut senders = Vec::with_capacity(connections);
    for conn in conns {
        let p = payload.clone();
        senders.push(tokio::spawn(async move {
            for _ in 0..txs_per_conn {
                let mut send = conn.open_uni().await.expect("open uni");
                send.write_all(&p).await.expect("write tx");
                send.finish().expect("finish stream");
            }
            conn
        }));
    }

    let mut finished_conns = Vec::with_capacity(connections);
    for s in senders {
        finished_conns.push(s.await.expect("sender task"));
    }

    let (rx_total, chunks_total, coal_total, ret_total) =
        server_handle.await.expect("server task");
    let elapsed = t0.elapsed();
    let alloc_snap = TrackingAllocator::snapshot();

    for c in finished_conns {
        c.close(0u32.into(), b"done");
    }
    server_ep.close(0u32.into(), b"done");
    client_ep.wait_idle().await;

    let elapsed_secs = elapsed.as_secs_f64();
    let tx_per_sec = (rx_total as f64) / elapsed_secs;
    let throughput_mb_s = ((rx_total * tx_size_bytes) as f64) / (1_000_000.0 * elapsed_secs);

    SuiteAQuicResult {
        label: label.to_string(),
        max_stream_data_bytes,
        chunk_cap: MAX_CHUNKS,
        tx_size_bytes,
        connections,
        total_txs: rx_total.max(total_expected),
        elapsed_ms: elapsed_secs * 1000.0,
        tx_per_sec,
        throughput_mb_s,
        avg_chunks_per_tx: (chunks_total as f64) / (rx_total.max(1) as f64),
        coalesced_pct: 100.0 * (coal_total as f64) / (rx_total.max(1) as f64),
        alloc_peak_delta_bytes: alloc_snap.peak_delta_bytes,
        alloc_total_bytes: alloc_snap.total_alloc_bytes,
        avg_retained_bytes_per_tx: (ret_total as f64) / (rx_total.max(1) as f64),
    }
}

/// Deterministic BankingStage retention test for the 9x 1-byte tiny-chunk DoS flood.
/// Holds completed BytesPacket buffers in a queue (just as SigVerify -> BankingStage does)
/// so GlobalAlloc measures exact retained heap amplification.
fn run_tiny_chunk_dos<const MAX_CHUNKS: usize>(
    label: &str,
    max_stream_data_bytes: usize,
    chunks_per_stream: usize,
    streams: usize,
) -> SuiteADosResult
where
    [Bytes; MAX_CHUNKS]: smallvec::Array<Item = Bytes>,
{
    let one_byte = Bytes::from_static(b"x");

    TrackingAllocator::reset_window();
    let mut retained_queue: Vec<Bytes> = Vec::with_capacity(streams);
    let mut coalesced_count = 0usize;
    let mut total_payload = 0usize;
    let mut total_retained_cap = 0usize;

    for _ in 0..streams {
        let mut acc = PacketAccumulator::<MAX_CHUNKS>::new();
        for _ in 0..chunks_per_stream {
            acc.push(one_byte.clone(), max_stream_data_bytes);
        }
        total_payload += acc.total_bytes;
        let (pkt, was_coal, cap) = acc.finish();
        if was_coal {
            coalesced_count += 1;
        }
        total_retained_cap += cap;
        retained_queue.push(pkt);
    }

    let snap = TrackingAllocator::snapshot();
    std::hint::black_box(&retained_queue);
    drop(retained_queue);

    let amp = (total_retained_cap as f64) / (total_payload.max(1) as f64);
    SuiteADosResult {
        label: label.to_string(),
        max_stream_data_bytes,
        chunk_cap: MAX_CHUNKS,
        chunks_per_stream,
        payload_bytes_per_stream: chunks_per_stream,
        streams,
        coalesced_pct: 100.0 * (coalesced_count as f64) / (streams as f64),
        total_payload_bytes: total_payload,
        total_retained_capacity_bytes: total_retained_cap,
        heap_peak_delta_bytes: snap.peak_delta_bytes,
        memory_amplification_x: amp,
    }
}

pub async fn run_suite_a() -> (Vec<SuiteAQuicResult>, Vec<SuiteADosResult>) {
    let mut quic_results = Vec::new();

    // 1. Baseline 4 KiB cap (Mainline Agave, chunk_cap = 8)
    quic_results.push(
        run_quic_case::<8>("4KiB_cap_ed25519_250B_8conn", 4_096, TX_SIZE_ED25519_LEGACY, 8, 250)
            .await,
    );
    quic_results.push(
        run_quic_case::<8>("4KiB_cap_mldsa1sig_2723B_8conn", 4_096, TX_SIZE_MLDSA44_1SIG, 8, 200)
            .await,
    );

    // 2. 8 KiB cap (SIMD-0742 / PR #106): chunk_cap = 8 vs 12
    quic_results.push(
        run_quic_case::<8>("8KiB_cap_mldsa2sig_7620B_8conn_cap8", 8_192, TX_SIZE_MLDSA44_2SIG, 8, 150)
            .await,
    );
    quic_results.push(
        run_quic_case::<12>("8KiB_cap_mldsa2sig_7620B_8conn_cap12", 8_192, TX_SIZE_MLDSA44_2SIG, 8, 150)
            .await,
    );

    // 3. 12 KiB cap (SIMD-0784): SLH-DSA-128s (8,280 B) and ML-DSA-44 3-sig (11,500 B)
    // Sweep chunk_cap = 8 (Agave current) vs 12 vs 16
    quic_results.push(
        run_quic_case::<8>("12KiB_cap_slhdsa_8280B_8conn_cap8", 12_288, TX_SIZE_SLHDSA128S_1SIG, 8, 150)
            .await,
    );
    quic_results.push(
        run_quic_case::<12>("12KiB_cap_slhdsa_8280B_8conn_cap12", 12_288, TX_SIZE_SLHDSA128S_1SIG, 8, 150)
            .await,
    );
    quic_results.push(
        run_quic_case::<8>("12KiB_cap_mldsa3sig_11500B_8conn_cap8", 12_288, TX_SIZE_MLDSA44_3SIG, 8, 120)
            .await,
    );
    quic_results.push(
        run_quic_case::<12>("12KiB_cap_mldsa3sig_11500B_8conn_cap12", 12_288, TX_SIZE_MLDSA44_3SIG, 8, 120)
            .await,
    );
    quic_results.push(
        run_quic_case::<16>("12KiB_cap_mldsa3sig_11500B_8conn_cap16", 12_288, TX_SIZE_MLDSA44_3SIG, 8, 120)
            .await,
    );

    // 4. Connection scaling (1, 8, 32 concurrent QUIC connections) on 12 KiB ML-DSA-44 3-sig
    quic_results.push(
        run_quic_case::<8>("12KiB_cap_mldsa3sig_11500B_1conn_cap8", 12_288, TX_SIZE_MLDSA44_3SIG, 1, 200)
            .await,
    );
    quic_results.push(
        run_quic_case::<8>("12KiB_cap_mldsa3sig_11500B_32conn_cap8", 12_288, TX_SIZE_MLDSA44_3SIG, 32, 40)
            .await,
    );

    // 5. Tiny-chunk DoS amplification sweep: 9x 1-byte chunks across 10,000 queued streams
    let dos_streams = 10_000usize;
    let dos_results = vec![
        run_tiny_chunk_dos::<8>("dos_9x1B_4KiB_cap8", 4_096, 9, dos_streams),
        run_tiny_chunk_dos::<8>("dos_9x1B_8KiB_cap8", 8_192, 9, dos_streams),
        run_tiny_chunk_dos::<8>("dos_9x1B_12KiB_cap8", 12_288, 9, dos_streams),
        run_tiny_chunk_dos::<12>("dos_9x1B_12KiB_cap12", 12_288, 9, dos_streams),
        run_tiny_chunk_dos::<16>("dos_9x1B_12KiB_cap16", 12_288, 9, dos_streams),
        // Show that raising chunk_cap alone shifts the cliff to (cap + 1) chunks:
        run_tiny_chunk_dos::<16>("dos_17x1B_12KiB_cap16", 12_288, 17, dos_streams),
    ];

    (quic_results, dos_results)
}
