#[cfg(test)]
use super::keys::KeyParseError;
use super::tls::build_quiche_config;
use super::wire::{
    decode_ip_datagram, encode_ip_datagram, route_advertisement_capsule, CapsuleParser,
};
use super::{ClientIdentity, ServerPin};
use quiche::h3::{self, NameValue as _};
use serde_json::json;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

const H3_DATAGRAM_DRAFT_SETTING: u64 = 0x276;
const H3_DATAGRAM_FINAL_SETTING: u64 = 0x33;
const CONNECT_AUTHORITY: &[u8] = b"cloudflareaccess.com";
const CONNECT_PATH: &[u8] = b"/";
const CONNECT_PROTOCOL: &[u8] = b"cf-connect-ip";
const CAPSULE_PROTOCOL: &[u8] = b"?1";

pub(crate) struct SpikeInput<'a> {
    pub(crate) endpoint: SocketAddr,
    pub(crate) sni: &'a str,
    pub(crate) identity: &'a ClientIdentity,
    pub(crate) pin: &'a ServerPin,
    pub(crate) source_ipv4: Ipv4Addr,
    pub(crate) echo_target: SocketAddr,
    pub(crate) timeout: Duration,
    /// Real-endpoint runs prove raw IP forwarding with a UDP echo probe. The
    /// loopback mock cannot forward IP, so it disables the probe and settles
    /// for a short pump after ROUTE_ADVERTISEMENT.
    pub(crate) probe_enabled: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct SpikeReport {
    pub(crate) handshake_ms: u128,
    pub(crate) settings_ms: u128,
    pub(crate) response_ms: u128,
    pub(crate) route_ms: u128,
    pub(crate) datagram_ms: u128,
    pub(crate) status: u16,
    pub(crate) capsule_protocol_echo: bool,
    pub(crate) peer_settings: Vec<(u64, u64)>,
    pub(crate) initial_scid_len: usize,
    pub(crate) original_dcid_len: usize,
    pub(crate) dgram_budget: usize,
    pub(crate) effective_inner_mtu: usize,
    pub(crate) ipv4_capable: bool,
    pub(crate) ipv6_capable: bool,
    pub(crate) datagrams_sent: u32,
    pub(crate) datagrams_received: u32,
    pub(crate) capsules_received: usize,
    pub(crate) unknown_datagrams: u32,
}

impl SpikeReport {
    pub(crate) fn sanitized_json(&self) -> serde_json::Value {
        json!({
            "handshake_ms": self.handshake_ms,
            "settings_ms": self.settings_ms,
            "response_ms": self.response_ms,
            "route_ms": self.route_ms,
            "datagram_ms": self.datagram_ms,
            "status": self.status,
            "capsule_protocol_echo": self.capsule_protocol_echo,
            "peer_settings": self.peer_settings,
            "initial_scid_len": self.initial_scid_len,
            "original_dcid_len": self.original_dcid_len,
            "dgram_budget": self.dgram_budget,
            "effective_inner_mtu": self.effective_inner_mtu,
            "ipv4_capable": self.ipv4_capable,
            "ipv6_capable": self.ipv6_capable,
            "datagrams_sent": self.datagrams_sent,
            "datagrams_received": self.datagrams_received,
            "capsules_received": self.capsules_received,
            "unknown_datagrams": self.unknown_datagrams,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    Handshake,
    AwaitSettings,
    AwaitResponse,
    Advertising,
    Ready,
}

pub(crate) async fn run_wire_spike(input: SpikeInput<'_>) -> io::Result<SpikeReport> {
    if input.endpoint.ip().is_multicast() || input.endpoint.ip().is_unspecified() {
        return Err(spike_error(
            io::ErrorKind::InvalidInput,
            "invalid endpoint address",
        ));
    }
    let bind_addr = if input.endpoint.is_ipv6() {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    };
    let socket = UdpSocket::bind(bind_addr).await?;
    socket.connect(input.endpoint).await?;
    let local = socket.local_addr()?;

    let (mut config, pin_failure) = build_quiche_config(input.identity, input.pin)?;
    let scid = rand::random::<[u8; quiche::MAX_CONN_ID_LEN]>();
    let dcid = rand::random::<[u8; quiche::MAX_CONN_ID_LEN]>();
    let scid = quiche::ConnectionId::from_ref(&scid);
    let dcid = quiche::ConnectionId::from_ref(&dcid);
    let mut conn = quiche::connect_with_dcid(
        Some(input.sni),
        &scid,
        &dcid,
        local,
        input.endpoint,
        &mut config,
    )
    .map_err(|e| io::Error::other(format!("MASQUE QUIC setup failed: {e}")))?;

    let mut send_buf = vec![0u8; 2048];
    let mut recv_buf = vec![0u8; 65535];
    let mut dgram_buf = vec![0u8; 4096];
    flush_send(&socket, &mut conn, &mut send_buf).await?;

    let started = Instant::now();
    let deadline = started + input.timeout;
    let mut stage = Stage::Handshake;
    let mut h3conn: Option<h3::Connection> = None;
    let mut peer_settings = Vec::new();
    let mut connect_stream = None;
    let mut status = 0u16;
    let mut capsule_protocol_echo = false;
    let route = route_advertisement_capsule();
    let mut route_offset = 0usize;
    let mut capsule_parser = CapsuleParser::new();
    let mut capsule_events = Vec::new();
    let mut handshake_ms = 0;
    let mut settings_ms = 0;
    let mut response_ms = 0;
    let mut route_ms = 0;
    let mut datagram_ms = 0;
    let mut effective_inner_mtu = 0usize;
    let mut dgram_budget = 0usize;
    let nonce = rand::random::<[u8; 16]>();
    let probe_source_port = 30_000 + u32::from(rand::random::<u16>()) % 20_000;
    let probe_packet = build_ipv4_udp_packet(
        input.source_ipv4,
        echo_ipv4(input.echo_target)?,
        probe_source_port as u16,
        input.echo_target.port(),
        &nonce,
    );
    let mut probe_payload = Vec::new();
    let mut probe_sent = false;
    let mut probe_received = false;
    let mut probe_send_attempts = 0u32;
    let mut last_probe_send: Option<Instant> = None;
    let mut ready_since: Option<Instant> = None;
    let mut datagrams_received = 0u32;
    let mut unknown_datagrams = 0u32;

    let loopback_settled = |ready_since: Option<Instant>| {
        !input.probe_enabled
            && ready_since.is_some_and(|at| at.elapsed() >= Duration::from_millis(500))
    };
    while Instant::now() < deadline && !probe_received && !loopback_settled(ready_since) {
        if pin_failure.mismatched() {
            return Err(spike_error(
                io::ErrorKind::PermissionDenied,
                "leaf pin mismatch",
            ));
        }
        if conn.is_closed() || conn.is_timed_out() {
            return Err(closed_error(&conn, pin_failure.mismatched()));
        }

        if conn.is_established() && h3conn.is_none() {
            if conn.application_proto() != b"h3" {
                return Err(spike_error(io::ErrorKind::InvalidData, "ALPN is not h3"));
            }
            handshake_ms = started.elapsed().as_millis();
            let mut h3_config = h3::Config::new()
                .map_err(|e| io::Error::other(format!("MASQUE H3 setup failed: {e}")))?;
            h3_config.enable_extended_connect(true);
            h3conn = Some(
                h3::Connection::with_transport(&mut conn, &h3_config)
                    .map_err(|e| io::Error::other(format!("MASQUE H3 setup failed: {e}")))?,
            );
            stage = Stage::AwaitSettings;
        }

        if let Some(h3) = h3conn.as_mut() {
            loop {
                match h3.poll(&mut conn) {
                    Ok((stream_id, h3::Event::Headers { list, .. })) => {
                        if Some(stream_id) != connect_stream {
                            return Err(spike_error(
                                io::ErrorKind::InvalidData,
                                "unexpected H3 response stream",
                            ));
                        }
                        let response_status = header_u16(&list, b":status").ok_or_else(|| {
                            spike_error(io::ErrorKind::InvalidData, "response has no status")
                        })?;
                        if (100..200).contains(&response_status) {
                            continue;
                        }
                        status = response_status;
                        capsule_protocol_echo = list.iter().any(|header| {
                            header.name().eq_ignore_ascii_case(b"capsule-protocol")
                                && header.value() == CAPSULE_PROTOCOL
                        });
                        if !(200..300).contains(&status) {
                            return Err(spike_error(
                                io::ErrorKind::PermissionDenied,
                                "CONNECT returned a non-2xx status",
                            ));
                        }
                        response_ms = started.elapsed().as_millis();
                        stage = Stage::Advertising;
                    }
                    Ok((stream_id, h3::Event::Data)) => {
                        if Some(stream_id) == connect_stream {
                            drain_capsules(
                                h3,
                                &mut conn,
                                stream_id,
                                &mut capsule_parser,
                                &mut capsule_events,
                            )?;
                        }
                    }
                    Ok((stream_id, h3::Event::Finished)) => {
                        if Some(stream_id) == connect_stream {
                            return Err(spike_error(
                                io::ErrorKind::ConnectionAborted,
                                "CONNECT stream finished",
                            ));
                        }
                    }
                    Ok((stream_id, h3::Event::Reset(_))) => {
                        if Some(stream_id) == connect_stream {
                            return Err(spike_error(
                                io::ErrorKind::ConnectionReset,
                                "CONNECT stream reset",
                            ));
                        }
                    }
                    Ok((_, h3::Event::GoAway)) => {
                        return Err(spike_error(
                            io::ErrorKind::ConnectionAborted,
                            "H3 GOAWAY before probe completion",
                        ));
                    }
                    Ok((_, h3::Event::PriorityUpdate)) => {}
                    Err(h3::Error::Done) => break,
                    Err(_) => {
                        return Err(spike_error(
                            io::ErrorKind::InvalidData,
                            "malformed H3 wire input",
                        ));
                    }
                }
            }

            if stage == Stage::AwaitSettings && h3.peer_settings_raw().is_some() {
                peer_settings = h3.peer_settings_raw().unwrap_or_default().to_vec();
                validate_peer_settings(h3, &conn, &peer_settings)?;
                settings_ms = started.elapsed().as_millis();
                let headers = connect_headers();
                let stream = loop {
                    match h3.send_request(&mut conn, &headers, false) {
                        Ok(stream) => break stream,
                        Err(h3::Error::StreamBlocked) => {
                            tokio::time::sleep(Duration::from_millis(1)).await;
                            flush_send(&socket, &mut conn, &mut send_buf).await?;
                            if Instant::now() >= deadline {
                                return Err(spike_error(
                                    io::ErrorKind::TimedOut,
                                    "handshake budget exhausted",
                                ));
                            }
                        }
                        Err(_) => {
                            return Err(spike_error(
                                io::ErrorKind::InvalidData,
                                "CONNECT request could not be sent",
                            ));
                        }
                    }
                };
                connect_stream = Some(stream);
                stage = Stage::AwaitResponse;
            }

            if stage == Stage::Advertising {
                while route_offset < route.len() {
                    match h3.send_body(
                        &mut conn,
                        connect_stream.expect("advertising implies connect stream"),
                        &route[route_offset..],
                        false,
                    ) {
                        Ok(written) => {
                            route_offset += written;
                            if written == 0 {
                                break;
                            }
                        }
                        Err(h3::Error::Done) => break,
                        Err(_) => {
                            return Err(spike_error(
                                io::ErrorKind::InvalidData,
                                "ROUTE_ADVERTISEMENT could not be sent",
                            ));
                        }
                    }
                }
                if route_offset == route.len() {
                    route_ms = started.elapsed().as_millis();
                    stage = Stage::Ready;
                    if ready_since.is_none() {
                        ready_since = Some(Instant::now());
                    }
                    let stream = connect_stream.expect("ready implies connect stream");
                    let budget = conn.dgram_max_writable_len().ok_or_else(|| {
                        spike_error(io::ErrorKind::InvalidData, "QUIC DATAGRAM unavailable")
                    })?;
                    dgram_budget = budget;
                    effective_inner_mtu = budget
                        .saturating_sub(varint_len(stream / 4))
                        .saturating_sub(varint_len(0));
                    probe_payload = encode_ip_datagram(stream, &probe_packet).map_err(|_| {
                        spike_error(
                            io::ErrorKind::InvalidInput,
                            "probe datagram encoding failed",
                        )
                    })?;
                }
            }
        }

        if input.probe_enabled && stage == Stage::Ready && !probe_payload.is_empty() {
            let should_send = !probe_sent
                || (!probe_received
                    && probe_send_attempts < 3
                    && last_probe_send.is_none_or(|at| at.elapsed() >= Duration::from_millis(700)));
            if should_send {
                match conn.dgram_send(&probe_payload) {
                    Ok(()) => {
                        probe_sent = true;
                        probe_send_attempts += 1;
                        last_probe_send = Some(Instant::now());
                    }
                    Err(quiche::Error::Done) => {}
                    Err(quiche::Error::BufferTooShort) => {
                        return Err(spike_error(
                            io::ErrorKind::InvalidInput,
                            "probe exceeds path DATAGRAM budget",
                        ));
                    }
                    Err(_) => {
                        return Err(spike_error(
                            io::ErrorKind::InvalidData,
                            "QUIC DATAGRAM send failed",
                        ));
                    }
                }
            }
        }

        while let Ok(n) = conn.dgram_recv(&mut dgram_buf) {
            datagrams_received += 1;
            match decode_ip_datagram(&dgram_buf[..n]) {
                Ok((stream, packet)) if Some(stream) == connect_stream => {
                    if udp_echo_matches(
                        packet,
                        input.source_ipv4,
                        echo_ipv4(input.echo_target)?,
                        probe_source_port as u16,
                        input.echo_target.port(),
                        &nonce,
                    ) {
                        probe_received = true;
                        datagram_ms = started.elapsed().as_millis();
                    }
                }
                _ => unknown_datagrams += 1,
            }
        }

        flush_send(&socket, &mut conn, &mut send_buf).await?;
        if probe_received {
            break;
        }

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let quic_wait = conn.timeout();
        let wait = quic_wait
            .unwrap_or_else(|| Duration::from_millis(20))
            .min(remaining);
        tokio::select! {
            result = socket.recv(&mut recv_buf) => {
                let n = result?;
                let info = quiche::RecvInfo { from: input.endpoint, to: local };
                if std::env::var_os("MEOW_MASQUE_SPIKE_DEBUG").is_some() {
                    eprintln!("spike quic input bytes={n} established={} closed={} local_err={:?} peer_err={:?}", conn.is_established(), conn.is_closed(), conn.local_error().map(|e| e.error_code), conn.peer_error().map(|e| e.error_code));
                }
                match conn.recv(&mut recv_buf[..n], info) {
                    Ok(_) => {}
                    Err(e) => {
                        if std::env::var_os("MEOW_MASQUE_SPIKE_DEBUG").is_some() {
                            eprintln!("spike quic input rejected error={e}");
                        }
                        return Err(spike_error(io::ErrorKind::InvalidData, "QUIC packet input failed"));
                    }
                }
            }
            () = tokio::time::sleep(wait) => {
                if quic_wait.is_some() && quic_wait <= Some(remaining) {
                    conn.on_timeout();
                }
            }
        }
        flush_send(&socket, &mut conn, &mut send_buf).await?;
    }

    let loopback_done = !input.probe_enabled && stage == Stage::Ready;
    if !probe_received && !loopback_done {
        if pin_failure.mismatched() {
            return Err(spike_error(
                io::ErrorKind::PermissionDenied,
                "leaf pin mismatch",
            ));
        }
        return Err(match stage {
            Stage::Handshake => spike_error(io::ErrorKind::TimedOut, "QUIC handshake timed out"),
            Stage::AwaitSettings => spike_error(io::ErrorKind::TimedOut, "H3 SETTINGS timed out"),
            Stage::AwaitResponse => {
                spike_error(io::ErrorKind::TimedOut, "CONNECT response timed out")
            }
            Stage::Advertising => {
                spike_error(io::ErrorKind::TimedOut, "ROUTE_ADVERTISEMENT timed out")
            }
            Stage::Ready => spike_error(io::ErrorKind::TimedOut, "UDP probe echo timed out"),
        });
    }

    Ok(SpikeReport {
        handshake_ms,
        settings_ms,
        response_ms,
        route_ms,
        datagram_ms,
        status,
        capsule_protocol_echo,
        peer_settings,
        initial_scid_len: quiche::MAX_CONN_ID_LEN,
        original_dcid_len: quiche::MAX_CONN_ID_LEN,
        dgram_budget,
        effective_inner_mtu,
        ipv4_capable: effective_inner_mtu >= 576,
        ipv6_capable: effective_inner_mtu >= 1280,
        datagrams_sent: probe_send_attempts,
        datagrams_received,
        capsules_received: capsule_events.len(),
        unknown_datagrams,
    })
}

fn spike_error(kind: io::ErrorKind, reason: &'static str) -> io::Error {
    io::Error::new(kind, reason)
}

async fn flush_send(
    socket: &UdpSocket,
    conn: &mut quiche::Connection,
    out: &mut [u8],
) -> io::Result<()> {
    loop {
        let (written, info) = match conn.send(out) {
            Ok(value) => value,
            Err(quiche::Error::Done) => return Ok(()),
            Err(_) => return Err(spike_error(io::ErrorKind::Other, "QUIC output failed")),
        };
        let _ = info;
        if std::env::var_os("MEOW_MASQUE_SPIKE_DEBUG").is_some() {
            eprintln!("spike quic output bytes={written}");
        }
        socket.send(&out[..written]).await?;
    }
}

fn connect_headers() -> Vec<h3::Header> {
    vec![
        h3::Header::new(b":method", b"CONNECT"),
        h3::Header::new(b":scheme", b"https"),
        h3::Header::new(b":authority", CONNECT_AUTHORITY),
        h3::Header::new(b":path", CONNECT_PATH),
        h3::Header::new(b":protocol", CONNECT_PROTOCOL),
        h3::Header::new(b"capsule-protocol", CAPSULE_PROTOCOL),
    ]
}

fn validate_peer_settings(
    h3conn: &h3::Connection,
    conn: &quiche::Connection,
    raw: &[(u64, u64)],
) -> io::Result<()> {
    let draft = raw
        .iter()
        .find(|(id, _)| *id == H3_DATAGRAM_DRAFT_SETTING)
        .map(|(_, v)| *v);
    let final_ = raw
        .iter()
        .find(|(id, _)| *id == H3_DATAGRAM_FINAL_SETTING)
        .map(|(_, v)| *v);
    if draft.is_some() && final_.is_some() && draft != final_ {
        return Err(spike_error(
            io::ErrorKind::InvalidData,
            "conflicting H3 DATAGRAM settings",
        ));
    }
    if draft.or(final_) != Some(1)
        || !h3conn.extended_connect_enabled_by_peer()
        || !h3conn.dgram_enabled_by_peer(conn)
    {
        return Err(spike_error(
            io::ErrorKind::InvalidData,
            "peer lacks Extended CONNECT or DATAGRAM",
        ));
    }
    Ok(())
}

fn header_u16(headers: &[h3::Header], name: &[u8]) -> Option<u16> {
    headers
        .iter()
        .find(|header| header.name() == name)
        .and_then(|header| std::str::from_utf8(header.value()).ok())
        .and_then(|value| value.parse().ok())
}

fn drain_capsules(
    h3: &mut h3::Connection,
    conn: &mut quiche::Connection,
    stream: u64,
    parser: &mut CapsuleParser,
    events: &mut Vec<super::wire::CapsuleEvent>,
) -> io::Result<()> {
    let mut body = [0u8; 4096];
    loop {
        match h3.recv_body(conn, stream, &mut body) {
            Ok(n) => parser
                .feed(&body[..n], events)
                .map_err(|_| spike_error(io::ErrorKind::InvalidData, "malformed capsule"))?,
            Err(h3::Error::Done) => return Ok(()),
            Err(_) => {
                return Err(spike_error(
                    io::ErrorKind::InvalidData,
                    "CONNECT body read failed",
                ));
            }
        }
    }
}

fn varint_len(value: u64) -> usize {
    match value {
        0..=63 => 1,
        64..=16_383 => 2,
        16_384..=1_073_741_823 => 4,
        _ => 8,
    }
}

fn echo_ipv4(target: SocketAddr) -> io::Result<Ipv4Addr> {
    match target.ip() {
        IpAddr::V4(ip) => Ok(ip),
        IpAddr::V6(_) => Err(spike_error(
            io::ErrorKind::InvalidInput,
            "spike probe requires an IPv4 echo target",
        )),
    }
}

fn build_ipv4_udp_packet(
    source: Ipv4Addr,
    destination: Ipv4Addr,
    source_port: u16,
    destination_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let total_len = 20 + udp_len;
    let mut packet = Vec::with_capacity(total_len);
    packet.extend_from_slice(&[0x45, 0]);
    packet.extend_from_slice(&(total_len as u16).to_be_bytes());
    packet.extend_from_slice(&rand::random::<u16>().to_be_bytes());
    packet.extend_from_slice(&0x4000u16.to_be_bytes());
    packet.extend_from_slice(&[64, 17]);
    packet.extend_from_slice(&[0, 0]);
    packet.extend_from_slice(&source.octets());
    packet.extend_from_slice(&destination.octets());
    let checksum = internet_checksum(&packet);
    packet[10..12].copy_from_slice(&checksum.to_be_bytes());
    packet.extend_from_slice(&source_port.to_be_bytes());
    packet.extend_from_slice(&destination_port.to_be_bytes());
    packet.extend_from_slice(&(udp_len as u16).to_be_bytes());
    packet.extend_from_slice(&[0, 0]);
    packet.extend_from_slice(payload);
    let mut pseudo = Vec::with_capacity(12 + udp_len + 1);
    pseudo.extend_from_slice(&source.octets());
    pseudo.extend_from_slice(&destination.octets());
    pseudo.extend_from_slice(&[0, 17]);
    pseudo.extend_from_slice(&(udp_len as u16).to_be_bytes());
    pseudo.extend_from_slice(&packet[20..]);
    let udp_sum = internet_checksum(&pseudo);
    let sum_at = 20 + 6;
    packet[sum_at..sum_at + 2].copy_from_slice(&udp_sum.to_be_bytes());
    packet
}

fn udp_echo_matches(
    packet: &[u8],
    local: Ipv4Addr,
    echo: Ipv4Addr,
    local_port: u16,
    echo_port: u16,
    payload: &[u8],
) -> bool {
    if packet.len() < 28 || packet[0] >> 4 != 4 || packet[0] & 0x0f < 5 {
        return false;
    }
    let ihl = usize::from(packet[0] & 0x0f) * 4;
    if packet.len() < ihl + 8 || packet[9] != 17 {
        return false;
    }
    let total = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if total != packet.len() {
        return false;
    }
    if Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]) != echo
        || Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]) != local
    {
        return false;
    }
    let source_port = u16::from_be_bytes([packet[ihl], packet[ihl + 1]]);
    let destination_port = u16::from_be_bytes([packet[ihl + 2], packet[ihl + 3]]);
    let udp_len = usize::from(u16::from_be_bytes([packet[ihl + 4], packet[ihl + 5]]));
    source_port == echo_port
        && destination_port == local_port
        && udp_len >= 8
        && ihl + udp_len == packet.len()
        && &packet[ihl + 8..] == payload
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let (chunks, remainder) = data.as_chunks::<2>();
    for chunk in chunks {
        sum += u32::from(u16::from_be_bytes(*chunk));
    }
    if let [last] = remainder {
        sum += u32::from(*last) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn closed_error(conn: &quiche::Connection, pin_mismatch: bool) -> io::Error {
    if pin_mismatch {
        return spike_error(io::ErrorKind::PermissionDenied, "leaf pin mismatch");
    }
    if conn.is_timed_out() {
        return spike_error(io::ErrorKind::TimedOut, "QUIC handshake timed out");
    }
    spike_error(io::ErrorKind::ConnectionAborted, "QUIC connection closed")
}

#[cfg(test)]
pub(crate) struct RegisteredSpike {
    pub(crate) identity: ClientIdentity,
    pub(crate) pin: ServerPin,
    pub(crate) wrong_pin: ServerPin,
    pub(crate) endpoint: SocketAddr,
    pub(crate) source_ipv4: Ipv4Addr,
}

#[cfg(test)]
pub(crate) async fn run_registered_spike(
    path: &str,
    echo_target: SocketAddr,
) -> io::Result<Vec<SpikeReport>> {
    let registered = load_registered(path)?;
    let mut reports = Vec::new();
    for _ in 0..3 {
        reports.push(
            run_wire_spike(SpikeInput {
                endpoint: registered.endpoint,
                sni: "consumer-masque.cloudflareclient.com",
                identity: &registered.identity,
                pin: &registered.pin,
                source_ipv4: registered.source_ipv4,
                echo_target,
                timeout: Duration::from_secs(12),
                probe_enabled: true,
            })
            .await?,
        );
    }
    let wrong = run_wire_spike(SpikeInput {
        endpoint: registered.endpoint,
        sni: "consumer-masque.cloudflareclient.com",
        identity: &registered.identity,
        pin: &registered.wrong_pin,
        source_ipv4: registered.source_ipv4,
        echo_target,
        timeout: Duration::from_secs(5),
        probe_enabled: true,
    })
    .await;
    if wrong.is_ok() {
        return Err(spike_error(
            io::ErrorKind::PermissionDenied,
            "wrong-pin control unexpectedly connected",
        ));
    }
    Ok(reports)
}

#[cfg(test)]
fn load_registered(path: &str) -> io::Result<RegisteredSpike> {
    let text = std::fs::read_to_string(path)?;
    let value: serde_json::Value = serde_json::from_str(&text)
        .map_err(|_| spike_error(io::ErrorKind::InvalidInput, "invalid spike credential JSON"))?;
    let get_str = |name: &str| -> io::Result<&str> {
        value.get(name).and_then(|v| v.as_str()).ok_or_else(|| {
            spike_error(
                io::ErrorKind::InvalidInput,
                "missing spike credential field",
            )
        })
    };
    let identity =
        ClientIdentity::parse_base64(get_str("private_key_sec1_b64")?).map_err(key_error)?;
    let pin = ServerPin::parse_base64(get_str("server_public_spki_b64")?).map_err(key_error)?;
    let wrong_pin =
        ServerPin::parse_base64(get_str("client_public_spki_b64")?).map_err(key_error)?;
    let endpoint = value
        .get("endpoint")
        .and_then(|v| v.get("v4"))
        .and_then(|v| v.as_str())
        .ok_or_else(|| spike_error(io::ErrorKind::InvalidInput, "missing endpoint field"))?;
    let endpoint = parse_registered_endpoint(endpoint)?;
    let ip = get_str("ip")?;
    let ip = ip.split('/').next().unwrap_or(ip);
    let source_ipv4: Ipv4Addr = ip
        .parse()
        .map_err(|_| spike_error(io::ErrorKind::InvalidInput, "invalid assigned IPv4"))?;
    Ok(RegisteredSpike {
        identity,
        pin,
        wrong_pin,
        endpoint,
        source_ipv4,
    })
}

#[cfg(test)]
fn parse_registered_endpoint(raw: &str) -> io::Result<SocketAddr> {
    let host = raw.strip_suffix(":0").unwrap_or(raw);
    let ip: Ipv4Addr = host.parse().map_err(|_| {
        spike_error(
            io::ErrorKind::InvalidInput,
            "spike endpoint must be IPv4 literal",
        )
    })?;
    let port_text = std::env::var("MEOW_MASQUE_SPIKE_PORT")
        .expect("MEOW_MASQUE_SPIKE_PORT must name the operator-chosen endpoint port");
    let port: u16 = port_text
        .parse()
        .map_err(|_| spike_error(io::ErrorKind::InvalidInput, "invalid spike endpoint port"))?;
    Ok(SocketAddr::new(IpAddr::V4(ip), port))
}

#[cfg(test)]
fn key_error(error: KeyParseError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, error.reason())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::ToSocketAddrs;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "real Cloudflare WARP wire spike; requires explicit local credentials"]
    async fn masque_wire_spike() {
        let path = std::env::var("MEOW_MASQUE_SPIKE_CONFIG")
            .expect("MEOW_MASQUE_SPIKE_CONFIG must name a private credential file");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "spike credential file must be 0600");
        }
        let target_text = std::env::var("MEOW_MASQUE_SPIKE_UDP_ECHO")
            .expect("MEOW_MASQUE_SPIKE_UDP_ECHO must name the authorized UDP echo endpoint");
        let target = target_text
            .to_socket_addrs()
            .unwrap()
            .next()
            .expect("echo endpoint resolves");
        let reports = run_registered_spike(&path, target).await.unwrap();
        assert_eq!(reports.len(), 3);
        for (idx, report) in reports.iter().enumerate() {
            let mut value = report.sanitized_json();
            value["round"] = json!(idx + 1);
            println!(
                "MASQUE_WIRE_SPIKE {}",
                serde_json::to_string(&value).unwrap()
            );
            assert_eq!(report.initial_scid_len, 20);
            assert_eq!(report.original_dcid_len, 20);
            assert!((200..300).contains(&report.status));
            assert!(report
                .peer_settings
                .iter()
                .any(|(id, value)| (*id == 0x276 || *id == 0x33) && *value == 1));
            assert!(report.datagrams_sent >= 1);
            assert!(report.datagrams_received >= 1);
        }
    }
}
