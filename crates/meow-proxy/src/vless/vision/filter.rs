//! Incremental inner-TLS recognition for Vision server roles.
//!
//! Uplink scanning only needs to recognize a TLS ClientHello prefix. Downlink
//! scanning follows TLS record and handshake boundaries across arbitrary
//! chunking, buffers the ServerHello body into a fixed stack scratch (zero
//! heap allocation), and parses the exact ServerHello wire layout.

use super::codec::{
    TlsRecordVersion, TLS13_CIPHER_SUITES, TLS_CLIENT_HELLO, TLS_FILTER_PACKETS, TLS_HANDSHAKE,
    TLS_MAJOR, TLS_SERVER_HELLO,
};

const TLS_VERSION_1_2: u16 = 0x0303;
const TLS_VERSION_1_3: u16 = 0x0304;
const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
const SERVER_HELLO_MIN_LEN: usize = 2 + 32 + 1 + 2 + 1;
/// Largest ServerHello body buffered on the stack — comfortably covers TLS 1.3
/// ServerHellos including post-quantum hybrid key shares and extensions without
/// heap allocation.
const MAX_SERVER_HELLO_BODY: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ServerHelloOutcome {
    tls13_supported: bool,
    record_version: Option<TlsRecordVersion>,
    cipher: Option<u16>,
}

const INVALID_SERVER_HELLO: ServerHelloOutcome = ServerHelloOutcome {
    tls13_supported: false,
    record_version: None,
    cipher: None,
};

/// Parse a complete ServerHello handshake body slice and validate the exact
/// extensions-vector layout (no raw substring scans).
fn parse_server_hello_body(body: &[u8]) -> ServerHelloOutcome {
    if body.len() < SERVER_HELLO_MIN_LEN {
        return INVALID_SERVER_HELLO;
    }
    let server_version = u16::from_be_bytes([body[0], body[1]]);
    let session_id_len = usize::from(body[34]);
    if session_id_len > 32 {
        return INVALID_SERVER_HELLO;
    }
    let after_sid = 35 + session_id_len;
    if body.len() < after_sid + 3 {
        return INVALID_SERVER_HELLO;
    }
    let cipher = u16::from_be_bytes([body[after_sid], body[after_sid + 1]]);
    let compression = body[after_sid + 2];
    let mut pos = after_sid + 3;

    let mut supported_versions_seen = false;
    let mut supported_versions_tls13 = false;
    let mut supported_versions_duplicate = false;

    if pos != body.len() {
        if body.len() - pos < 2 {
            return INVALID_SERVER_HELLO;
        }
        let ext_len = usize::from(u16::from_be_bytes([body[pos], body[pos + 1]]));
        pos += 2;
        if pos + ext_len != body.len() {
            return INVALID_SERVER_HELLO;
        }
        while pos < body.len() {
            if body.len() - pos < 4 {
                return INVALID_SERVER_HELLO;
            }
            let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
            let val_len = usize::from(u16::from_be_bytes([body[pos + 2], body[pos + 3]]));
            pos += 4;
            if body.len() - pos < val_len {
                return INVALID_SERVER_HELLO;
            }
            if ext_type == EXT_SUPPORTED_VERSIONS {
                if supported_versions_seen {
                    supported_versions_duplicate = true;
                }
                supported_versions_seen = true;
                // RFC 8446 §4.2.1: in ServerHello the payload is the 2-byte
                // selected_version directly, not the ClientHello vector.
                if val_len == 2 && u16::from_be_bytes([body[pos], body[pos + 1]]) == TLS_VERSION_1_3
                {
                    supported_versions_tls13 = true;
                }
            }
            pos += val_len;
        }
    }

    let structurally_valid = server_version == TLS_VERSION_1_2 && compression == 0;
    let tls13_supported = structurally_valid
        && supported_versions_seen
        && supported_versions_tls13
        && !supported_versions_duplicate;
    let record_version = if tls13_supported {
        Some(TlsRecordVersion::Tls13)
    } else if structurally_valid && !supported_versions_seen {
        Some(TlsRecordVersion::Tls12)
    } else {
        None
    };
    ServerHelloOutcome {
        tls13_supported,
        record_version,
        cipher: Some(cipher),
    }
}

/// Fixed-size prefix recognizer for client uplink TLS ClientHello records
/// (`16 03 ?? ?? ?? 01`).
struct ClientHelloSniffer {
    prefix: [u8; 6],
    len: usize,
    found: bool,
}

impl ClientHelloSniffer {
    fn new() -> Self {
        Self {
            prefix: [0; 6],
            len: 0,
            found: false,
        }
    }

    fn definitely_not_tls(&self) -> bool {
        (self.len >= 1 && self.prefix[0] != TLS_HANDSHAKE)
            || (self.len >= 2 && self.prefix[1] != TLS_MAJOR)
            || (self.len == self.prefix.len() && !self.found)
    }

    fn feed(&mut self, chunk: &[u8]) {
        if self.found || self.len == self.prefix.len() {
            return;
        }
        let take = (self.prefix.len() - self.len).min(chunk.len());
        self.prefix[self.len..self.len + take].copy_from_slice(&chunk[..take]);
        self.len += take;
        if self.len == self.prefix.len()
            && self.prefix[0] == TLS_HANDSHAKE
            && self.prefix[1] == TLS_MAJOR
            && self.prefix[5] == TLS_CLIENT_HELLO
        {
            self.found = true;
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecordStep {
    Header,
    Body,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HandshakeStep {
    Header,
    ServerHelloBody,
    SkipBody,
}

/// Record-aligned downlink scanner that follows TLS record and handshake
/// message boundaries across arbitrary fragmentation and parses the first
/// ServerHello using a fixed stack buffer.
struct ServerStreamScanner {
    rec_step: RecordStep,
    rec_header: [u8; 5],
    rec_header_len: usize,
    rec_remaining: usize,

    hs_step: HandshakeStep,
    hs_header: [u8; 4],
    hs_header_len: usize,
    hs_msg_len: usize,
    hs_msg_pos: usize,

    sh_body: [u8; MAX_SERVER_HELLO_BODY],
    sh_overflow: bool,
    serverhello_seen: bool,
    serverhello_decided: bool,
    pending_outcome: Option<ServerHelloOutcome>,
    emitted_outcome: Option<ServerHelloOutcome>,
}

impl ServerStreamScanner {
    fn new() -> Self {
        Self {
            rec_step: RecordStep::Header,
            rec_header: [0; 5],
            rec_header_len: 0,
            rec_remaining: 0,
            hs_step: HandshakeStep::Header,
            hs_header: [0; 4],
            hs_header_len: 0,
            hs_msg_len: 0,
            hs_msg_pos: 0,
            sh_body: [0; MAX_SERVER_HELLO_BODY],
            sh_overflow: false,
            serverhello_seen: false,
            serverhello_decided: false,
            pending_outcome: None,
            emitted_outcome: None,
        }
    }

    fn record_is_handshake(&self) -> bool {
        self.rec_header[0] == TLS_HANDSHAKE && self.rec_header[1] == TLS_MAJOR
    }

    fn reset_handshake_msg(&mut self) {
        self.hs_step = HandshakeStep::Header;
        self.hs_header_len = 0;
        self.hs_msg_len = 0;
        self.hs_msg_pos = 0;
        self.sh_overflow = false;
    }

    fn decide(&mut self, outcome: ServerHelloOutcome) {
        if !self.serverhello_decided {
            self.serverhello_decided = true;
            self.pending_outcome = Some(outcome);
        }
    }

    fn abort_open_handshake(&mut self) {
        if !self.serverhello_decided && self.hs_step == HandshakeStep::ServerHelloBody {
            self.decide(INVALID_SERVER_HELLO);
        }
        self.reset_handshake_msg();
    }

    fn feed_handshake_slice(&mut self, mut slice: &[u8]) {
        while !slice.is_empty() && !self.serverhello_decided {
            match self.hs_step {
                HandshakeStep::Header => {
                    let take = (4 - self.hs_header_len).min(slice.len());
                    self.hs_header[self.hs_header_len..self.hs_header_len + take]
                        .copy_from_slice(&slice[..take]);
                    self.hs_header_len += take;
                    slice = &slice[take..];
                    if self.hs_header_len < 4 {
                        break;
                    }
                    let msg_type = self.hs_header[0];
                    self.hs_msg_len = ((self.hs_header[1] as usize) << 16)
                        | ((self.hs_header[2] as usize) << 8)
                        | self.hs_header[3] as usize;
                    self.hs_msg_pos = 0;
                    if msg_type == TLS_SERVER_HELLO {
                        self.serverhello_seen = true;
                        if self.hs_msg_len == 0 {
                            self.decide(INVALID_SERVER_HELLO);
                            self.reset_handshake_msg();
                        } else {
                            self.sh_overflow = self.hs_msg_len > MAX_SERVER_HELLO_BODY;
                            self.hs_step = HandshakeStep::ServerHelloBody;
                        }
                    } else if self.hs_msg_len == 0 {
                        self.reset_handshake_msg();
                    } else {
                        self.hs_step = HandshakeStep::SkipBody;
                    }
                }
                HandshakeStep::ServerHelloBody => {
                    let take = (self.hs_msg_len - self.hs_msg_pos).min(slice.len());
                    if !self.sh_overflow {
                        self.sh_body[self.hs_msg_pos..self.hs_msg_pos + take]
                            .copy_from_slice(&slice[..take]);
                    }
                    self.hs_msg_pos += take;
                    slice = &slice[take..];
                    if self.hs_msg_pos == self.hs_msg_len {
                        let outcome = if self.sh_overflow {
                            INVALID_SERVER_HELLO
                        } else {
                            parse_server_hello_body(&self.sh_body[..self.hs_msg_len])
                        };
                        self.decide(outcome);
                        self.reset_handshake_msg();
                    }
                }
                HandshakeStep::SkipBody => {
                    let take = (self.hs_msg_len - self.hs_msg_pos).min(slice.len());
                    self.hs_msg_pos += take;
                    slice = &slice[take..];
                    if self.hs_msg_pos == self.hs_msg_len {
                        self.reset_handshake_msg();
                    }
                }
            }
        }
    }

    fn finish_record(&mut self) -> bool {
        self.rec_step = RecordStep::Header;
        self.rec_header_len = 0;
        self.rec_remaining = 0;
        if let Some(outcome) = self.pending_outcome.take() {
            self.emitted_outcome = Some(outcome);
            true
        } else {
            false
        }
    }

    fn feed(&mut self, chunk: &[u8]) -> Option<usize> {
        let mut serverhello_end = None;
        let mut pos = 0;
        while pos < chunk.len() {
            match self.rec_step {
                RecordStep::Header => {
                    let take = (5 - self.rec_header_len).min(chunk.len() - pos);
                    self.rec_header[self.rec_header_len..self.rec_header_len + take]
                        .copy_from_slice(&chunk[pos..pos + take]);
                    self.rec_header_len += take;
                    pos += take;
                    if self.rec_header_len == 5 {
                        self.rec_remaining =
                            u16::from_be_bytes([self.rec_header[3], self.rec_header[4]]) as usize;
                        if !self.record_is_handshake() {
                            self.abort_open_handshake();
                        }
                        if self.rec_remaining == 0 {
                            if self.finish_record() {
                                serverhello_end = Some(pos);
                            }
                        } else {
                            self.rec_step = RecordStep::Body;
                        }
                    }
                }
                RecordStep::Body => {
                    let take = self.rec_remaining.min(chunk.len() - pos);
                    if self.record_is_handshake() {
                        self.feed_handshake_slice(&chunk[pos..pos + take]);
                    }
                    self.rec_remaining -= take;
                    pos += take;
                    if self.rec_remaining == 0 && self.finish_record() {
                        serverhello_end = Some(pos);
                    }
                }
            }
        }
        serverhello_end
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ServerHelloObservation {
    pub(crate) end: usize,
    pub(crate) version: Option<TlsRecordVersion>,
    pub(crate) direct_cipher: bool,
}

/// TLS detection state shared by both directions of one Vision connection.
/// The packet budget is deliberately shared, matching xray's single
/// `NumberOfPacketToFilter` counter: uplink and downlink non-empty chunks
/// both decrement it.
pub(crate) struct TlsInspector {
    packets_left: usize,
    is_tls: bool,
    is_tls12_or_above: bool,
    enable_xtls: bool,
    #[cfg(test)]
    cipher: u16,
    client_sniffer: ClientHelloSniffer,
    server_stream: ServerStreamScanner,
}

impl TlsInspector {
    pub(crate) fn new() -> Self {
        Self {
            packets_left: TLS_FILTER_PACKETS,
            is_tls: false,
            is_tls12_or_above: false,
            enable_xtls: false,
            #[cfg(test)]
            cipher: 0,
            client_sniffer: ClientHelloSniffer::new(),
            server_stream: ServerStreamScanner::new(),
        }
    }

    pub(crate) fn packets_left(&self) -> usize {
        self.packets_left
    }

    pub(crate) fn is_tls(&self) -> bool {
        self.is_tls
    }

    pub(crate) fn is_tls12_or_above(&self) -> bool {
        self.is_tls12_or_above
    }

    pub(crate) fn enable_xtls(&self) -> bool {
        self.enable_xtls
    }

    pub(crate) fn client_definitely_not_tls(&self) -> bool {
        self.client_sniffer.definitely_not_tls()
    }

    /// Count one opaque non-empty packet without hello recognition.  XUDP
    /// uses this: its payload may coincidentally look like TLS records, but
    /// Vision must never use that payload as DIRECT evidence.
    pub(crate) fn observe_opaque_packet(&mut self, chunk: &[u8]) {
        if !chunk.is_empty() && self.packets_left > 0 {
            self.packets_left -= 1;
        }
    }

    pub(crate) fn observe_client_stream(&mut self, chunk: &[u8]) {
        // Once a TLS ClientHello prefix has been recognized, additional
        // fragmented uplink chunks must not burn the shared budget before
        // the server's ServerHello arrives on the downlink.
        if chunk.is_empty() || self.packets_left == 0 || self.client_sniffer.found {
            return;
        }
        self.packets_left -= 1;
        self.client_sniffer.feed(chunk);
        if self.client_sniffer.found {
            self.is_tls = true;
        }
    }

    /// Observe downlink bytes.  A returned observation carries the end of the
    /// record containing the first ServerHello decision plus the version and
    /// cipher eligibility identified from that same ServerHello.
    pub(crate) fn observe_server_stream(&mut self, chunk: &[u8]) -> Option<ServerHelloObservation> {
        if chunk.is_empty() || self.packets_left == 0 {
            return None;
        }
        self.packets_left -= 1;
        let serverhello_end = self.server_stream.feed(chunk);
        if self.server_stream.serverhello_seen {
            self.is_tls = true;
            self.is_tls12_or_above = true;
        }
        let outcome = self.server_stream.emitted_outcome.take();
        if let Some(outcome) = outcome {
            #[cfg(test)]
            {
                self.cipher = outcome.cipher.unwrap_or(0);
            }
            if outcome.tls13_supported
                && outcome
                    .cipher
                    .is_some_and(|cipher| TLS13_CIPHER_SUITES.contains(&cipher))
            {
                self.enable_xtls = true;
            }
            self.packets_left = 0;
        }
        serverhello_end.map(|end| {
            let (version, direct_cipher) = outcome.map_or((None, false), |outcome| {
                (
                    outcome.record_version,
                    outcome.tls13_supported
                        && outcome
                            .cipher
                            .is_some_and(|cipher| TLS13_CIPHER_SUITES.contains(&cipher)),
                )
            });
            ServerHelloObservation {
                end,
                version,
                direct_cipher,
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn golden_serverhello() -> Vec<u8> {
        let hex = "16030300520200004e0303000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f1302000006002b00020304";
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    fn extension(ext_type: u16, body: &[u8]) -> Vec<u8> {
        let mut out = ext_type.to_be_bytes().to_vec();
        out.extend_from_slice(&(body.len() as u16).to_be_bytes());
        out.extend_from_slice(body);
        out
    }

    fn serverhello_record(
        session_id: &[u8],
        cipher: u16,
        extensions_vector: Option<&[u8]>,
    ) -> Vec<u8> {
        let mut body = TLS_VERSION_1_2.to_be_bytes().to_vec();
        body.extend_from_slice(&[0x11; 32]);
        body.push(session_id.len() as u8);
        body.extend_from_slice(session_id);
        body.extend_from_slice(&cipher.to_be_bytes());
        body.push(0);
        if let Some(extensions) = extensions_vector {
            body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
            body.extend_from_slice(extensions);
        }

        let handshake_len = 4 + body.len();
        let mut record = vec![
            TLS_HANDSHAKE,
            TLS_MAJOR,
            TLS_MAJOR,
            (handshake_len >> 8) as u8,
            handshake_len as u8,
            TLS_SERVER_HELLO,
        ];
        record.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..4]);
        record.extend_from_slice(&body);
        record
    }

    #[test]
    fn serverhello_golden_cipher_and_extensions_across_single_bytes() {
        let hello = golden_serverhello();
        for split_a in 0..hello.len() {
            for split_b in split_a..hello.len() {
                let mut inspector = TlsInspector::new();
                inspector.observe_server_stream(&hello[..split_a]);
                inspector.observe_server_stream(&hello[split_a..split_b]);
                inspector.observe_server_stream(&hello[split_b..]);
                assert!(
                    inspector.enable_xtls(),
                    "split {split_a}/{split_b} must not lose the extension parse"
                );
                assert_eq!(inspector.cipher, 0x1302);
                assert_eq!(inspector.packets_left(), 0);
            }
        }
    }

    #[test]
    fn tls12_serverhello_without_supported_versions_does_not_enable_direct() {
        let hello = serverhello_record(&[], 0x1301, None);
        let mut inspector = TlsInspector::new();
        let observation = inspector.observe_server_stream(&hello).unwrap();
        assert_eq!(observation.end, hello.len());
        assert_eq!(observation.version, Some(TlsRecordVersion::Tls12));
        assert!(!observation.direct_cipher);
        assert!(inspector.is_tls12_or_above());
        assert!(!inspector.enable_xtls());
        assert_eq!(inspector.packets_left(), 0);
    }

    #[test]
    fn tls13_version_is_independent_of_direct_cipher_eligibility() {
        let vector = extension(EXT_SUPPORTED_VERSIONS, &[0x03, 0x04]);
        for (cipher, direct) in [(0x1301, true), (0x1305, false)] {
            let hello = serverhello_record(&[], cipher, Some(&vector));
            let mut inspector = TlsInspector::new();
            let observation = inspector.observe_server_stream(&hello).unwrap();
            assert_eq!(observation.version, Some(TlsRecordVersion::Tls13));
            assert_eq!(observation.direct_cipher, direct);
            assert_eq!(inspector.enable_xtls(), direct);
        }
    }

    #[test]
    fn magic_bytes_in_random_or_session_id_are_not_extension_evidence() {
        let magic = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];

        let mut random_hello = serverhello_record(&[], 0x1301, Some(&[]));
        random_hello[11..17].copy_from_slice(&magic);
        let mut inspector = TlsInspector::new();
        inspector.observe_server_stream(&random_hello);
        assert!(inspector.is_tls12_or_above());
        assert!(!inspector.enable_xtls());

        let mut session_id = [0u8; 32];
        session_id[..magic.len()].copy_from_slice(&magic);
        let session_hello = serverhello_record(&session_id, 0x1301, Some(&[]));
        let mut inspector = TlsInspector::new();
        inspector.observe_server_stream(&session_hello);
        assert!(inspector.is_tls12_or_above());
        assert!(!inspector.enable_xtls());
    }

    #[test]
    fn unrelated_extensions_are_walked_to_find_supported_versions() {
        let mut vector = extension(0x0015, &[1, 2, 3, 4]);
        vector.extend_from_slice(&extension(EXT_SUPPORTED_VERSIONS, &[0x03, 0x04]));
        vector.extend_from_slice(&extension(0x0033, &[0xaa; 36]));
        let hello = serverhello_record(&[0x22; 32], 0x1302, Some(&vector));
        let mut inspector = TlsInspector::new();
        let split = hello.len() - 3;
        inspector.observe_server_stream(&hello[..split]);
        inspector.observe_server_stream(&hello[split..]);
        assert!(inspector.enable_xtls());
        assert_eq!(inspector.cipher, 0x1302);
    }

    #[test]
    fn duplicate_supported_versions_is_rejected() {
        let one = extension(EXT_SUPPORTED_VERSIONS, &[0x03, 0x04]);
        let mut vector = one.clone();
        vector.extend_from_slice(&one);
        let hello = serverhello_record(&[], 0x1301, Some(&vector));
        let mut inspector = TlsInspector::new();
        let observation = inspector.observe_server_stream(&hello).unwrap();
        assert_eq!(observation.version, None);
        assert!(inspector.is_tls12_or_above());
        assert!(!inspector.enable_xtls());
        assert_eq!(inspector.packets_left(), 0);
    }

    #[test]
    fn malformed_extension_lengths_are_inconclusive_not_positive_evidence() {
        let mut vector = extension(EXT_SUPPORTED_VERSIONS, &[0x03, 0x04]);
        // The extension header claims four payload bytes while the vector
        // ends after two: a hard overrun in a real extension walk.
        vector[3] = 4;
        let hello = serverhello_record(&[], 0x1301, Some(&vector));
        let mut inspector = TlsInspector::new();
        inspector.observe_server_stream(&hello);
        assert!(inspector.is_tls12_or_above());
        assert!(!inspector.enable_xtls());
        assert_eq!(inspector.packets_left(), 0);

        // The ClientHello length-prefixed form is not the ServerHello form.
        let vector = extension(EXT_SUPPORTED_VERSIONS, &[0x02, 0x03, 0x04]);
        let hello = serverhello_record(&[], 0x1301, Some(&vector));
        let mut inspector = TlsInspector::new();
        inspector.observe_server_stream(&hello);
        assert!(!inspector.enable_xtls());
    }

    #[test]
    fn serverhello_handshake_may_be_fragmented_across_tls_records() {
        let hello = serverhello_record(
            &[0x22; 32],
            0x1301,
            Some(&extension(EXT_SUPPORTED_VERSIONS, &[0x03, 0x04])),
        );
        let handshake = &hello[5..];
        let split = 17;
        let mut fragmented = vec![TLS_HANDSHAKE, TLS_MAJOR, TLS_MAJOR];
        fragmented.extend_from_slice(&(split as u16).to_be_bytes());
        fragmented.extend_from_slice(&handshake[..split]);
        fragmented.extend_from_slice(&[TLS_HANDSHAKE, TLS_MAJOR, TLS_MAJOR]);
        fragmented.extend_from_slice(&((handshake.len() - split) as u16).to_be_bytes());
        fragmented.extend_from_slice(&handshake[split..]);

        let mut inspector = TlsInspector::new();
        let chunk_split = fragmented.len() / 2;
        inspector.observe_server_stream(&fragmented[..chunk_split]);
        inspector.observe_server_stream(&fragmented[chunk_split..]);
        assert!(inspector.enable_xtls());
        assert_eq!(inspector.cipher, 0x1301);
    }

    #[test]
    fn ccm8_suite_is_in_table_but_not_in_xtls_whitelist() {
        let hello = serverhello_record(
            &[],
            0x1305,
            Some(&extension(EXT_SUPPORTED_VERSIONS, &[0x03, 0x04])),
        );
        let mut inspector = TlsInspector::new();
        inspector.observe_server_stream(&hello);
        assert!(inspector.is_tls12_or_above());
        assert!(!inspector.enable_xtls());
        assert_eq!(inspector.packets_left(), 0);
    }

    #[test]
    fn wrong_selected_version_is_a_tls12_decision() {
        let hello = serverhello_record(
            &[],
            0x1301,
            Some(&extension(EXT_SUPPORTED_VERSIONS, &[0x03, 0x03])),
        );
        let mut inspector = TlsInspector::new();
        inspector.observe_server_stream(&hello);
        assert!(inspector.is_tls12_or_above());
        assert!(!inspector.enable_xtls());
        assert_eq!(inspector.packets_left(), 0);
    }

    #[test]
    fn tls_like_bytes_after_a_plain_prefix_are_not_magic() {
        let mut bytes = b"GET / HTTP/1.1\r\n\r\n".to_vec();
        bytes.extend_from_slice(&golden_serverhello());
        let mut inspector = TlsInspector::new();
        for _ in 0..TLS_FILTER_PACKETS {
            inspector.observe_server_stream(&bytes);
        }
        assert!(!inspector.enable_xtls());
    }

    #[test]
    fn packet_budget_is_shared_by_directions() {
        let mut inspector = TlsInspector::new();
        for _ in 0..TLS_FILTER_PACKETS - 1 {
            inspector.observe_client_stream(b"x");
        }
        assert_eq!(inspector.packets_left(), 1);
        inspector.observe_server_stream(&golden_serverhello());
        assert!(
            inspector.enable_xtls(),
            "the eighth packet is still examined"
        );
        assert_eq!(inspector.packets_left(), 0);
    }

    #[test]
    fn opaque_packets_count_without_recognizing_hellos() {
        let mut inspector = TlsInspector::new();
        inspector.observe_opaque_packet(&golden_serverhello());
        assert_eq!(inspector.packets_left(), TLS_FILTER_PACKETS - 1);
        assert!(!inspector.is_tls());
        assert!(!inspector.enable_xtls());
    }

    #[test]
    fn client_hello_record_sets_tls_without_direct_evidence() {
        let hello = [0x16, 0x03, 0x01, 0x00, 0x01, 0x01];
        let mut inspector = TlsInspector::new();
        inspector.observe_client_stream(&hello);
        assert!(inspector.is_tls());
        assert!(!inspector.is_tls12_or_above());
        assert!(!inspector.enable_xtls());
    }
}
