use std::fmt;

pub(crate) const CAPSULE_DATAGRAM: u64 = 0x00;
pub(crate) const CAPSULE_ADDRESS_ASSIGN: u64 = 0x01;
pub(crate) const CAPSULE_ADDRESS_REQUEST: u64 = 0x02;
pub(crate) const CAPSULE_ROUTE_ADVERTISEMENT: u64 = 0x03;
const MAX_KNOWN_CAPSULE_BODY: u64 = 16 * 1024;
const MAX_VARINT: u64 = (1u64 << 62) - 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WireError {
    Truncated,
    TooLarge,
    InvalidVarint,
    InvalidStream,
    UnknownContext,
    EmptyPayload,
    MalformedCapsule,
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Truncated => "truncated wire item",
            Self::TooLarge => "wire item too large",
            Self::InvalidVarint => "invalid varint",
            Self::InvalidStream => "invalid CONNECT stream id",
            Self::UnknownContext => "unknown datagram context",
            Self::EmptyPayload => "empty IP payload",
            Self::MalformedCapsule => "malformed capsule",
        })
    }
}

pub(crate) fn encode_varint(mut value: u64, out: &mut Vec<u8>) -> Result<(), WireError> {
    if value > MAX_VARINT {
        return Err(WireError::TooLarge);
    }
    let len = match value {
        0..=63 => 1,
        64..=16_383 => 2,
        16_384..=1_073_741_823 => 4,
        _ => 8,
    };
    let shift = (len - 1) * 8;
    let mut first = ((value >> shift) as u8) & 0x3f;
    first |= match len {
        1 => 0,
        2 => 0x40,
        4 => 0x80,
        8 => 0xc0,
        _ => unreachable!(),
    };
    out.push(first);
    value &= (1u64 << shift) - 1;
    for idx in 1..len {
        let bits = shift - idx * 8;
        out.push((value >> bits) as u8);
    }
    Ok(())
}

pub(crate) fn decode_varint(input: &[u8]) -> Result<(u64, usize), WireError> {
    let first = *input.first().ok_or(WireError::Truncated)?;
    let len = match first >> 6 {
        0 => 1,
        1 => 2,
        2 => 4,
        _ => 8,
    };
    if input.len() < len {
        return Err(WireError::Truncated);
    }
    let mut value = u64::from(first & 0x3f);
    for byte in &input[1..len] {
        value = (value << 8) | u64::from(*byte);
    }
    Ok((value, len))
}

#[cfg(test)]
pub(crate) fn encode_ip_datagram(stream_id: u64, packet: &[u8]) -> Result<Vec<u8>, WireError> {
    if !stream_id.is_multiple_of(4) || packet.is_empty() {
        return Err(if packet.is_empty() {
            WireError::EmptyPayload
        } else {
            WireError::InvalidStream
        });
    }
    let mut out = Vec::with_capacity(packet.len() + 10);
    encode_varint(stream_id / 4, &mut out)?;
    encode_varint(0, &mut out)?;
    out.extend_from_slice(packet);
    Ok(out)
}

/// Write the DATAGRAM payload for one inner IP packet — `varint(stream
/// / 4) || varint(0) || packet`, shortest legal encoding — into a
/// reusable scratch, returning the frame length. The hot-path encoder:
/// no allocation, no copy beyond the one the payload itself needs.
/// `scratch` must hold `packet.len() + 16` — the two varints are at most
/// 8 bytes each even for absurd stream ids, and CONNECT streams are
/// small (ids are `[0,16)`) in practice.
pub(crate) fn encode_ip_datagram_into(
    stream_id: u64,
    packet: &[u8],
    scratch: &mut [u8],
) -> Result<usize, WireError> {
    let mut head = write_varint(stream_id / 4, scratch)?;
    head += write_varint(0, &mut scratch[head..])?;
    let total = head + packet.len();
    if scratch.len() < total {
        return Err(WireError::Truncated);
    }
    scratch[head..total].copy_from_slice(packet);
    Ok(total)
}

/// Shortest-form varint straight into a caller buffer — the hot-path
/// companion of [`encode_varint`]; returns the byte count written.
fn write_varint(value: u64, out: &mut [u8]) -> Result<usize, WireError> {
    let (len, tag) = if value < 64 {
        (1usize, 0u8)
    } else if value < 16_384 {
        (2, 0x40)
    } else if value < 1_073_741_824 {
        (4, 0x80)
    } else if value < 4_611_686_018_427_387_904 {
        (8, 0xc0)
    } else {
        return Err(WireError::TooLarge);
    };
    if out.len() < len {
        return Err(WireError::Truncated);
    }
    // The tag constant is the first byte's high two bits already in
    // place for a single byte (0x00/0x40/0x80/0xc0 in bits 6-7); the
    // multi-byte forms are the big-endian value with those same two
    // bits OR-ed into the most significant byte.
    match len {
        1 => out[0] = value as u8,
        2 => {
            let v = (value as u16) | ((tag as u16) << 8);
            out[..2].copy_from_slice(&v.to_be_bytes());
        }
        4 => {
            let v = (value as u32) | ((tag as u32) << 24);
            out[..4].copy_from_slice(&v.to_be_bytes());
        }
        _ => {
            let v = value | ((tag as u64) << 56);
            out[..8].copy_from_slice(&v.to_be_bytes());
        }
    }
    Ok(len)
}

pub(crate) fn decode_ip_datagram(input: &[u8]) -> Result<(u64, &[u8]), WireError> {
    let (qsid, used) = decode_varint(input)?;
    if qsid > (MAX_VARINT / 4) {
        return Err(WireError::InvalidStream);
    }
    let (context, used_context) = decode_varint(&input[used..])?;
    if context != 0 {
        return Err(WireError::UnknownContext);
    }
    let packet = &input[used + used_context..];
    if packet.is_empty() {
        return Err(WireError::EmptyPayload);
    }
    Ok((qsid * 4, packet))
}

pub(crate) fn route_advertisement_capsule() -> Vec<u8> {
    let mut out = Vec::with_capacity(46);
    encode_varint(CAPSULE_ROUTE_ADVERTISEMENT, &mut out).expect("constant fits");
    encode_varint(44, &mut out).expect("constant fits");
    out.push(4);
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(&[255, 255, 255, 255]);
    out.push(0);
    out.push(6);
    out.extend_from_slice(&[0; 16]);
    out.extend_from_slice(&[0xff; 16]);
    out.push(0);
    debug_assert_eq!(out.len(), 46);
    debug_assert_eq!(&out[..2], &[0x03, 0x2c]);
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CapsuleEvent {
    Known { capsule_type: u64, body: Vec<u8> },
    DatagramSkipped { len: u64 },
    UnknownSkipped { capsule_type: u64, len: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PartialVarint {
    len: usize,
    seen: usize,
    value: u64,
}

impl PartialVarint {
    fn new() -> Self {
        Self {
            len: 0,
            seen: 0,
            value: 0,
        }
    }

    fn feed(&mut self, byte: u8) -> Result<Option<u64>, WireError> {
        if self.seen == 0 {
            self.len = match byte >> 6 {
                0 => 1,
                1 => 2,
                2 => 4,
                _ => 8,
            };
            self.value = u64::from(byte & 0x3f);
            self.seen = 1;
        } else {
            if self.seen >= self.len {
                return Err(WireError::InvalidVarint);
            }
            self.value = (self.value << 8) | u64::from(byte);
            self.seen += 1;
        }
        Ok((self.seen == self.len).then_some(self.value))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CapsuleState {
    Type,
    Length(u64),
    Body {
        capsule_type: u64,
        len: u64,
        received: u64,
    },
    Skip {
        capsule_type: u64,
        len: u64,
        received: u64,
    },
}

/// ROUTE_ADVERTISEMENT body: repeated `version u8 || start || end ||
/// protocol u8` records tiling the body exactly — v4 records are 10
/// bytes, v6 are 34, the range must be ordered. Anything else is a
/// malformed known capsule, a session-ending protocol error.
fn validate_route_advertisement_body(mut body: &[u8]) -> Result<(), WireError> {
    while let Some((&version, rest)) = body.split_first() {
        let addr_len = match version {
            4 => 4usize,
            6 => 16usize,
            _ => return Err(WireError::MalformedCapsule),
        };
        let record_len = 1 + addr_len * 2 + 1;
        if rest.len() + 1 < record_len {
            return Err(WireError::MalformedCapsule);
        }
        let start = &rest[..addr_len];
        let end = &rest[addr_len..addr_len * 2];
        if start > end {
            return Err(WireError::MalformedCapsule);
        }
        body = &rest[record_len - 1..];
    }
    Ok(())
}

/// ADDRESS_ASSIGN / ADDRESS_REQUEST body: repeated `request-id varint
/// || version u8 || packed address || prefix u8` records tiling the
/// body exactly, prefix bits within the family width.
fn validate_address_records_body(mut body: &[u8]) -> Result<(), WireError> {
    while !body.is_empty() {
        let (_request_id, used) = decode_varint(body)?;
        body = &body[used..];
        let Some((&version, rest)) = body.split_first() else {
            return Err(WireError::MalformedCapsule);
        };
        let (addr_len, max_prefix) = match version {
            4 => (4usize, 32u8),
            6 => (16usize, 128u8),
            _ => return Err(WireError::MalformedCapsule),
        };
        if rest.len() < addr_len + 1 {
            return Err(WireError::MalformedCapsule);
        }
        if rest[addr_len] > max_prefix {
            return Err(WireError::MalformedCapsule);
        }
        body = &rest[addr_len + 1..];
    }
    Ok(())
}

/// Semantic validation of a completed known-capsule body — the spec's
/// per-record contract. Unknown capsule types never reach here: they
/// stream-skip without materializing.
fn validate_known_capsule_body(capsule_type: u64, body: &[u8]) -> Result<(), WireError> {
    match capsule_type {
        CAPSULE_ROUTE_ADVERTISEMENT => validate_route_advertisement_body(body),
        CAPSULE_ADDRESS_ASSIGN | CAPSULE_ADDRESS_REQUEST => validate_address_records_body(body),
        _ => Ok(()),
    }
}

/// Incremental CONNECT capsule parser. Unknown and stream-DATAGRAM bodies are
/// consumed as bytes arrive; only the small known control bodies materialize.
pub(crate) struct CapsuleParser {
    state: CapsuleState,
    varint: PartialVarint,
    body: Vec<u8>,
    fin_seen: bool,
}

impl CapsuleParser {
    pub(crate) fn new() -> Self {
        Self {
            state: CapsuleState::Type,
            varint: PartialVarint::new(),
            body: Vec::new(),
            fin_seen: false,
        }
    }

    pub(crate) fn feed(
        &mut self,
        mut input: &[u8],
        events: &mut Vec<CapsuleEvent>,
    ) -> Result<(), WireError> {
        if self.fin_seen && !input.is_empty() {
            return Err(WireError::MalformedCapsule);
        }
        while !input.is_empty() {
            match self.state {
                CapsuleState::Type => {
                    let byte = input[0];
                    input = &input[1..];
                    if let Some(capsule_type) = self.varint.feed(byte)? {
                        self.state = CapsuleState::Length(capsule_type);
                        self.varint = PartialVarint::new();
                    }
                }
                CapsuleState::Length(capsule_type) => {
                    let byte = input[0];
                    input = &input[1..];
                    if let Some(len) = self.varint.feed(byte)? {
                        let known = matches!(
                            capsule_type,
                            CAPSULE_ADDRESS_ASSIGN
                                | CAPSULE_ADDRESS_REQUEST
                                | CAPSULE_ROUTE_ADVERTISEMENT
                        );
                        self.varint = PartialVarint::new();
                        if known {
                            if len > MAX_KNOWN_CAPSULE_BODY {
                                return Err(WireError::TooLarge);
                            }
                            self.body.clear();
                            self.body
                                .reserve(usize::try_from(len).map_err(|_| WireError::TooLarge)?);
                            if len == 0 {
                                validate_known_capsule_body(capsule_type, &[])?;
                                events.push(CapsuleEvent::Known {
                                    capsule_type,
                                    body: Vec::new(),
                                });
                                self.state = CapsuleState::Type;
                            } else {
                                self.state = CapsuleState::Body {
                                    capsule_type,
                                    len,
                                    received: 0,
                                };
                            }
                        } else if len == 0 {
                            if capsule_type == CAPSULE_DATAGRAM {
                                events.push(CapsuleEvent::DatagramSkipped { len });
                            } else {
                                events.push(CapsuleEvent::UnknownSkipped { capsule_type, len });
                            }
                            self.state = CapsuleState::Type;
                        } else {
                            self.state = CapsuleState::Skip {
                                capsule_type,
                                len,
                                received: 0,
                            };
                        }
                    }
                }
                CapsuleState::Body {
                    capsule_type,
                    len,
                    received,
                } => {
                    let want = usize::try_from(len - received).map_err(|_| WireError::TooLarge)?;
                    let take = want.min(input.len());
                    self.body.extend_from_slice(&input[..take]);
                    input = &input[take..];
                    let received = received + take as u64;
                    if received == len {
                        validate_known_capsule_body(capsule_type, &self.body)?;
                        events.push(CapsuleEvent::Known {
                            capsule_type,
                            body: std::mem::take(&mut self.body),
                        });
                        self.state = CapsuleState::Type;
                    } else {
                        self.state = CapsuleState::Body {
                            capsule_type,
                            len,
                            received,
                        };
                    }
                }
                CapsuleState::Skip {
                    capsule_type,
                    len,
                    received,
                } => {
                    let want = usize::try_from(len - received).map_err(|_| WireError::TooLarge)?;
                    let take = want.min(input.len());
                    input = &input[take..];
                    let received = received + take as u64;
                    if received == len {
                        if capsule_type == CAPSULE_DATAGRAM {
                            events.push(CapsuleEvent::DatagramSkipped { len });
                        } else {
                            events.push(CapsuleEvent::UnknownSkipped { capsule_type, len });
                        }
                        self.state = CapsuleState::Type;
                    } else {
                        self.state = CapsuleState::Skip {
                            capsule_type,
                            len,
                            received,
                        };
                    }
                }
            }
        }
        Ok(())
    }

    pub(crate) fn finish(mut self) -> Result<(), WireError> {
        self.fin_seen = true;
        match self.state {
            CapsuleState::Type if self.varint.seen == 0 => Ok(()),
            _ => Err(WireError::MalformedCapsule),
        }
    }

    #[cfg(test)]
    pub(crate) fn clean_boundary(&self) -> bool {
        matches!(self.state, CapsuleState::Type) && self.varint.seen == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;


    fn capsule_bytes(capsule_type: u64, body: &[u8]) -> Vec<u8> {
        let mut out = varint(capsule_type);
        out.extend_from_slice(&varint(body.len() as u64));
        out.extend_from_slice(body);
        out
    }

    fn feed_one(bytes: &[u8]) -> Result<Vec<CapsuleEvent>, WireError> {
        let mut parser = CapsuleParser::new();
        let mut events = Vec::new();
        parser.feed(bytes, &mut events)?;
        Ok(events)
    }

    /// A structurally valid ROUTE_ADVERTISEMENT — one v4 record
    /// (`4 || start || end || proto`) and one v6 record — parses clean.
    #[test]
    fn route_advertisement_valid_records_pass() {
        let mut body = vec![4u8];
        body.extend_from_slice(&[10, 0, 0, 0]);
        body.extend_from_slice(&[10, 0, 0, 255]);
        body.push(0);
        body.push(6u8);
        body.extend_from_slice(&[0u8; 16]);
        body.extend_from_slice(&[0xffu8; 16]);
        body.push(0);
        let events = feed_one(&capsule_bytes(CAPSULE_ROUTE_ADVERTISEMENT, &body)).unwrap();
        assert_eq!(events.len(), 1);
    }

    /// The reviewed defect: a one-byte body was consumed as a valid
    /// record. Every truncated, misaligned or semantically wrong body
    /// is a protocol error instead.
    #[test]
    fn route_advertisement_rejects_malformed_bodies() {
        // Single byte — no complete record.
        assert!(feed_one(&capsule_bytes(CAPSULE_ROUTE_ADVERTISEMENT, &[4])).is_err());
        // v4 record missing the protocol byte.
        let mut short = vec![4u8];
        short.extend_from_slice(&[10, 0, 0, 0]);
        short.extend_from_slice(&[10, 0, 0, 255]);
        assert!(feed_one(&capsule_bytes(CAPSULE_ROUTE_ADVERTISEMENT, &short)).is_err());
        // v4 record plus one trailing byte — records must tile exactly.
        let mut ragged = vec![4u8];
        ragged.extend_from_slice(&[10, 0, 0, 0]);
        ragged.extend_from_slice(&[10, 0, 0, 255]);
        ragged.push(0);
        ragged.push(0xaa);
        assert!(feed_one(&capsule_bytes(CAPSULE_ROUTE_ADVERTISEMENT, &ragged)).is_err());
        // Unknown version.
        let mut badver = vec![5u8];
        badver.extend_from_slice(&[0u8; 9]);
        assert!(feed_one(&capsule_bytes(CAPSULE_ROUTE_ADVERTISEMENT, &badver)).is_err());
        // start > end.
        let mut inverted = vec![4u8];
        inverted.extend_from_slice(&[10, 0, 0, 200]);
        inverted.extend_from_slice(&[10, 0, 0, 100]);
        inverted.push(0);
        assert!(feed_one(&capsule_bytes(CAPSULE_ROUTE_ADVERTISEMENT, &inverted)).is_err());
        // v6 start > end.
        let mut inv6 = vec![6u8];
        inv6.extend_from_slice(&[0xffu8; 16]);
        inv6.extend_from_slice(&[0u8; 16]);
        inv6.push(0);
        assert!(feed_one(&capsule_bytes(CAPSULE_ROUTE_ADVERTISEMENT, &inv6)).is_err());
    }

    /// ADDRESS_ASSIGN / ADDRESS_REQUEST share the record layout
    /// `request-id varint || version || packed address || prefix` —
    /// validate version, exact tiling and prefix bits.
    #[test]
    fn address_capsules_validate_records() {
        for capsule_type in [CAPSULE_ADDRESS_ASSIGN, CAPSULE_ADDRESS_REQUEST] {
            // Valid v4: request-id 0, 10.0.0.1/24.
            let mut body = varint(0);
            body.push(4);
            body.extend_from_slice(&[10, 0, 0, 1]);
            body.push(24);
            assert!(feed_one(&capsule_bytes(capsule_type, &body)).is_ok());
            // Valid v6: request-id 1, ::1/128.
            let mut body6 = varint(1);
            body6.push(6);
            let mut a = [0u8; 16];
            a[15] = 1;
            body6.extend_from_slice(&a);
            body6.push(128);
            assert!(feed_one(&capsule_bytes(capsule_type, &body6)).is_ok());
            // Prefix too long for the family.
            let mut badp = varint(0);
            badp.push(4);
            badp.extend_from_slice(&[10, 0, 0, 1]);
            badp.push(33);
            assert!(feed_one(&capsule_bytes(capsule_type, &badp)).is_err());
            let mut badp6 = varint(0);
            badp6.push(6);
            badp6.extend_from_slice(&a);
            badp6.push(129);
            assert!(feed_one(&capsule_bytes(capsule_type, &badp6)).is_err());
            // Unknown version.
            let mut badv = varint(0);
            badv.push(5);
            badv.extend_from_slice(&[0u8; 4]);
            badv.push(24);
            assert!(feed_one(&capsule_bytes(capsule_type, &badv)).is_err());
            // Truncated record.
            let mut trunc = varint(0);
            trunc.push(4);
            trunc.extend_from_slice(&[10, 0]);
            assert!(feed_one(&capsule_bytes(capsule_type, &trunc)).is_err());
        }
    }

    /// An empty body is zero records — structurally consumable.
    #[test]
    fn known_capsule_empty_body_is_zero_records() {
        assert!(feed_one(&capsule_bytes(CAPSULE_ROUTE_ADVERTISEMENT, &[])).is_ok());
    }

    fn varint(value: u64) -> Vec<u8> {
        let mut out = Vec::new();
        encode_varint(value, &mut out).unwrap();
        out
    }

    #[test]
    fn varint_boundaries_round_trip() {
        for value in [0, 63, 64, 16_383, 16_384, 1 << 30, (1u64 << 62) - 1] {
            let encoded = varint(value);
            assert_eq!(decode_varint(&encoded), Ok((value, encoded.len())));
        }
    }

    #[test]
    fn non_shortest_varint_is_accepted() {
        assert_eq!(decode_varint(&[0x40, 0x01]), Ok((1, 2)));
        assert_eq!(decode_varint(&[0x80, 0, 0, 1]), Ok((1, 4)));
    }

    #[test]
    fn datagram_round_trip_real_stream_id() {
        let encoded = encode_ip_datagram(8, b"packet").unwrap();
        assert_eq!(&encoded[..2], &[2, 0]);
        assert_eq!(decode_ip_datagram(&encoded), Ok((8, &b"packet"[..])));
    }

    #[test]
    fn datagram_rejects_wrong_context_and_empty_packet() {
        assert_eq!(
            decode_ip_datagram(&[0, 1, 4]),
            Err(WireError::UnknownContext)
        );
        assert_eq!(decode_ip_datagram(&[0, 0]), Err(WireError::EmptyPayload));
    }

    #[test]
    fn route_capsule_wire_shape() {
        let route = route_advertisement_capsule();
        assert_eq!(route.len(), 46);
        assert_eq!(&route[..2], &[0x03, 0x2c]);
        assert_eq!(route[2], 4);
        assert_eq!(route[12], 6);
    }

    #[test]
    fn capsule_parser_crosses_fragmentation() {
        let mut capsule = Vec::new();
        capsule.extend_from_slice(&varint(CAPSULE_ROUTE_ADVERTISEMENT));
        capsule.extend_from_slice(&varint(10));
        // one valid v4 record: 10.0.0.0 .. 10.0.0.255, protocol 0
        capsule.push(4);
        capsule.extend_from_slice(&[10, 0, 0, 0]);
        capsule.extend_from_slice(&[10, 0, 0, 255]);
        capsule.push(0);
        capsule.extend_from_slice(&varint(0x1f_cafe));
        capsule.extend_from_slice(&varint(5));
        capsule.extend_from_slice(b"abcde");
        let mut parser = CapsuleParser::new();
        let mut events = Vec::new();
        for byte in &capsule {
            parser.feed(&[*byte], &mut events).unwrap();
        }
        assert!(parser.clean_boundary());
        assert_eq!(events.len(), 2);
        assert!(
            matches!(&events[0], CapsuleEvent::Known { capsule_type: CAPSULE_ROUTE_ADVERTISEMENT, body } if body.len() == 10 && body[0] == 4)
        );
        assert_eq!(
            events[1],
            CapsuleEvent::UnknownSkipped {
                capsule_type: 0x1f_cafe,
                len: 5
            }
        );
    }

    #[test]
    fn capsule_zero_length_and_truncated_finish() {
        let mut wire = Vec::new();
        wire.extend_from_slice(&varint(CAPSULE_ROUTE_ADVERTISEMENT));
        wire.extend_from_slice(&varint(0));
        let mut parser = CapsuleParser::new();
        let mut events = Vec::new();
        parser.feed(&wire, &mut events).unwrap();
        assert_eq!(
            events,
            vec![CapsuleEvent::Known {
                capsule_type: CAPSULE_ROUTE_ADVERTISEMENT,
                body: Vec::new(),
            }]
        );
        assert!(parser.finish().is_ok());

        let mut parser = CapsuleParser::new();
        let mut events = Vec::new();
        parser
            .feed(&[CAPSULE_ROUTE_ADVERTISEMENT as u8, 2, 4], &mut events)
            .unwrap();
        assert!(parser.finish().is_err());
    }
}
