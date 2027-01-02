use tokio::io::{AsyncRead, AsyncReadExt};

use crate::{Result, TransportError};

pub(crate) struct TlsRecord {
    pub(crate) header: [u8; 5],
    pub(crate) typ: u8,
    pub(crate) payload: Vec<u8>,
}

pub(crate) async fn read_record_bounded<R: AsyncRead + Unpin>(
    r: &mut R,
    max_len: usize,
) -> Result<Option<TlsRecord>> {
    let mut header = [0u8; 5];
    match r.read_exact(&mut header).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let len = u16::from_be_bytes([header[3], header[4]]) as usize;
    if len > max_len {
        return Err(TransportError::Tls(format!("TLS record too large: {len}")));
    }
    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload).await?;
    Ok(Some(TlsRecord {
        header,
        typ: header[0],
        payload,
    }))
}

pub(crate) fn wrap_plain_record_version(
    typ: u8,
    payload: &[u8],
    version: [u8; 2],
    max_len: usize,
) -> Result<Vec<u8>> {
    if payload.len() > max_len || payload.len() > u16::MAX as usize {
        return Err(TransportError::Tls("TLS record payload too large".into()));
    }
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(typ);
    out.extend_from_slice(&version);
    put_u16(payload.len() as u16, &mut out);
    out.extend_from_slice(payload);
    Ok(out)
}

pub(crate) fn take<'a>(input: &'a [u8], pos: &mut usize, len: usize) -> Result<&'a [u8]> {
    let end = pos
        .checked_add(len)
        .ok_or_else(|| TransportError::Tls("TLS parser offset overflow".into()))?;
    let out = input
        .get(*pos..end)
        .ok_or_else(|| TransportError::Tls("TLS parser truncated input".into()))?;
    *pos = end;
    Ok(out)
}

pub(crate) fn take_u8(input: &[u8], pos: &mut usize) -> Result<u8> {
    Ok(take(input, pos, 1)?[0])
}

pub(crate) fn take_u16(input: &[u8], pos: &mut usize) -> Result<u16> {
    let b = take(input, pos, 2)?;
    Ok(u16::from_be_bytes([b[0], b[1]]))
}

pub(crate) fn take_u24(input: &[u8], pos: &mut usize) -> Result<usize> {
    Ok(read_u24(take(input, pos, 3)?))
}

pub(crate) fn read_u24(b: &[u8]) -> usize {
    ((b[0] as usize) << 16) | ((b[1] as usize) << 8) | b[2] as usize
}

pub(crate) fn put_u16(value: u16, out: &mut Vec<u8>) {
    out.extend_from_slice(&value.to_be_bytes());
}

pub(crate) fn put_u24(value: usize, out: &mut Vec<u8>) {
    out.extend_from_slice(&[(value >> 16) as u8, (value >> 8) as u8, value as u8]);
}
