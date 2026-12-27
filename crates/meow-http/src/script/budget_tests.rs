use super::*;
use flate2::{write::GzEncoder, Compression};
use std::io::Write;

#[test]
fn tiny_frames_keep_geometric_growth_under_pressure() {
    static BUDGET: Semaphore = Semaphore::const_new(1536);
    let mut buffer = Buffer::new(&BUDGET);
    assert!(buffer.extend(&[0; 1024], 2048));
    let mut growths = 0;
    for _ in 0..512 {
        let before = buffer.data.capacity();
        if !buffer.extend(&[1], 2048) {
            break;
        }
        if buffer.data.capacity() > before {
            growths += 1;
            assert!(buffer.data.capacity() >= before + before / 8);
        }
    }
    assert!((1..=4).contains(&growths));
    assert_eq!(buffer.data.capacity() + BUDGET.available_permits(), 1536);
    drop(buffer);
    assert_eq!(BUDGET.available_permits(), 1536);
}

#[tokio::test]
async fn exhausted_budget_replays_prefix_overflow_remainder_and_trailers() {
    static BUDGET: Semaphore = Semaphore::const_new(5);
    let mut trailers = HeaderMap::new();
    trailers.insert("x-end", HeaderValue::from_static("yes"));
    let frames = [
        Frame::data(Bytes::from_static(b"abc")),
        Frame::data(Bytes::from_static(b"def")),
        Frame::data(Bytes::from_static(b"ghi")),
        Frame::trailers(trailers.clone()),
    ];
    let mut body = StreamBody::new(stream::iter(frames.map(Ok))).boxed_unsync();
    assert!(
        read_with_budget(&mut body, &HeaderMap::new(), 12, true, &BUDGET)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(BUDGET.available_permits(), 2);
    let collected = body.collect().await.unwrap();
    assert_eq!(collected.trailers(), Some(&trailers));
    assert_eq!(collected.to_bytes(), "abcdefghi");
    assert_eq!(BUDGET.available_permits(), 5);
}

#[tokio::test]
async fn cancelled_slow_request_frees_partial_charge_and_never_waits_for_more() {
    static BUDGET: Semaphore = Semaphore::const_new(6);
    let headers = HeaderMap::new();
    let prefix =
        stream::iter([Ok(Frame::data(Bytes::from_static(b"abc")))]).chain(stream::pending());
    let mut body = StreamBody::new(prefix).boxed_unsync();
    let mut slow = Box::pin(read_with_budget(&mut body, &headers, 10, false, &BUDGET));
    assert!(futures_util::poll!(&mut slow).is_pending());
    assert_eq!(BUDGET.available_permits(), 3);
    let mut other = full(Bytes::from_static(b"four"));
    assert!(read_with_budget(&mut other, &headers, 10, false, &BUDGET)
        .await
        .is_err());
    drop(slow);
    assert_eq!(BUDGET.available_permits(), 6);
    let mut retry = full(Bytes::from_static(b"four"));
    let queued = read_with_budget(&mut retry, &headers, 10, false, &BUDGET)
        .await
        .unwrap()
        .unwrap();
    drop(retry);
    assert_eq!(BUDGET.available_permits(), 2);
    drop(queued);
    assert_eq!(BUDGET.available_permits(), 6);
}

#[tokio::test]
async fn wire_and_inflated_allocations_share_one_budget() {
    static BUDGET: Semaphore = Semaphore::const_new(32768);
    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(&[42; 32768]).unwrap();
    let wire = Bytes::from(encoder.finish().unwrap());
    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
    let mut body = full(wire.clone());
    assert!(read_with_budget(&mut body, &headers, 32768, true, &BUDGET)
        .await
        .unwrap()
        .is_none());
    assert_eq!(BUDGET.available_permits(), 32768 - wire.len());
    assert_eq!(body.collect().await.unwrap().to_bytes(), wire);
    assert_eq!(BUDGET.available_permits(), 32768);
    let mut request = full(wire);
    assert!(
        read_with_budget(&mut request, &headers, 32768, false, &BUDGET)
            .await
            .is_err()
    );
    drop(request);
    assert_eq!(BUDGET.available_permits(), 32768);
}

#[tokio::test]
async fn concurrent_readers_bound_queued_bodies_without_truncating_responses() {
    const SIZE: usize = 256 * 1024;
    static BUDGET: Semaphore = Semaphore::const_new(4 * SIZE);
    let chunk = Bytes::from(vec![42; SIZE / 4]);
    let reads = (0..32).map(|_| async {
        let frames = stream::iter(vec![chunk.clone(); 4]).then(|bytes| async {
            tokio::task::yield_now().await;
            Ok(Frame::data(bytes))
        });
        let mut body = StreamBody::new(frames).boxed_unsync();
        let result = read_with_budget(&mut body, &HeaderMap::new(), SIZE, true, &BUDGET)
            .await
            .unwrap();
        (result, body)
    });
    let results = futures_util::future::join_all(reads).await;
    assert_eq!(BUDGET.available_permits(), 0);
    assert!(results.iter().filter(|(data, _)| data.is_some()).count() <= 4);
    for (_, body) in results {
        let bytes = body.collect().await.unwrap().to_bytes();
        assert_eq!(bytes.len(), SIZE);
        assert!(bytes.iter().all(|&byte| byte == 42));
    }
    assert_eq!(BUDGET.available_permits(), 4 * SIZE);
}
