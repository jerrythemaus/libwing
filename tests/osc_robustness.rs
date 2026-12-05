//! OSC subscription + robustness conformance suite (U11: R4, R6, R75).
//!
//! Everything here is offline: a loopback UDP socket stands in for the console, driven
//! by a small thread that plays a scripted fault (duplicate/out-of-order/lost
//! datagrams) rather than a real WING. See `tests/osc_encode.rs` for the basic
//! encode/decode and golden-vector suite this one builds on.

use std::net::UdpSocket;
use std::time::{Duration, Instant};

use libwing::osc::{
    self, decode, encode, node_set_local, OscArg, OscError, OscEvent, OscMessage, OscNodeError,
    ParamFacets, RequestPolicy, SubscriptionFormat, WingOscClient, MAX_PACKET_BYTES,
    UNSOLICITED_CAP,
};
use libwing::{transport_availability, Operation, TransportAvailability};

// ---------------------------------------------------------------------------
// R75: duplicate replies
// ---------------------------------------------------------------------------

#[test]
fn duplicate_reply_does_not_corrupt_next_request() {
    // Fake console: for every request it receives, sends the same reply twice
    // back-to-back. `request()` must return once per call, and the leftover
    // duplicate from the first call must not leak into the second call's result.
    let console_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let console_addr = console_sock.local_addr().unwrap();
    let client = WingOscClient::connect_addr(console_addr).unwrap();

    let responder = std::thread::spawn(move || {
        for expected_value in [-1.0f32, -2.0f32] {
            let mut buf = [0u8; 1024];
            let (n, from) = console_sock.recv_from(&mut buf).unwrap();
            let request = decode(&buf[..n]).unwrap();
            assert_eq!(request.addr, "/ch/1/fdr");

            let reply = OscMessage::new(
                "/ch/1/fdr",
                vec![
                    OscArg::Str(format!("{expected_value}")),
                    OscArg::Float(0.5),
                    OscArg::Float(expected_value),
                ],
            );
            let bytes = encode(&reply).unwrap();
            // Send the exact same reply datagram twice.
            console_sock.send_to(&bytes, from).unwrap();
            console_sock.send_to(&bytes, from).unwrap();
        }
    });

    let get_fdr = osc::get_param("/ch/1/fdr").unwrap();

    let first = client.request(&get_fdr, Duration::from_secs(2)).unwrap();
    match osc::parse_param_reply(&first).unwrap().facets {
        ParamFacets::Float { value, .. } => assert_eq!(value, -1.0),
        other => panic!("expected Float facets, got {other:?}"),
    }

    // The duplicate from the first exchange must have been drained, not left to
    // answer this second, unrelated request.
    let second = client.request(&get_fdr, Duration::from_secs(2)).unwrap();
    match osc::parse_param_reply(&second).unwrap().facets {
        ParamFacets::Float { value, .. } => assert_eq!(value, -2.0),
        other => panic!("expected Float facets, got {other:?}"),
    }

    // No stray duplicate should have ended up misclassified as unsolicited traffic.
    assert!(client.take_unsolicited().is_empty());

    responder.join().unwrap();
}

#[test]
fn duplicate_reply_flood_does_not_extend_request_deadline() {
    let console_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let console_addr = console_sock.local_addr().unwrap();
    let client = WingOscClient::connect_addr(console_addr).unwrap();
    let request = osc::get_param("/ch/1/fdr").unwrap();
    let reply = fdr_reply("/ch/1/fdr", -6.0);

    let responder = std::thread::spawn(move || {
        let mut buf = [0u8; 1024];
        let (_, from) = console_sock.recv_from(&mut buf).unwrap();
        let bytes = encode(&reply).unwrap();
        let until = Instant::now() + Duration::from_millis(100);
        while Instant::now() < until {
            console_sock.send_to(&bytes, from).unwrap();
            std::thread::sleep(Duration::from_millis(1));
        }
    });

    let started = Instant::now();
    client.request(&request, Duration::from_millis(10)).unwrap();
    assert!(
        started.elapsed() < Duration::from_millis(60),
        "duplicate draining exceeded the request deadline"
    );
    responder.join().unwrap();
}

// ---------------------------------------------------------------------------
// R75: out-of-order replies
// ---------------------------------------------------------------------------

#[test]
fn out_of_order_reply_buffers_unsolicited_and_still_returns_the_match() {
    // Fake console: sends an unrelated event first, then the actual reply.
    let console_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let console_addr = console_sock.local_addr().unwrap();
    let client = WingOscClient::connect_addr(console_addr).unwrap();

    let responder = std::thread::spawn(move || {
        let mut buf = [0u8; 1024];
        let (n, from) = console_sock.recv_from(&mut buf).unwrap();
        let request = decode(&buf[..n]).unwrap();
        assert_eq!(request.addr, "/ch/1/fdr");

        // Unrelated interleaved traffic (e.g. another node's unsolicited value).
        let unrelated = OscMessage::new("/ch/2/mute", vec![OscArg::Int(1)]);
        console_sock
            .send_to(&encode(&unrelated).unwrap(), from)
            .unwrap();

        let reply = OscMessage::new(
            "/ch/1/fdr",
            vec![
                OscArg::Str("-3.0".to_string()),
                OscArg::Float(0.4),
                OscArg::Float(-3.0),
            ],
        );
        console_sock
            .send_to(&encode(&reply).unwrap(), from)
            .unwrap();
    });

    let reply = client
        .request(
            &osc::get_param("/ch/1/fdr").unwrap(),
            Duration::from_secs(2),
        )
        .unwrap();
    match osc::parse_param_reply(&reply).unwrap().facets {
        ParamFacets::Float { value, .. } => assert_eq!(value, -3.0),
        other => panic!("expected Float facets, got {other:?}"),
    }

    // The unrelated message arrived first on the wire but must be exposed (in arrival
    // order), not dropped.
    let unsolicited = client.take_unsolicited();
    assert_eq!(unsolicited.len(), 1);
    assert_eq!(unsolicited[0].addr, "/ch/2/mute");

    responder.join().unwrap();
}

// ---------------------------------------------------------------------------
// R75: lost request/reply + retry policy
// ---------------------------------------------------------------------------

#[test]
fn lost_reply_succeeds_after_retry() {
    // Fake console: ignores the first request entirely, answers the second.
    let console_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let console_addr = console_sock.local_addr().unwrap();
    let client = WingOscClient::connect_addr(console_addr).unwrap();

    let responder = std::thread::spawn(move || {
        let mut buf = [0u8; 1024];
        // Drop the first datagram on the floor.
        let (_n, _from) = console_sock.recv_from(&mut buf).unwrap();
        // Answer the retry.
        let (n, from) = console_sock.recv_from(&mut buf).unwrap();
        let request = decode(&buf[..n]).unwrap();
        assert_eq!(request.addr, "/ch/1/fdr");
        let reply = OscMessage::new(
            "/ch/1/fdr",
            vec![
                OscArg::Str("-4.0".to_string()),
                OscArg::Float(0.3),
                OscArg::Float(-4.0),
            ],
        );
        console_sock
            .send_to(&encode(&reply).unwrap(), from)
            .unwrap();
    });

    let policy = RequestPolicy {
        attempts: 3,
        timeout_per_attempt: Duration::from_millis(300),
    };
    let started = Instant::now();
    let reply = client
        .request_with_policy(&osc::get_param("/ch/1/fdr").unwrap(), policy)
        .unwrap();
    // At least one full per-attempt timeout must have elapsed for the retry to have
    // been sent at all.
    assert!(started.elapsed() >= Duration::from_millis(300));
    match osc::parse_param_reply(&reply).unwrap().facets {
        ParamFacets::Float { value, .. } => assert_eq!(value, -4.0),
        other => panic!("expected Float facets, got {other:?}"),
    }

    responder.join().unwrap();
}

#[test]
fn every_attempt_lost_returns_typed_retries_exhausted_error() {
    // Fake console: never answers at all.
    let console_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let console_addr = console_sock.local_addr().unwrap();
    let client = WingOscClient::connect_addr(console_addr).unwrap();

    let policy = RequestPolicy {
        attempts: 3,
        timeout_per_attempt: Duration::from_millis(100),
    };
    let started = Instant::now();
    let err = client
        .request_with_policy(&osc::get_param("/ch/1/fdr").unwrap(), policy)
        .unwrap_err();
    let elapsed = started.elapsed();

    match err {
        OscError::RetriesExhausted { attempts } => assert_eq!(attempts, 3),
        other => panic!("expected RetriesExhausted, got {other:?}"),
    }
    // Roughly attempts * timeout_per_attempt (300ms), generously bounded.
    assert!(elapsed >= Duration::from_millis(300));
    assert!(elapsed < Duration::from_secs(2));

    // console_sock is dropped here without ever responding.
    drop(console_sock);
}

fn fdr_reply(addr: &str, value: f32) -> OscMessage {
    OscMessage::new(
        addr,
        vec![
            OscArg::Str(format!("{value}")),
            OscArg::Float(0.5),
            OscArg::Float(value),
        ],
    )
}

#[test]
fn garbage_datagram_before_the_reply_is_skipped() {
    // Fake console: answers each request with an undecodable datagram, then the real
    // reply. Neither `request` nor `request_with_policy` may give up on the garbage.
    let console_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let console_addr = console_sock.local_addr().unwrap();
    let client = WingOscClient::connect_addr(console_addr).unwrap();

    let responder = std::thread::spawn(move || {
        for _ in 0..2 {
            let mut buf = [0u8; 1024];
            let (_n, from) = console_sock.recv_from(&mut buf).unwrap();
            console_sock.send_to(b"garbage!", from).unwrap();
            let reply = encode(&fdr_reply("/ch/1/fdr", -5.0)).unwrap();
            console_sock.send_to(&reply, from).unwrap();
        }
    });

    let get_fdr = osc::get_param("/ch/1/fdr").unwrap();
    let reply = client.request(&get_fdr, Duration::from_secs(2)).unwrap();
    assert_eq!(reply, fdr_reply("/ch/1/fdr", -5.0));
    let policy = RequestPolicy {
        attempts: 1,
        timeout_per_attempt: Duration::from_secs(2),
    };
    let reply = client.request_with_policy(&get_fdr, policy).unwrap();
    assert_eq!(reply, fdr_reply("/ch/1/fdr", -5.0));
    // Skipped, not buffered as unsolicited traffic.
    assert!(client.take_unsolicited().is_empty());

    responder.join().unwrap();
}

#[test]
fn toggle_with_a_lost_reply_is_sent_once_and_not_retried() {
    // Fake console: applies (counts) every toggle it receives but never replies, as if
    // each reply were lost. A retry would flip the parameter back.
    let console_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let console_addr = console_sock.local_addr().unwrap();
    console_sock
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let client = WingOscClient::connect_addr(console_addr).unwrap();

    let counter = std::thread::spawn(move || {
        let mut buf = [0u8; 1024];
        let mut toggles = 0;
        while let Ok((n, _from)) = console_sock.recv_from(&mut buf) {
            assert_eq!(
                decode(&buf[..n]).unwrap(),
                osc::toggle("/ch/1/mute").unwrap()
            );
            toggles += 1;
        }
        toggles
    });

    let policy = RequestPolicy {
        attempts: 3,
        timeout_per_attempt: Duration::from_millis(100),
    };
    let err = client
        .request_with_policy(&osc::toggle("/ch/1/mute").unwrap(), policy)
        .unwrap_err();
    assert!(matches!(err, OscError::Timeout), "got {err:?}");
    assert_eq!(counter.join().unwrap(), 1);
}

#[test]
fn unsolicited_buffer_is_capped_and_counts_drops() {
    // Fake console: floods more unrelated messages than the cap, then the reply.
    let flood = UNSOLICITED_CAP + 76;
    let console_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let console_addr = console_sock.local_addr().unwrap();
    let client = WingOscClient::connect_addr(console_addr).unwrap();

    let responder = std::thread::spawn(move || {
        let mut buf = [0u8; 1024];
        let (_n, from) = console_sock.recv_from(&mut buf).unwrap();
        for i in 0..flood {
            let event = OscMessage::new("/ch/2/mute", vec![OscArg::Int(i as i32)]);
            console_sock
                .send_to(&encode(&event).unwrap(), from)
                .unwrap();
            // Pace the flood so loopback socket buffers never overflow.
            if i % 64 == 63 {
                std::thread::sleep(Duration::from_millis(2));
            }
        }
        let reply = encode(&fdr_reply("/ch/1/fdr", -6.0)).unwrap();
        console_sock.send_to(&reply, from).unwrap();
    });

    let reply = client
        .request(
            &osc::get_param("/ch/1/fdr").unwrap(),
            Duration::from_secs(5),
        )
        .unwrap();
    assert_eq!(reply, fdr_reply("/ch/1/fdr", -6.0));
    responder.join().unwrap();

    let unsolicited = client.take_unsolicited();
    assert_eq!(unsolicited.len(), UNSOLICITED_CAP);
    // The oldest were dropped; the newest survive in arrival order.
    assert_eq!(unsolicited[0].args, vec![OscArg::Int(76)]);
    assert_eq!(
        unsolicited.last().unwrap().args,
        vec![OscArg::Int(flood as i32 - 1)]
    );
    assert_eq!(client.take_unsolicited_dropped(), 76);
    assert_eq!(client.take_unsolicited_dropped(), 0);
}

#[test]
fn reply_port_request_matches_the_plain_path_reply() {
    // Page 21: `/%<port>/ch/1/fdr` gets the plain `/ch/1/fdr` reply, on `<port>`.
    let console_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let console_addr = console_sock.local_addr().unwrap();
    let reply_port = UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let client = WingOscClient::connect_addr(console_addr)
        .unwrap()
        .bind_reply_port(reply_port)
        .unwrap();

    let responder = std::thread::spawn(move || {
        let mut buf = [0u8; 1024];
        let (n, _from) = console_sock.recv_from(&mut buf).unwrap();
        let request = decode(&buf[..n]).unwrap();
        assert_eq!(request.addr, format!("/%{reply_port}/ch/1/fdr"));
        let reply = encode(&fdr_reply("/ch/1/fdr", -7.0)).unwrap();
        console_sock
            .send_to(&reply, ("127.0.0.1", reply_port))
            .unwrap();
    });

    let request = osc::with_reply_port(reply_port, osc::get_param("/ch/1/fdr").unwrap());
    let reply = client.request(&request, Duration::from_secs(2)).unwrap();
    assert_eq!(reply, fdr_reply("/ch/1/fdr", -7.0));
    assert!(client.take_unsolicited().is_empty());

    responder.join().unwrap();
}

#[cfg(feature = "propmap")]
#[test]
fn hash_request_matches_the_plain_path_reply() {
    // Page 21: `/#<hash>` "would return the same data" as the path form.
    let console_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let console_addr = console_sock.local_addr().unwrap();
    let client = WingOscClient::connect_addr(console_addr).unwrap();

    let responder = std::thread::spawn(move || {
        let mut buf = [0u8; 1024];
        let (_n, from) = console_sock.recv_from(&mut buf).unwrap();
        let reply = encode(&fdr_reply("/ch/1/fdr", -8.0)).unwrap();
        console_sock.send_to(&reply, from).unwrap();
    });

    let id = libwing::WingConsole::name_to_id("/ch/1/fdr").unwrap();
    let reply = client
        .request(&osc::get_param_by_id(id), Duration::from_secs(2))
        .unwrap();
    assert_eq!(reply, fdr_reply("/ch/1/fdr", -8.0));

    responder.join().unwrap();
}

// ---------------------------------------------------------------------------
// R4: subscriptions
// ---------------------------------------------------------------------------

#[test]
fn subscribe_message_bytes_are_exact() {
    // Page 30: "/*b~", "/*s~", "/*S~" -- bare 4-byte addresses, same compact shape as
    // any other zero-argument GET.
    let cases = [
        (SubscriptionFormat::Binary, "/*b"),
        (SubscriptionFormat::OscTriplet, "/*s"),
        (SubscriptionFormat::OscNative, "/*S"),
    ];
    for (format, addr) in cases {
        let msg = osc::subscribe(format);
        assert_eq!(msg.addr, addr);
        assert!(msg.args.is_empty());
        let bytes = encode(&msg).unwrap();
        assert_eq!(bytes.len() % 4, 0);
        assert_eq!(decode(&bytes).unwrap(), msg);
    }
}

#[test]
fn poll_event_classifies_triplet_binary_and_raw_traffic() {
    let console_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let console_addr = console_sock.local_addr().unwrap();
    let client = WingOscClient::connect_addr(console_addr).unwrap();

    let responder = std::thread::spawn(move || {
        let mut buf = [0u8; 1024];
        // The subscribe message itself.
        let (n, from) = console_sock.recv_from(&mut buf).unwrap();
        let sub = decode(&buf[..n]).unwrap();
        assert_eq!(sub.addr, "/*s");

        // A /*s triplet event.
        let triplet = OscMessage::new(
            "/ch/1/fdr",
            vec![
                OscArg::Str("-1.0".to_string()),
                OscArg::Float(0.5),
                OscArg::Float(-1.0),
            ],
        );
        console_sock
            .send_to(&encode(&triplet).unwrap(), from)
            .unwrap();

        // A /*b-shaped binary event: address "/", single blob arg.
        let binary = OscMessage::new("/", vec![OscArg::Blob(vec![1, 2, 3, 4])]);
        console_sock
            .send_to(&encode(&binary).unwrap(), from)
            .unwrap();

        // Something unrecognized (e.g. a stray node ack) -- must surface as Raw, not
        // be dropped.
        let ack = OscMessage::new("/*", vec![OscArg::Str("OK".to_string())]);
        console_sock.send_to(&encode(&ack).unwrap(), from).unwrap();
    });

    client.subscribe(SubscriptionFormat::OscTriplet).unwrap();

    match client.poll_event(Duration::from_secs(2)).unwrap() {
        OscEvent::Param(reply) => {
            assert_eq!(reply.path, "/ch/1/fdr");
            match reply.facets {
                ParamFacets::Float { value, .. } => assert_eq!(value, -1.0),
                other => panic!("expected Float facets, got {other:?}"),
            }
        }
        other => panic!("expected Param event, got {other:?}"),
    }

    match client.poll_event(Duration::from_secs(2)).unwrap() {
        OscEvent::Binary(data) => assert_eq!(data, vec![1, 2, 3, 4]),
        other => panic!("expected Binary event, got {other:?}"),
    }

    match client.poll_event(Duration::from_secs(2)).unwrap() {
        OscEvent::Raw(msg) => assert_eq!(msg.addr, "/*"),
        other => panic!("expected Raw event, got {other:?}"),
    }

    responder.join().unwrap();
}

#[test]
fn poll_event_classifies_native_single_tag_events() {
    // /*S events: bare ",f"/",i" -- no display/raw facet.
    let float_event = OscMessage::new("/ch/1/fdr", vec![OscArg::Float(-6.0)]);
    match osc::parse_param_reply(&float_event).unwrap().facets {
        ParamFacets::NativeFloat(v) => assert_eq!(v, -6.0),
        other => panic!("expected NativeFloat, got {other:?}"),
    }

    let int_event = OscMessage::new("/ch/1/mute", vec![OscArg::Int(1)]);
    match osc::parse_param_reply(&int_event).unwrap().facets {
        ParamFacets::NativeInt(v) => assert_eq!(v, 1),
        other => panic!("expected NativeInt, got {other:?}"),
    }
}

#[test]
fn poll_event_requires_an_active_subscription() {
    let console_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let console_addr = console_sock.local_addr().unwrap();
    let client = WingOscClient::connect_addr(console_addr).unwrap();

    let err = client.poll_event(Duration::from_millis(50)).unwrap_err();
    assert!(matches!(err, OscError::Malformed(_)));
}

#[test]
fn subscription_and_renewal_target_the_bound_reply_port() {
    let console_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let console_addr = console_sock.local_addr().unwrap();
    let reply_port = UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let client = WingOscClient::connect_addr(console_addr)
        .unwrap()
        .bind_reply_port(reply_port)
        .unwrap();

    client
        .subscribe_with_renewal(SubscriptionFormat::OscTriplet, Duration::ZERO)
        .unwrap();
    client.renew().unwrap();

    let mut buf = [0u8; 1024];
    for _ in 0..2 {
        let (n, _) = console_sock.recv_from(&mut buf).unwrap();
        let message = decode(&buf[..n]).unwrap();
        assert_eq!(message.addr, format!("/%{reply_port}/*s"));
        assert!(message.args.is_empty());
    }
}

#[test]
fn poll_event_renews_the_subscription_on_a_short_injected_cadence() {
    // Drive renewal on a short, deterministic interval (rather than the real 10s
    // expiry) and assert the subscribe message is re-sent that often while
    // `poll_event` is blocked waiting (with no events ever arriving).
    let console_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let console_addr = console_sock.local_addr().unwrap();
    console_sock
        .set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    let client = WingOscClient::connect_addr(console_addr).unwrap();

    client
        .subscribe_with_renewal(SubscriptionFormat::OscTriplet, Duration::from_millis(50))
        .unwrap();

    let mut buf = [0u8; 1024];
    let mut renewals = 0;
    let deadline = Instant::now() + Duration::from_millis(400);
    while Instant::now() < deadline && renewals < 3 {
        // poll_event will renew internally while blocked; give it a small timeout so
        // this loop can also keep receiving on the fake-console socket.
        let _ = client.poll_event(Duration::from_millis(60));
        if let Ok((n, _from)) = console_sock.recv_from(&mut buf) {
            let msg = decode(&buf[..n]).unwrap();
            assert_eq!(msg.addr, "/*s");
            renewals += 1;
        }
    }

    assert!(
        renewals >= 2,
        "expected at least 2 renewals (initial subscribe already sent separately), got {renewals}"
    );
}

// ---------------------------------------------------------------------------
// R75: local port conflict
// ---------------------------------------------------------------------------

#[test]
fn bind_reply_port_on_an_occupied_port_returns_a_typed_error() {
    let occupied = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = occupied.local_addr().unwrap().port();

    let target = UdpSocket::bind("127.0.0.1:0").unwrap();
    let target_addr = target.local_addr().unwrap();

    let client = WingOscClient::connect_addr(target_addr).unwrap();
    match client.bind_reply_port(port) {
        Err(OscError::Io(_)) => {}
        Ok(_) => panic!("expected a bind conflict on an already-occupied port"),
        Err(other) => panic!("expected OscError::Io, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// R75: 32KB overflow
// ---------------------------------------------------------------------------

#[test]
fn oversized_node_set_local_payload_fails_to_encode() {
    let huge_value = "x".repeat(MAX_PACKET_BYTES);
    let msg = node_set_local("/ch/1", &[("name", &huge_value)]).unwrap();
    match encode(&msg) {
        Err(OscError::TooLarge(size)) => assert!(size > MAX_PACKET_BYTES),
        other => panic!("expected TooLarge, got {other:?}"),
    }
}

#[test]
fn buffer_overflow_ack_parses_to_its_variant() {
    let ack = OscMessage::new("/*", vec![OscArg::Str("BUFFER OVERFLOW".to_string())]);
    match osc::parse_node_ack(&ack) {
        Err(OscError::Node(OscNodeError::BufferOverflow)) => {}
        other => panic!("expected Node(BufferOverflow), got {other:?}"),
    }
}

/// Sends `request` through a client and has a loopback console answer it with `answers`
/// in order; returns the client's result. `Err` from a responder send is passed back so
/// a test can skip what the host OS cannot send (macOS caps loopback UDP sends at 9 KB).
fn answer_with(
    request: OscMessage,
    answers: Vec<Vec<u8>>,
) -> (osc::Result<OscMessage>, std::io::Result<()>, WingOscClient) {
    let console_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let client = WingOscClient::connect_addr(console_sock.local_addr().unwrap()).unwrap();
    let responder = std::thread::spawn(move || {
        let mut buf = [0u8; 1024];
        let (_n, from) = console_sock.recv_from(&mut buf).unwrap();
        for answer in answers {
            console_sock.send_to(&answer, from)?;
        }
        Ok(())
    });
    let result = client.request(&request, Duration::from_millis(500));
    (result, responder.join().unwrap(), client)
}

#[test]
fn identity_answered_at_root_ack_address_matches_and_parses() {
    // WING 3.1.1 firmware answers `/?` at `/*`; the spec example uses `/?`.
    let payload = "WING,192.168.1.71,PGM,ngc-full,NO_SERIAL,3.1.1";
    let answer = OscMessage::new("/*", vec![OscArg::Str(payload.to_string())]);
    let (reply, sent, _client) = answer_with(osc::console_info(), vec![encode(&answer).unwrap()]);
    sent.unwrap();
    let info = osc::parse_console_info(&reply.unwrap()).unwrap();
    assert_eq!(info.firmware, "3.1.1");
}

#[test]
fn root_ack_answers_text_requests_but_never_a_plain_get() {
    let overflow = OscMessage::new("/*", vec![OscArg::Str("BUFFER OVERFLOW".to_string())]);
    let (reply, sent, _client) = answer_with(
        osc::node_dump("/").unwrap(),
        vec![encode(&overflow).unwrap()],
    );
    sent.unwrap();
    match osc::parse_node_ack(&reply.unwrap()) {
        Err(OscError::Node(OscNodeError::BufferOverflow)) => {}
        other => panic!("expected Node(BufferOverflow), got {other:?}"),
    }

    let (reply, sent, client) = answer_with(
        osc::get_param("/ch/1/fdr").unwrap(),
        vec![
            encode(&overflow).unwrap(),
            encode(&fdr_reply("/ch/1/fdr", -3.0)).unwrap(),
        ],
    );
    sent.unwrap();
    assert_eq!(reply.unwrap(), fdr_reply("/ch/1/fdr", -3.0));
    assert_eq!(client.take_unsolicited(), vec![overflow]);
}

#[test]
fn text_answer_above_32_kb_is_received_whole() {
    // One (IP-fragmented) datagram larger than MAX_PACKET_BYTES, as the console sends.
    let text = "x".repeat(MAX_PACKET_BYTES + 4096);
    // Built by hand: `encode` refuses to send above MAX_PACKET_BYTES.
    let mut answer = b"/ch\0,s\0\0".to_vec();
    answer.extend_from_slice(text.as_bytes());
    answer.extend_from_slice(&[0; 4]);
    let (reply, sent, _client) = answer_with(osc::node_dump("/ch").unwrap(), vec![answer]);
    if sent.is_err() {
        // shortcut: the host caps loopback datagrams (macOS: 9 KB); runs on Linux.
        return;
    }
    assert_eq!(reply.unwrap().args, vec![OscArg::Str(text)]);
}

// ---------------------------------------------------------------------------
// R75: wildcard-path validation
// ---------------------------------------------------------------------------

#[test]
fn get_param_rejects_wildcard_paths() {
    for bad in [
        "/ch/*/fdr",
        "/ch/?/fdr",
        "/ch/[1-2]/fdr",
        "/ch/{1,2}/fdr",
        "/ch/1 /fdr",
    ] {
        match osc::get_param(bad) {
            Err(OscError::Malformed(_)) => {}
            other => panic!("expected Malformed for {bad:?}, got {other:?}"),
        }
    }
}

#[test]
fn get_param_by_id_and_reply_port_forms_are_unaffected() {
    // These are the two deliberate non-literal address forms the spec documents; they
    // must never be rejected by the wildcard validator.
    let by_id = osc::get_param_by_id(0xf50f69f8u32 as i32);
    assert_eq!(by_id.addr, "/#f50f69f8");

    let normal = osc::get_param("/ch/1/fdr").unwrap();
    let redirected = osc::with_reply_port(23456, normal);
    assert_eq!(redirected.addr, "/%23456/ch/1/fdr");
}

// ---------------------------------------------------------------------------
// R6: transport availability map
// ---------------------------------------------------------------------------

#[test]
fn availability_map_labels_a_native_only_and_a_both_operation() {
    assert_eq!(
        transport_availability(Operation::SubscribeMeters),
        TransportAvailability::NativeOnly
    );
    assert_eq!(
        transport_availability(Operation::SetNodeValue),
        TransportAvailability::Both
    );
}
