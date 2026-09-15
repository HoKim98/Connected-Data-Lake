use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    thread,
};

#[test]
fn reassembles_masked_binary_fragments_and_answers_ping() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        assert_eq!(
            example_web::receive(&mut socket, true, 8).unwrap(),
            (2, b"hello".to_vec())
        );
    });
    let mut socket = TcpStream::connect(address).unwrap();
    // Independent RFC 6455 frames with a fixed test mask, fragmented around a
    // ping.
    socket
        .write_all(&[0x02, 0x82, 1, 2, 3, 4, b'h' ^ 1, b'e' ^ 2])
        .unwrap();
    socket
        .write_all(&[0x89, 0x81, 1, 2, 3, 4, b'?' ^ 1])
        .unwrap();
    let mut pong = [0; 3];
    socket.read_exact(&mut pong).unwrap();
    assert_eq!(pong, [0x8a, 1, b'?']);
    socket
        .write_all(&[0x80, 0x83, 1, 2, 3, 4, b'l' ^ 1, b'l' ^ 2, b'o' ^ 3])
        .unwrap();
    server.join().unwrap();
}

#[test]
fn rejects_unmasked_clients_and_oversized_frames_before_payload_allocation() {
    for header in [&[0x82, 0][..], &[0x82, 0xff, 0, 0, 0, 0, 0, 0x10, 0, 0][..]]
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            assert!(example_web::receive(&mut socket, true, 65536).is_err());
        });
        TcpStream::connect(address)
            .unwrap()
            .write_all(header)
            .unwrap();
        server.join().unwrap();
    }
}
