use std::{
    io::BufRead,
    process::{Child, Command, Stdio},
};
struct Server(Child);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn socket_roundtrip_and_rejected_write_preserve_real_file_bytes() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("image.bin");
    std::fs::write(&path, vec![0; 32 * 4096]).unwrap();
    let mut server = Server(
        Command::new(env!("CARGO_BIN_EXE_block-websocket-runner"))
            .arg(&path)
            .arg("127.0.0.1:0")
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut line = String::new();
    std::io::BufReader::new(server.0.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let address = line.trim().strip_prefix("http://").unwrap();
    let mut client =
        example_web::Client::connect(address, "/blocks", None).unwrap();
    let mut id = 0u32;
    let mut request = |op, lba: u64, count: u32, data: &[u8]| {
        id += 1;
        // Encode independently of the guest protocol implementation.
        let mut bytes = vec![0; 24];
        bytes[..5].copy_from_slice(b"CDLB\x01");
        bytes[5] = op;
        bytes[8..12].copy_from_slice(&id.to_le_bytes());
        bytes[12..16].copy_from_slice(&count.to_le_bytes());
        bytes[16..24].copy_from_slice(&lba.to_le_bytes());
        bytes.extend(data);
        let reply = client.exchange(&bytes).unwrap();
        assert_eq!(reply[8..24], bytes[8..24]);
        reply
    };
    assert_eq!(&request(0, 0, 0, &[])[24..], &32u64.to_le_bytes());
    let bytes: Vec<_> = (0..65536).map(|i| (i % 251) as u8).collect();
    assert_eq!(request(2, 16, 16, &bytes)[6], 0);
    assert_eq!(request(3, 0, 0, &[])[6], 0);
    assert_eq!(&request(1, 16, 16, &[])[24..], &bytes);
    assert_eq!(&std::fs::read(&path).unwrap()[65536..], &bytes);
    let before = std::fs::read(&path).unwrap();
    assert_eq!(request(2, 31, 2, &bytes[..8192])[6], 1);
    assert_eq!(request(2, 0, 1, b"short")[6], 1);
    assert_eq!(std::fs::read(&path).unwrap(), before);
}
