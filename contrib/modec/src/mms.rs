//! Desktop/modec/src/mms.rs PDU and modem HTTP operations over eDMA.

use alloc::{
    format,
    string::{String, ToString},
    vec::Vec,
};
use core::time::Duration;

use anyhow::{Context, Result, ensure};
use wasm_direct_core::builtins;

use crate::{
    audio::Port,
    files::{self, Address},
    model::Budget,
    modem::{Modem, ok},
};

pub async fn ensure_data<P: Port>(
    modem: &mut Modem<P>,
    apn: &str,
) -> Result<String> {
    ensure!(
        !apn.is_empty() && !apn.contains(['"', '\r', '\n', '\0']),
        "Invalid APN"
    );
    let response = modem.cmd("AT+QIACT?", Duration::from_secs(20)).await?;
    ensure!(
        ok(&response),
        "PDP context query failed: {}",
        response.trim()
    );
    if let Some(active) = active_context(&response) {
        return Ok(active.into());
    }
    command(modem, &format!("AT+QICSGP=1,1,\"{apn}\",\"\",\"\",1"), 10).await?;
    command(modem, "AT+QIACT=1", 150).await?;
    let response = modem.cmd("AT+QIACT?", Duration::from_secs(20)).await?;
    ensure!(
        ok(&response),
        "PDP context query failed: {}",
        response.trim()
    );
    active_context(&response)
        .map(String::from)
        .context("PDP context 1 is not active")
}

fn active_context(response: &str) -> Option<&str> {
    response.lines().map(str::trim).find(|line| {
        line.strip_prefix("+QIACT:")
            .and_then(|value| value.split(',').next())
            .is_some_and(|id| id.trim() == "1")
    })
}

async fn command<P: Port>(
    modem: &mut Modem<P>,
    line: &str,
    seconds: u64,
) -> Result<()> {
    let response = modem.cmd(line, Duration::from_secs(seconds)).await?;
    ensure!(ok(&response), "Modem command failed: {}", response.trim());
    Ok(())
}

pub async fn encode_send_req(
    to: &str,
    text: &str,
    image: Option<(&str, &[u8])>,
) -> Result<Vec<u8>> {
    let stamp = builtins::clock::wall_clock_now().await?.as_second();
    Ok(encode_send_req_at(
        u64::try_from(stamp).unwrap_or(0),
        to,
        text,
        image,
    ))
}

pub fn encode_send_req_at(
    stamp: u64,
    to: &str,
    text: &str,
    image: Option<(&str, &[u8])>,
) -> Vec<u8> {
    let mut p = Vec::new();

    // X-Mms-Message-Type = m-send-req
    p.extend_from_slice(&[0x8C, 0x80]);
    // X-Mms-Transaction-Id
    p.push(0x98);
    p.extend_from_slice(format!("T{}", stamp).as_bytes());
    p.push(0);
    // X-Mms-MMS-Version = 1.2
    p.extend_from_slice(&[0x8D, 0x92]);
    // From = insert-address-token (망이 발신번호를 채운다)
    p.extend_from_slice(&[0x89, 0x01, 0x81]);
    // To = +82…/TYPE=PLMN
    p.push(0x97);
    p.extend_from_slice(format!("{to}/TYPE=PLMN").as_bytes());
    p.push(0);
    // Content-Type = application/vnd.wap.multipart.mixed
    p.extend_from_slice(&[0x84, 0xA3]);

    // 본문: 엔트리 수 + (헤더길이, 데이터길이, 헤더, 데이터)*
    let mut parts: Vec<(u8, Vec<u8>)> = Vec::new();
    if !text.is_empty() {
        parts.push((0x83, text.as_bytes().to_vec())); // text/plain
    }
    if let Some((mime, bytes)) = image {
        let code = match mime {
            "image/jpeg" => 0x9E,
            "image/gif" => 0x9D,
            "image/png" => 0x9Cu8,
            _ => 0x9E,
        };
        parts.push((code, bytes.to_vec()));
    }
    write_uintvar(&mut p, parts.len() as u32);
    for (ctype, data) in parts {
        write_uintvar(&mut p, 1); // 헤더 길이 (content-type 1바이트)
        write_uintvar(&mut p, data.len() as u32);
        p.push(ctype);
        p.extend_from_slice(&data);
    }
    p
}

/// WSP uintvar (7비트씩, 마지막 바이트만 최상위 비트 0)
fn write_uintvar(out: &mut Vec<u8>, mut v: u32) {
    let mut tmp = [0u8; 5];
    let mut n = 0;
    loop {
        tmp[n] = (v & 0x7F) as u8;
        n += 1;
        v >>= 7;
        if v == 0 {
            break;
        }
    }
    for i in (0..n).rev() {
        out.push(if i == 0 { tmp[i] } else { tmp[i] | 0x80 });
    }
}

pub async fn send<P: Port>(
    modem: &mut Modem<P>,
    mmsc: &str,
    apn: &str,
    number: &str,
    text: &str,
    image: Option<(&str, &[u8])>,
) -> Result<String> {
    ensure!(
        number.starts_with('+')
            && number[1..].bytes().all(|byte| byte.is_ascii_digit())
            && number.len() > 1,
        "MMS requires an explicit E.164 destination"
    );
    split_url(mmsc)?;
    ensure_data(modem, apn).await?;
    let pdu = encode_send_req(number, text, image).await?;
    let (status, body) = post(modem, mmsc, &pdu).await?;
    let head = String::from_utf8_lossy(&body[..body.len().min(300)])
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>();
    ensure!(
        (200..300).contains(&status),
        "MMSC response {status}: {head}"
    );
    Ok(format!(
        "HTTP {status}, {} bytes PDU, 응답 {head}",
        pdu.len()
    ))
}

pub async fn send_file<P: Port>(
    modem: &mut Modem<P>,
    files: &files::Client<'_>,
    root: &str,
    mmsc: &str,
    apn: &str,
    number: &str,
    text: &str,
    image: &Address,
    budget: Budget,
) -> Result<String> {
    let name = image
        .parts
        .last()
        .context("Image address is empty")?
        .to_lowercase();
    let mime = if name.ends_with(".png") {
        "image/png"
    } else if name.ends_with(".gif") {
        "image/gif"
    } else {
        "image/jpeg"
    };
    let bytes = files.read(root, image, budget).await?;
    send(modem, mmsc, apn, number, text, Some((mime, &bytes))).await
}

fn split_url(url: &str) -> Result<(&str, &str)> {
    ensure!(
        !url.chars().any(|c| c.is_control() || c.is_whitespace()),
        "Invalid MMS URL"
    );
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
        .context("MMS URL requires HTTP or HTTPS")?;
    let (host, path) = rest
        .find('/')
        .map(|index| (&rest[..index], &rest[index..]))
        .unwrap_or((rest, "/"));
    ensure!(
        !host.is_empty()
            && !host.contains(['@', '?', '#'])
            && !path.contains('#'),
        "Invalid MMS URL authority or fragment"
    );
    Ok((host, path))
}

fn completed<'a>(response: &'a str, prefix: &str) -> Option<&'a str> {
    response
        .split_inclusive('\n')
        .filter(|line| line.ends_with('\n'))
        .find_map(|line| line.trim().strip_prefix(prefix).map(str::trim))
}

async fn response<P: Port>(
    modem: &mut Modem<P>,
    prefix: &str,
    seconds: u64,
) -> Result<String> {
    let response = modem
        .collect(Duration::from_secs(seconds), |value| {
            completed(value, prefix).is_some() || value.contains("ERROR")
        })
        .await?;
    ensure!(
        !response.contains("ERROR"),
        "Modem HTTP request failed: {}",
        response.trim()
    );
    completed(&response, prefix)
        .map(String::from)
        .context("Modem HTTP result is incomplete")
}

fn result(response: &str) -> Result<(u16, Option<usize>)> {
    let mut values = response.split(',').map(str::trim);
    let code: u32 = values.next().context("Modem result absent")?.parse()?;
    ensure!(code == 0, "Modem HTTP error {code}");
    let status: u16 = values.next().context("HTTP status absent")?.parse()?;
    ensure!((100..600).contains(&status), "Invalid HTTP status");
    let length = values.next().map(str::parse).transpose()?;
    ensure!(values.next().is_none(), "Invalid modem HTTP result");
    Ok((status, length))
}

async fn url<P: Port>(modem: &mut Modem<P>, url: &str) -> Result<()> {
    modem
        .send_line(&format!("AT+QHTTPURL={},30", url.len()))
        .await?;
    modem.expect("CONNECT", Duration::from_secs(15)).await?;
    modem.write_raw(url.as_bytes()).await?;
    modem.expect("OK", Duration::from_secs(15)).await?;
    Ok(())
}

async fn read<P: Port>(
    modem: &mut Modem<P>,
    length: usize,
    headers: bool,
    seconds: u64,
) -> Result<Vec<u8>> {
    modem.send_line("AT+QHTTPREAD=60").await?;
    let bytes = if headers {
        modem
            .read_after_connect(
                0,
                Duration::from_secs(20),
                Duration::from_secs(seconds),
            )
            .await?;
        // The URC reports body length, excluding the enabled HTTP header.
        let header = modem
            .read_until(b"\r\n\r\n", Duration::from_secs(20))
            .await?;
        ensure!(
            header.starts_with(b"HTTP/"),
            "Invalid modem HTTP response header"
        );
        modem
            .read_exact_bytes(length, Duration::from_secs(seconds))
            .await?
    } else {
        modem
            .read_after_connect(
                length,
                Duration::from_secs(20),
                Duration::from_secs(seconds),
            )
            .await?
    };
    let code: u32 = response(modem, "+QHTTPREAD:", 5).await?.parse()?;
    ensure!(code == 0, "Modem HTTP body read failed: {code}");
    Ok(bytes)
}

pub async fn post<P: Port>(
    modem: &mut Modem<P>,
    address: &str,
    body: &[u8],
) -> Result<(u16, Vec<u8>)> {
    let (host, path) = split_url(address)?;
    command(modem, "AT+QHTTPCFG=\"contextid\",1", 10).await?;
    command(modem, "AT+QHTTPCFG=\"requestheader\",1", 10).await?;
    command(modem, "AT+QHTTPCFG=\"responseheader\",1", 10).await?;
    url(modem, address).await?;
    let head = [
        format!("POST {path} HTTP/1.1"),
        format!("Host: {host}"),
        "Content-Type: application/vnd.wap.mms-message".to_string(),
        format!("Content-Length: {}", body.len()),
        "Accept: */*".to_string(),
        "User-Agent: modemd/1.0".to_string(),
        "Connection: keep-alive".to_string(),
        String::new(),
        String::new(),
    ]
    .join("\r\n");
    let total = head
        .len()
        .checked_add(body.len())
        .context("HTTP request length overflow")?;
    modem
        .send_line(&format!("AT+QHTTPPOST={total},30,120"))
        .await?;
    modem.expect("CONNECT", Duration::from_secs(20)).await?;
    modem.write_raw(head.as_bytes()).await?;
    modem.write_raw(body).await?;
    let (status, length) = result(&response(modem, "+QHTTPPOST:", 150).await?)?;
    let bytes = match length {
        Some(0) => Vec::new(),
        Some(length) => read(modem, length, true, 60).await?,
        None => anyhow::bail!("MMSC response length is absent"),
    };
    Ok((status, bytes))
}

pub async fn http_get<P: Port>(
    modem: &mut Modem<P>,
    address: &str,
    apn: &str,
) -> Result<Vec<u8>> {
    split_url(address)?;
    ensure_data(modem, apn).await?;
    command(modem, "AT+QHTTPCFG=\"contextid\",1", 10).await?;
    command(modem, "AT+QHTTPCFG=\"requestheader\",0", 10).await?;
    command(modem, "AT+QHTTPCFG=\"responseheader\",0", 10).await?;
    url(modem, address).await?;
    modem.send_line("AT+QHTTPGET=60").await?;
    let (status, length) = result(&response(modem, "+QHTTPGET:", 90).await?)?;
    let length = length.context("MMS response length is absent")?;
    ensure!(length > 0, "MMS response body is empty");
    let bytes = read(modem, length, false, 120).await?;
    ensure!((200..300).contains(&status), "MMS response status {status}");
    Ok(bytes)
}

pub struct Part {
    pub name: String,
    pub bytes: Vec<u8>,
}

/// PDU 에서 첨부와 본문을 건져낸다. 매직 바이트로 이미지 구간을 자르고,
/// 남은 영역에서 읽을 수 있는 텍스트를 모은다.
pub fn extract_parts(pdu: &[u8]) -> Vec<Part> {
    let mut parts = Vec::new();
    let sigs: [(&[u8], &str, &[u8]); 3] = [
        (&[0xFF, 0xD8, 0xFF], "jpg", &[0xFF, 0xD9]),
        (b"\x89PNG\r\n\x1a\n", "png", b"IEND"),
        (b"GIF8", "gif", b"\x00\x3B"),
    ];
    for (magic, ext, end) in sigs {
        let mut from = 0;
        while let Some(start) = find(&pdu[from..], magic).map(|i| i + from) {
            let tail = find(&pdu[start..], end)
                .map(|i| start + i + end.len())
                .unwrap_or(pdu.len());
            parts.push(Part {
                name: format!("attachment-{}.{ext}", parts.len() + 1),
                bytes: pdu[start..tail].to_vec(),
            });
            from = tail;
            if from >= pdu.len() {
                break;
            }
        }
    }
    // 본문 텍스트. 한글은 UTF-8 다바이트라 ASCII 만 훑으면 통째로 사라진다 —
    // 바이트를 모아 두었다가 UTF-8 로 풀어야 한다.
    let mut runs: Vec<String> = Vec::new();
    let mut run: Vec<u8> = Vec::new();
    let flush = |run: &mut Vec<u8>, runs: &mut Vec<String>| {
        if let Ok(s) = core::str::from_utf8(run) {
            if s.trim().chars().count() >= 4 {
                runs.push(s.trim().to_string());
            }
        }
        run.clear();
    };
    for &b in pdu {
        if (0x20..0x7F).contains(&b) || b == b'\n' || b >= 0x80 {
            run.push(b);
        } else {
            flush(&mut run, &mut runs);
        }
    }
    flush(&mut run, &mut runs);

    // SMIL/MIME 뼈대는 본문이 아니다.
    let meta = |s: &&String| {
        let l = s.to_lowercase();
        !(l.contains("<smil")
            || l.contains("application/")
            || l.contains("text/")
            || l.ends_with(".txt")
            || l.ends_with(".xml")
            || l.starts_with("<?xml"))
    };
    let hangul = |s: &&String| s.chars().any(|c| ('가'..='힣').contains(&c));
    // 한글이 있으면 그것만 본문으로 친다 — 나머지는 거의 항상 헤더 부스러기다.
    let picked: Vec<&String> =
        runs.iter().filter(meta).filter(hangul).collect();
    let picked: Vec<&String> = if picked.is_empty() {
        runs.iter().filter(meta).collect()
    } else {
        picked
    };
    // "<text.000000> 실제 내용" 처럼 파트 이름이 앞에 붙어 오는 경우를 떼어
    // 낸다.
    let text = picked
        .iter()
        .map(|s| match s.find('>') {
            Some(i) if s.starts_with('<') => s[i + 1..].trim().to_string(),
            _ => s.to_string(),
        })
        .collect::<Vec<_>>()
        .join("\n");

    if !text.trim().is_empty() {
        parts.push(Part {
            name: "body.txt".into(),
            bytes: text.into_bytes(),
        });
    }
    parts
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}
