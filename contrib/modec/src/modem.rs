//! Desktop/modec/src/lib.rs AT session over the existing eDMA port work.

use alloc::{
    collections::VecDeque,
    format,
    string::{String, ToString},
    vec::Vec,
};
use core::time::Duration;

use anyhow::{Context, Result, ensure};
use wasm_direct_core::{builtins, error::ErrorKind};

use crate::{audio::Port, model::Budget};

/// One configured 8N1 device and its unread response bytes.
pub struct Modem<P: Port> {
    port: P,
    pending: VecDeque<u8>,
}

impl<P: Port> Modem<P> {
    pub fn new(port: P) -> Self {
        Self {
            port,
            pending: VecDeque::new(),
        }
    }

    pub async fn drain(&mut self) -> Result<()> {
        self.pending.clear();
        self.port.clear_input().await?;
        Ok(())
    }

    pub async fn close(self) -> Result<()> {
        self.port.close().await?;
        Ok(())
    }

    async fn read(
        &mut self,
        count: usize,
    ) -> wasm_direct_core::result::Result<Vec<u8>> {
        let mut bytes = Vec::with_capacity(count);
        if !self.pending.is_empty() {
            let count = count.min(self.pending.len());
            bytes.extend(self.pending.drain(..count));
        } else if self.port.read(&mut bytes, count as u64).await? == 0 {
            return Err(ErrorKind::UnexpectedEof.into());
        }
        Ok(bytes)
    }

    async fn write(&self, bytes: &[u8]) -> Result<()> {
        // Modem::open sets a 200 ms device timeout in the original service.
        Budget::after(200)
            .await?
            .run(self.port.write(bytes))
            .await?;
        Ok(())
    }

    pub async fn send_line(&mut self, line: &str) -> Result<()> {
        ensure!(!line.contains(['\r', '\n']), "AT command must be one line");
        self.write(format!("{line}\r\n").as_bytes()).await
    }

    pub async fn cmd(
        &mut self,
        line: &str,
        timeout: Duration,
    ) -> Result<String> {
        self.send_line(line).await?;
        self.collect(timeout, |acc| {
            acc.contains("\nOK")
                || acc.starts_with("OK")
                || acc.contains("ERROR")
                || acc.contains("+CME ERROR")
                || acc.contains("+CMS ERROR")
        })
        .await
    }

    pub async fn collect(
        &mut self,
        timeout: Duration,
        done: impl Fn(&str) -> bool,
    ) -> Result<String> {
        let mut acc = String::new();
        // A buffered response completes without submitting device work.
        while !self.pending.is_empty() {
            let count = self.pending.len().min(512);
            let bytes: Vec<u8> = self.pending.drain(..count).collect();
            acc.push_str(&String::from_utf8_lossy(&bytes));
            if done(&acc) {
                return Ok(acc);
            }
        }
        let budget = Budget::after(u64::try_from(timeout.as_millis())?).await?;
        // One deadline owns the whole response, including fragmented reads.
        let result = budget
            .run(async {
                loop {
                    let bytes = self.read(512).await?;
                    acc.push_str(&String::from_utf8_lossy(&bytes));
                    if done(&acc) {
                        return Ok(());
                    }
                }
            })
            .await;
        match result {
            Ok(()) => Ok(acc),
            Err(error) if *error.kind() == ErrorKind::TimedOut => Ok(acc),
            Err(error) => Err(error.into()),
        }
    }

    pub async fn expect(
        &mut self,
        token: &str,
        timeout: Duration,
    ) -> Result<String> {
        let response = self
            .collect(timeout, |acc| {
                acc.contains(token) || acc.contains("ERROR")
            })
            .await?;
        ensure!(
            !response.contains("ERROR"),
            "Modem error: {}",
            response.trim()
        );
        ensure!(
            response.contains(token),
            "Modem response omitted {token}: {}",
            response.trim()
        );
        Ok(response)
    }

    pub async fn upload(&mut self, name: &str, data: &[u8]) -> Result<()> {
        quoted(name)?;
        self.send_line(&format!("AT+QFUPL=\"{name}\",{}", data.len()))
            .await?;
        self.expect("CONNECT", Duration::from_secs(10)).await?;
        for chunk in data.chunks(1024) {
            self.write(chunk).await?;
            builtins::time::sleep(Duration::from_millis(15)).await?;
        }
        self.expect("+QFUPL:", Duration::from_secs(60)).await?;
        Ok(())
    }

    pub async fn file_size(&mut self, name: &str) -> Result<usize> {
        quoted(name)?;
        let response = self
            .cmd(&format!("AT+QFLST=\"{name}\""), Duration::from_secs(10))
            .await?;
        response
            .lines()
            .find(|line| line.contains("+QFLST:"))
            .and_then(|line| line.rsplit(',').next())
            .and_then(|size| size.trim().parse().ok())
            .context("Modem file size is absent")
    }

    pub async fn download(
        &mut self,
        name: &str,
        size: usize,
    ) -> Result<Vec<u8>> {
        quoted(name)?;
        self.send_line(&format!("AT+QFDWL=\"{name}\"")).await?;
        let bytes = self
            .read_after_connect(
                size,
                Duration::from_secs(15),
                Duration::from_secs(120),
            )
            .await?;
        self.collect(Duration::from_secs(10), |acc| acc.contains("OK"))
            .await?;
        Ok(bytes)
    }

    pub async fn send_sms(
        &mut self,
        number: &str,
        text: &str,
    ) -> Result<String> {
        quoted(number)?;
        ensure!(
            !text.contains('\u{001a}'),
            "SMS body contains its submission delimiter"
        );
        let ascii = text.is_ascii();
        self.cmd("AT+CMGF=1", Duration::from_secs(5)).await?;
        if ascii {
            self.cmd("AT+CSCS=\"GSM\"", Duration::from_secs(5)).await?;
            self.cmd("AT+CSMP=17,167,0,0", Duration::from_secs(5))
                .await?;
        } else {
            self.cmd("AT+CSCS=\"UCS2\"", Duration::from_secs(5)).await?;
            self.cmd("AT+CSMP=17,167,0,8", Duration::from_secs(5))
                .await?;
        }
        let to = if ascii {
            number.to_string()
        } else {
            to_ucs2_hex(number)
        };
        let body = if ascii {
            text.to_string()
        } else {
            to_ucs2_hex(text)
        };
        let result = async {
            self.send_line(&format!("AT+CMGS=\"{to}\"")).await?;
            self.expect(">", Duration::from_secs(10)).await?;
            self.write(body.as_bytes()).await?;
            self.write(&[0x1a]).await?;
            let response = self
                .collect(Duration::from_secs(60), |acc| {
                    (acc.contains("+CMGS:") && final_ok(acc))
                        || acc.contains("ERROR")
                })
                .await?;
            ensure!(
                response.contains("+CMGS:") && ok(&response),
                "SMS submission failed: {}",
                response.trim()
            );
            Ok(response)
        }
        .await;
        // Restore the receive alphabet even after a rejected submission.
        if !ascii {
            if let Err(error) =
                self.cmd("AT+CSCS=\"GSM\"", Duration::from_secs(5)).await
            {
                ::wasm_direct_core::tracing::warn!(
                    "failed to restore the GSM alphabet: {error}"
                );
            }
        }
        result
    }

    pub async fn write_raw(&mut self, data: &[u8]) -> Result<()> {
        for chunk in data.chunks(1024) {
            self.write(chunk).await?;
            builtins::time::sleep(Duration::from_millis(10)).await?;
        }
        Ok(())
    }

    pub async fn read_exact_bytes(
        &mut self,
        size: usize,
        timeout: Duration,
    ) -> Result<Vec<u8>> {
        if size == 0 {
            return Ok(Vec::new());
        }
        let mut data = Vec::with_capacity(size);
        let buffered = self.pending.len().min(size);
        data.extend(self.pending.drain(..buffered));
        if data.len() == size {
            return Ok(data);
        }
        let budget = Budget::after(u64::try_from(timeout.as_millis())?).await?;
        budget
            .run(async {
                while data.len() < size {
                    let want = (size - data.len()).min(2048);
                    data.extend(self.read(want).await?);
                }
                Ok(())
            })
            .await?;
        Ok(data)
    }

    pub async fn read_until(
        &mut self,
        delimiter: &[u8],
        timeout: Duration,
    ) -> Result<Vec<u8>> {
        ensure!(!delimiter.is_empty(), "Empty response delimiter");
        let mut acc: Vec<u8> = self.pending.drain(..).collect();
        let buffered = find_bytes(&acc, delimiter);
        let end = if let Some(end) = buffered {
            end + delimiter.len()
        } else {
            let budget =
                Budget::after(u64::try_from(timeout.as_millis())?).await?;
            budget
                .run(async {
                    loop {
                        acc.extend(self.read(2048).await?);
                        if let Some(end) = find_bytes(&acc, delimiter) {
                            return Ok(end + delimiter.len());
                        }
                    }
                })
                .await?
        };
        // The following binary payload belongs to the next exact read.
        self.pending.extend(acc.drain(end..));
        Ok(acc)
    }

    pub async fn read_after_connect(
        &mut self,
        size: usize,
        connect_timeout: Duration,
        read_timeout: Duration,
    ) -> Result<Vec<u8>> {
        let budget =
            Budget::after(u64::try_from(connect_timeout.as_millis())?).await?;
        let mut acc = Vec::new();
        let start = budget
            .run(async {
                loop {
                    if let Some(start) = payload_start(&acc) {
                        return Ok(start);
                    }
                    if find_bytes(&acc, b"ERROR").is_some() {
                        return Err(ErrorKind::InvalidData.into());
                    }
                    acc.extend(self.read(2048).await?);
                }
            })
            .await?;
        let mut data = acc.split_off(start);
        if data.len() >= size {
            // Retain the following status line for the next collect operation.
            self.pending.extend(data.drain(size..));
        } else {
            data.extend(
                self.read_exact_bytes(size - data.len(), read_timeout)
                    .await?,
            );
        }
        Ok(data)
    }
}

fn quoted(value: &str) -> Result<()> {
    ensure!(
        !value.is_empty() && !value.contains(['"', '\r', '\n', '\0']),
        "Invalid quoted AT argument"
    );
    Ok(())
}

pub fn ok(response: &str) -> bool {
    final_ok(response) && !response.contains("ERROR")
}

/// Whether a line of `response` is the final result code `OK`.
fn final_ok(response: &str) -> bool {
    response.lines().any(|line| line.trim() == "OK")
}

pub fn rssi_dbm(response: &str) -> Option<i32> {
    let index = response.find("+CSQ:")? + 5;
    let rssi: i32 = response[index..]
        .trim_start()
        .split(',')
        .next()?
        .trim()
        .parse()
        .ok()?;
    if rssi == 99 {
        None
    } else {
        (-113_i32).checked_add(rssi.checked_mul(2)?)
    }
}

fn to_ucs2_hex(text: &str) -> String {
    text.encode_utf16()
        .map(|unit| format!("{unit:04X}"))
        .collect()
}

fn payload_start(acc: &[u8]) -> Option<usize> {
    let start = find_bytes(acc, b"CONNECT")?;
    let end = find_bytes(&acc[start..], b"\r\n")?;
    Some(start + end + 2)
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}
