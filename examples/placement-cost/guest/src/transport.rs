//! Single-host TCP integration harness; not a distributed lakehouse
//! measurement.
use crate::engine::{self, Change, Delta, Joined, Row, Store};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Read, Write},
    net::{TcpListener, TcpStream},
    path::PathBuf,
    process::Command,
    thread,
    time::{Duration, Instant},
};
type E = Box<dyn std::error::Error + Send + Sync>;
fn invalid(s: impl ToString) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, s.to_string())
}
const MAX_FRAME: usize = 512 * 1024 * 1024;
fn send(s: &mut TcpStream, b: &[u8]) -> io::Result<()> {
    s.write_all(&(b.len() as u64).to_le_bytes())?;
    s.write_all(b)
}
fn recv(s: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut h = [0; 8];
    s.read_exact(&mut h)?;
    let n = usize::try_from(u64::from_le_bytes(h)).map_err(invalid)?;
    if n > MAX_FRAME {
        return Err(invalid("frame exceeds 512 MiB limit"));
    }
    let mut b = vec![0; n];
    s.read_exact(&mut b)?;
    Ok(b)
}
#[derive(Clone)]
pub(crate) struct Config {
    pub(crate) left: usize,
    pub(crate) right: usize,
    pub(crate) keys: usize,
    pub(crate) cycles: usize,
    pub(crate) changed: usize,
    pub(crate) batch: usize,
}
impl Config {
    pub(crate) fn get() -> Result<Self, E> {
        fn n(k: &str, d: usize) -> Result<usize, E> {
            Ok(wasm_direct_example_base::setting(k)
                .map(|s| s.parse())
                .unwrap_or(Ok(d))?)
        }
        let c = Self {
            left: n("PLACEMENT_LEFT", 10_000)?,
            right: n("PLACEMENT_RIGHT", 2_000)?,
            keys: n("PLACEMENT_KEYS", 1_000)?,
            cycles: n("PLACEMENT_CYCLES", 6)?,
            changed: n("PLACEMENT_CHANGED", 100)?,
            batch: n("PLACEMENT_BATCH", 1024)?,
        };
        if c.left == 0
            || c.right == 0
            || c.keys == 0
            || c.batch == 0
            || c.cycles == 0
            || c.changed > c.left
        {
            return Err(invalid("invalid placement dimensions").into());
        }
        Ok(c)
    }
}
pub(crate) fn fixture(c: &Config) -> Store {
    let mut s = Store::new();
    for i in 0..c.left {
        s.left.put(Row {
            id: i as u64,
            key: if i % 97 == 0 {
                None
            } else {
                Some((i % c.keys) as u64)
            },
            value: (i % 1000) as i64,
        });
    }
    for i in 0..c.right {
        s.right.put(Row {
            id: i as u64,
            key: Some((i % c.keys) as u64),
            value: 1 + (i % 7) as i64,
        });
    }
    s
}
pub(crate) fn mutation(s: &Store, c: &Config, cycle: usize) -> Delta {
    let mut changes = Vec::new();
    for i in 0..c.changed {
        let id = ((cycle * c.changed + i) % c.left) as u64;
        changes.push(if i % 11 == 0 {
            Change::Delete { right: false, id }
        } else {
            Change::Upsert {
                right: false,
                row: Row {
                    id,
                    key: Some((id + cycle as u64) % c.keys as u64),
                    value: ((id + cycle as u64) % 1000) as i64,
                },
            }
        });
    }
    // Dimension-side updates change matches; a fresh row exercises insertion.
    changes.push(Change::Upsert {
        right: true,
        row: Row {
            id: (cycle % c.right) as u64,
            key: Some(((cycle + 1) % c.keys) as u64),
            value: 2,
        },
    });
    changes.push(Change::Upsert {
        right: false,
        row: Row {
            id: c.left as u64 + cycle as u64,
            key: Some((cycle % c.keys) as u64),
            value: 500,
        },
    });
    let transition = cycle % 3 == 0;
    Delta {
        sequence: s.sequence + 1,
        pipeline: s.pipeline + u64::from(transition),
        minimum: if transition {
            if cycle % 2 == 0 { 400 } else { 100 }
        } else {
            s.minimum
        },
        changes,
    }
}
pub(crate) fn oracle(s: &Store) -> Result<Vec<Joined>, E> {
    // Separate nested-loop implementation; used only for correctness-sized
    // inputs.
    let mut rows = Vec::new();
    for l in s.left.rows.values() {
        if l.value < s.minimum {
            continue;
        }
        for r in s.right.rows.values() {
            if l.key.is_some() && l.key == r.key {
                rows.push(Joined {
                    left_id: l.id,
                    right_id: r.id,
                    key: l.key.unwrap(),
                    value: l
                        .value
                        .checked_mul(r.value)
                        .ok_or_else(|| invalid("oracle overflow"))?,
                });
            }
        }
    }
    Ok(rows)
}
fn server(
    listener: TcpListener,
    mut source: Store,
    c: Config,
) -> Result<(), E> {
    let (mut socket, _) = listener.accept()?;
    socket.set_nodelay(true)?;
    socket.set_read_timeout(Some(Duration::from_secs(60)))?;
    socket.set_write_timeout(Some(Duration::from_secs(60)))?;
    let mut journal: BTreeMap<u64, Delta> = BTreeMap::new();
    loop {
        let request = recv(&mut socket)?;
        let op = *request.first().ok_or_else(|| invalid("empty command"))?;
        match op {
            0 => return Ok(()),
            1 => {
                if request.len() != 9 {
                    return Err(invalid("bad advance command").into());
                }
                let cycle =
                    u64::from_le_bytes(request[1..].try_into()?) as usize;
                let capture = Instant::now();
                let d = mutation(&source, &c, cycle);
                source.apply(&d).map_err(invalid)?;
                journal.insert(d.sequence, d);
                let mut ack = source.sequence.to_le_bytes().to_vec();
                ack.extend_from_slice(
                    &(capture.elapsed().as_nanos() as u64).to_le_bytes(),
                );
                send(&mut socket, &ack)?;
            }
            2 => {
                let t = Instant::now();
                let bytes = engine::encode(&source.snapshot());
                let ns = t.elapsed().as_nanos() as u64;
                send(&mut socket, &ns.to_le_bytes())?;
                send(&mut socket, &bytes)?;
            }
            3 => {
                if request.len() != 9 {
                    return Err(invalid("bad journal cursor").into());
                }
                let cursor = u64::from_le_bytes(request[1..].try_into()?);
                let t = Instant::now();
                if cursor > source.sequence {
                    return Err(invalid("cursor ahead of source").into());
                }
                let messages: Vec<_> = journal
                    .range((
                        std::ops::Bound::Excluded(cursor),
                        std::ops::Bound::Unbounded,
                    ))
                    .map(|(_, d)| engine::encode(d))
                    .collect();
                let ns = t.elapsed().as_nanos() as u64;
                send(&mut socket, &ns.to_le_bytes())?;
                for bytes in messages {
                    send(&mut socket, &bytes)?;
                }
                send(&mut socket, &[])?;
            }
            4 => {
                let t = Instant::now();
                let count = source
                    .join(c.batch, |batch| {
                        send(&mut socket, &engine::encode_rows(batch))
                    })
                    .map_err(|e| invalid(format!("server join: {e:?}")))?;
                send(&mut socket, &[])?;
                let mut trailer = count.to_le_bytes().to_vec();
                trailer.extend_from_slice(
                    &(t.elapsed().as_nanos() as u64).to_le_bytes(),
                );
                send(&mut socket, &trailer)?;
            }
            _ => return Err(invalid("unknown command").into()),
        }
    }
}
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Answer {
    pub(crate) rows: u64,
    pub(crate) groups: BTreeMap<u64, (u64, i128)>,
    pub(crate) signatures: [u64; 2],
}
impl Answer {
    pub(crate) fn consume(&mut self, rows: &[Joined]) -> Result<(), E> {
        for r in rows {
            self.rows += 1;
            let g = self.groups.entry(r.key).or_default();
            g.0 += 1;
            g.1 =
                g.1.checked_add(i128::from(r.value))
                    .ok_or_else(|| invalid("group overflow"))?;
            // Order-sensitive internal validation.
            for v in [r.left_id, r.right_id, r.key, r.value as u64] {
                self.signatures[0] = self.signatures[0]
                    .wrapping_mul(1099511628211)
                    .wrapping_add(v);
                self.signatures[1] = self.signatures[1].rotate_left(17)
                    ^ v.wrapping_mul(0x9e3779b97f4a7c15);
            }
        }
        Ok(())
    }
}
pub(crate) fn local_answer(
    s: &Store,
    batch: usize,
    exact: Option<&[Joined]>,
) -> Result<Answer, E> {
    let mut answer = Answer::default();
    let mut offset = 0;
    s.join(batch, |rows| -> Result<(), E> {
        let received =
            engine::decode_rows(&engine::encode_rows(rows)).map_err(invalid)?;
        if let Some(expected) = exact {
            if expected.get(offset..offset + received.len())
                != Some(received.as_slice())
            {
                return Err(invalid(
                    "exact result batch differs from nested oracle",
                )
                .into());
            }
        }
        offset += received.len();
        answer.consume(&received)
    })
    .map_err(|e| invalid(format!("local join: {e:?}")))?;
    if exact.is_some_and(|x| x.len() != offset) {
        return Err(invalid("result count differs from oracle").into());
    }
    Ok(answer)
}
fn run(c: &Config, check: bool) -> Result<Vec<String>, E> {
    let mut records = Vec::new();
    let initial = fixture(c);
    let mut expected = initial.clone();
    let mut answers = Vec::new();
    let mut exact_answers = Vec::new();
    for cycle in 0..=c.cycles {
        if cycle > 0 {
            let d = mutation(&expected, c, cycle);
            expected.apply(&d).map_err(invalid)?;
        }
        let exact = if check {
            Some(oracle(&expected)?)
        } else {
            None
        };
        answers.push(local_answer(&expected, c.batch, exact.as_deref())?);
        exact_answers.push(exact);
    }
    let order_text = if check {
        "pull,offload,sync".to_string()
    } else {
        wasm_direct_example_base::setting("PLACEMENT_ORDER")
            .unwrap_or_else(|_| "pull,offload,sync".to_string())
    };
    let order: Vec<_> = order_text.split(',').collect();
    let mut sorted = order.clone();
    sorted.sort_unstable();
    if sorted != ["offload", "pull", "sync"] {
        return Err(invalid(
            "PLACEMENT_ORDER must contain pull, offload, sync once each",
        )
        .into());
    }
    for strategy in order {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let address = listener.local_addr()?;
        let source = initial.clone();
        let sc = c.clone();
        let worker = thread::spawn(move || server(listener, source, sc));
        let mut socket = TcpStream::connect(address)?;
        socket.set_nodelay(true)?;
        socket.set_read_timeout(Some(Duration::from_secs(60)))?;
        socket.set_write_timeout(Some(Duration::from_secs(60)))?;
        let mut replica = Store::new();
        let work = (|| -> Result<(), E> {
            for cycle in 0..=c.cycles {
                let boundary = Instant::now();
                let mut mutation_capture_ns = 0;
                let mut advance_roundtrip_ns = 0;
                if cycle > 0 {
                    let advance = Instant::now();
                    let mut command = vec![1];
                    command.extend_from_slice(&(cycle as u64).to_le_bytes());
                    send(&mut socket, &command)?;
                    let ack = recv(&mut socket)?;
                    if ack.len() != 16
                        || ack[..8] != (cycle as u64).to_le_bytes()
                    {
                        return Err(invalid(
                            "advance acknowledgement mismatch",
                        )
                        .into());
                    }
                    mutation_capture_ns =
                        u64::from_le_bytes(ack[8..].try_into()?);
                    advance_roundtrip_ns = advance.elapsed().as_nanos();
                }
                let start = Instant::now();
                let mut source_prepare_ns = 0;
                let mut sync_receive_ns = 0;
                let mut apply_ns = 0;
                let mut input_bytes = 0;
                let mut result_bytes = 0;
                let mut server_query_send_ns = 0;
                let answer = if strategy == "offload" {
                    send(&mut socket, &[4])?;
                    let mut a = Answer::default();
                    loop {
                        let bytes = recv(&mut socket)?;
                        result_bytes += 8 + bytes.len();
                        if bytes.is_empty() {
                            break;
                        }
                        let rows =
                            engine::decode_rows(&bytes).map_err(invalid)?;
                        if let Some(exact) = &exact_answers[cycle] {
                            let begin = a.rows as usize;
                            if exact.get(begin..begin + rows.len())
                                != Some(rows.as_slice())
                            {
                                return Err(invalid("TCP offload rows differ from independent nested oracle").into());
                            }
                        }
                        a.consume(&rows)?;
                    }
                    let trailer = recv(&mut socket)?;
                    result_bytes += 8 + trailer.len();
                    if trailer.len() != 16
                        || u64::from_le_bytes(trailer[0..8].try_into()?)
                            != a.rows
                    {
                        return Err(invalid("invalid result trailer").into());
                    }
                    server_query_send_ns =
                        u64::from_le_bytes(trailer[8..16].try_into()?);
                    a
                } else {
                    let transfer = Instant::now();
                    let mut messages = Vec::new();
                    if strategy == "pull" || cycle == 0 {
                        send(&mut socket, &[2])?;
                        let stamp = recv(&mut socket)?;
                        source_prepare_ns = u64::from_le_bytes(
                            stamp
                                .try_into()
                                .map_err(|_| invalid("bad source timing"))?,
                        );
                        let bytes = recv(&mut socket)?;
                        input_bytes += 8 + 8 + 8 + bytes.len();
                        messages.push(bytes);
                    } else {
                        let mut command = vec![3];
                        command
                            .extend_from_slice(&replica.sequence.to_le_bytes());
                        send(&mut socket, &command)?;
                        let stamp = recv(&mut socket)?;
                        source_prepare_ns = u64::from_le_bytes(
                            stamp
                                .try_into()
                                .map_err(|_| invalid("bad source timing"))?,
                        );
                        input_bytes += 16;
                        loop {
                            let bytes = recv(&mut socket)?;
                            input_bytes += 8 + bytes.len();
                            if bytes.is_empty() {
                                break;
                            }
                            messages.push(bytes);
                        }
                    }
                    sync_receive_ns = transfer.elapsed().as_nanos();
                    let apply = Instant::now();
                    for bytes in messages {
                        let d = engine::decode(&bytes).map_err(invalid)?;
                        if strategy == "pull" || cycle == 0 {
                            replica =
                                Store::from_snapshot(&d).map_err(invalid)?;
                        } else {
                            replica.apply(&d).map_err(invalid)?;
                        }
                    }
                    apply_ns = apply.elapsed().as_nanos();
                    local_answer(
                        &replica,
                        c.batch,
                        exact_answers[cycle].as_deref(),
                    )?
                };
                let total_ns = start.elapsed().as_nanos();
                let mutation_through_result_ns = boundary.elapsed().as_nanos();
                if answer != answers[cycle] {
                    return Err(invalid(format!(
                        "{strategy} cycle {cycle} answer mismatch"
                    ))
                    .into());
                }
                // Residual includes query, row encoding/decoding and local
                // consumer for pull/sync. Offload's query and
                // TCP return overlap and stay combined.
                let query_return_ns =
                    total_ns.saturating_sub(sync_receive_ns + apply_ns);
                records.push(format!("{{\"strategy\":\"{strategy}\",\"cycle\":{cycle},\"total_ns\":{total_ns},\"mutation_through_result_ns\":{mutation_through_result_ns},\"mutation_capture_ns_nested\":{mutation_capture_ns},\"advance_roundtrip_ns\":{advance_roundtrip_ns},\"source_prepare_ns_nested\":{source_prepare_ns},\"sync_receive_ns\":{sync_receive_ns},\"decode_apply_ns\":{apply_ns},\"query_return_ns\":{query_return_ns},\"server_query_send_ns_nested\":{server_query_send_ns},\"source_response_frame_bytes\":{input_bytes},\"result_response_frame_bytes\":{result_bytes},\"result_rows\":{},\"result_groups\":{},\"logical_result_bytes\":{},\"correct\":true}}",answer.rows,answer.groups.len(),answer.rows*32));
            }
            Ok(())
        })();
        let _ = send(&mut socket, &[0]);
        drop(socket);
        let served =
            worker.join().map_err(|_| invalid("server thread panic"))?;
        work?;
        served?;
    }
    Ok(records)
}
pub fn run_from_environment() -> Result<(), E> {
    let c = Config::get()?;
    let records =
        run(&c, false).inspect_err(|e| eprintln!("placement-cost: {e}"))?;
    let output = PathBuf::from(wasm_direct_example_base::setting(
        "PLACEMENT_OUTPUT_DIR",
    )?);
    fs::create_dir_all(&output)?;
    let mut i = 0;
    loop {
        let p =
            output.join(format!("invocation-{}-{i}.json", std::process::id()));
        match fs::OpenOptions::new().write(true).create_new(true).open(p) {
            Ok(mut f) => {
                write!(
                    f,
                    "{{\"scope\":\"single-host TCP generated relational fixture\",\"left_rows\":{},\"right_rows\":{},\"keys\":{},\"cycles\":{},\"changed_rows_per_cycle\":{},\"batch_rows\":{},\"observations\":[{}]}}\n",
                    c.left,
                    c.right,
                    c.keys,
                    c.cycles,
                    c.changed,
                    c.batch,
                    records.join(",")
                )?;
                f.sync_all()?;
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => i += 1,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}
pub fn command() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> =
        wasm_direct_example_base::arguments().into_iter().collect();
    command_args(&args)
}
pub fn command_args(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    match args.get(1).map(String::as_str){
        Some("check")=>{let c=Config{left:257,right:83,keys:31,cycles:9,changed:31,batch:7};let result=run(&c,true).map_err(|e|invalid(e.to_string()))?;println!("PASS: {} exact-checked TCP strategy/cycle observations; timing not published",result.len());},
        Some("bench") | Some("bench-durable") | Some("bench-spill") | Some("bench-disk")=>{if args.len()<5{return Err(invalid("usage: wasm-direct-example-placement-cost bench WASM_DIRECT GUEST OUTPUT_DIR [bench flags]").into());}
            fs::create_dir_all(&args[4])?;
            let status=Command::new(&args[2]).arg("bench").arg(&args[3]).args(["--namespace","placement","--name",if args[1]=="bench-disk"{"disk-join-update"}else if args[1]=="bench-durable"{"durable-join-update"}else if args[1]=="bench-spill"{"spill-join"}else{"join-update"}]).args(&args[5..]).env("PLACEMENT_OUTPUT_DIR",&args[4]).status()?;
            if !status.success(){return Err(invalid(format!("wasm-direct bench failed: {status}")).into());}
        },_=>return Err(invalid("use check or bench; all performance execution goes through wasm-direct bench").into())
    }
    Ok(())
}
