//! Sweep the complete seven-bit TUC opcode space on hardware in one run.
//! Every one of the 128 encodable command values is published four times: with
//! and without operand indices, and with and without the `tuc_command_t`
//! option bit. Each probe prints its own JSON line as soon as the controller
//! answers, so an interrupted sweep keeps the values it already established.
//! A value the controller leaves pending occupies the queue, so the sweep
//! reboots the chip with a bounded backoff before it publishes the next word.
use polytime_machine_npu::arch::furiosa::rngd::{
    opcode::{self, Outcome, RECORD_BYTES},
    runtime::Session,
};
use std::{error::Error, thread::sleep, time::Duration};

const RECORD: u64 = 0xc0_1040_0000;
const REOPEN_ATTEMPTS: u32 = 40;
const REOPEN_PAUSE: Duration = Duration::from_millis(1500);
const SETTLE_PAUSE: Duration = Duration::from_millis(200);
const VARIANTS: [([u8; 4], bool); 4] = [
    ([0; 4], false),
    ([0, 1, 2, 3], false),
    ([0; 4], true),
    ([0, 1, 2, 3], true),
];

fn open(chip: u8, boot: &[u8], firmware: &[u8]) -> Result<Session, Box<dyn Error>> {
    let mut last = None;
    for attempt in 0..REOPEN_ATTEMPTS {
        match Session::open(chip, boot, firmware, Duration::from_secs(5)) {
            Ok(session) => return Ok(session),
            Err(error) => {
                eprintln!("chip {chip} reopen attempt {attempt}: {error}");
                last = Some(error);
                sleep(REOPEN_PAUSE);
            }
        }
    }
    Err(last.map_or_else(|| "no reopen attempt ran".into(), Box::<dyn Error>::from))
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if !(3..=5).contains(&args.len()) {
        return Err("usage: rngd-opcode-universe CHIP BOOT FIRMWARE [FIRST] [LAST]".into());
    }
    let chip = args[0].parse()?;
    let boot = std::fs::read(&args[1])?;
    let firmware = std::fs::read(&args[2])?;
    let first: u8 = args.get(3).map_or(Ok(0), |v| v.parse())?;
    let last: u8 = args.get(4).map_or(Ok(127), |v| v.parse())?;
    if first > last || last >= 128 {
        return Err("opcode range must stay inside the seven-bit field".into());
    }
    let mut session = open(chip, &boot, &firmware)?;
    for value in first..=last {
        for (operands, option) in VARIANTS {
            let task = opcode::universe_probe(value, operands, option, RECORD)?;
            let zeros = [0_u8; RECORD_BYTES];
            let mut record = [0_u8; RECORD_BYTES];
            let launched = unsafe {
                session.execute_task(&task, &[(RECORD, &zeros)], RECORD, &mut record)
            };
            let word = opcode::command_word(value, operands, option)?;
            let mut row = serde_json::json!({
                "opcode": value,
                "chip": chip,
                "operands": operands,
                "option": option,
                "command_word": format!("{word:#010x}"),
            });
            match launched {
                Ok(()) => {
                    let (reported, outcome, budget, head) = Outcome::decode(&record)?;
                    if reported != value {
                        return Err(format!("opcode {value} recorded {reported}").into());
                    }
                    row["outcome"] = serde_json::json!(format!("{outcome:?}"));
                    row["spent_poll_iterations"] =
                        serde_json::json!(opcode::POLL_BUDGET - budget);
                    row["queue_head"] = serde_json::json!(head);
                }
                Err(error) => {
                    row["outcome"] = serde_json::json!("LaunchFailed");
                    row["error"] = serde_json::json!(error.to_string());
                }
            }
            let retired = row["outcome"] == serde_json::json!("Retired");
            println!("{row}");
            if retired {
                continue;
            }
            // A pending or failed command leaves the queue occupied. Reboot
            // the chip so the next word starts from an idle controller.
            drop(session);
            sleep(SETTLE_PAUSE);
            session = open(chip, &boot, &firmware)?;
        }
    }
    Ok(())
}
