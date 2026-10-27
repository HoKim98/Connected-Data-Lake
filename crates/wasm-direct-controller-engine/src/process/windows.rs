//! One invocation owns a batch; the resident owns each native process handle.

use super::{Batch, Exit, Request, consts};
use alloc::{format, string::String, vec::Vec};
use core::time::Duration;
use wasm_direct_core::{builtins, fs, path::PathBuf, result::Result};

// 교시: "작업담당자 task 를 전용으로 만들어 작업을 비동기
// 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
pub(crate) async fn execute(request: Request) -> Result<Vec<u8>> {
    match request {
        Request::Batch(batch) => Ok(serde_json::to_vec(&run(batch).await?)?),
        Request::Spawn {
            program,
            arguments,
            directory,
            stdout,
            stderr,
        } => {
            let arguments =
                arguments.iter().map(String::as_str).collect::<Vec<_>>();
            let process = builtins::process::spawn(
                &program, &arguments, &directory, &stdout, &stderr,
            )
            .await?;
            Ok(serde_json::to_vec(&process)?)
        }
        Request::Status(process) => Ok(serde_json::to_vec(
            &builtins::process::status(process).await?,
        )?),
        Request::Terminate(process) => {
            builtins::process::terminate(process).await?;
            Ok(serde_json::to_vec(&())?)
        }
        Request::Release(process) => {
            builtins::process::release(process).await?;
            Ok(serde_json::to_vec(&())?)
        }
    }
}

async fn now_ms() -> u64 {
    builtins::clock::wall_clock_now()
        .await
        .map(|now| u64::try_from(now.as_millisecond()).unwrap_or(0))
        .unwrap_or(0)
}

async fn unlink(path: &str) {
    if let Ok(path) = PathBuf::try_from(path) {
        let _ = builtins::fs::unlink(&path).await;
    }
}

async fn output(path: &str) -> Vec<u8> {
    match PathBuf::try_from(path) {
        Ok(path) => fs::read(&path).await.unwrap_or_default(),
        Err(_) => Vec::new(),
    }
}

// 교시: "컨트롤러도 마찬가지로 내 화면에 터미널 따위를 띄우는 일이
// 없게 하라." Windows eDMA creates every child with CREATE_NO_WINDOW.
async fn run(batch: Batch) -> Result<Vec<Exit>> {
    builtins::fs::mkdir(
        &PathBuf::try_from(batch.directory.as_str())?,
        consts::DIRECTORY_MODE,
        true,
    )
    .await?;
    let poll = Duration::from_millis(batch.poll_ms.max(1));
    let mut random = [0; consts::RANDOM_BYTES];
    builtins::clock::fill_random(&mut random).await?;
    let stem = format!(
        "{:0width$x}",
        u128::from_le_bytes(random),
        width = consts::TOKEN_DIGITS,
    );
    let mut exits: Vec<Option<Exit>> =
        batch.jobs.iter().map(|_| None).collect();
    let mut running: Vec<(usize, u64, String, String, u64)> = Vec::new();
    let mut next = 0;
    while next < batch.jobs.len() || !running.is_empty() {
        while next < batch.jobs.len()
            && running.len() < batch.concurrency.max(1)
        {
            let run = &batch.jobs[next];
            let job = &run.job;
            let Some(program) = &run.program else {
                exits[next] = Some(Exit {
                    program: job.tool.clone(),
                    args: job.args.clone(),
                    code: consts::FAILED,
                    stderr: format!("tool {} was not found", job.tool),
                    ..Exit::default()
                });
                next += 1;
                continue;
            };
            let name = program.rsplit(['/', '\\']).next().unwrap_or("tool");
            let stdout =
                format!("{}/{name}-{stem}-{next}.out", batch.directory);
            let stderr =
                format!("{}/{name}-{stem}-{next}.err", batch.directory);
            let arguments =
                job.args.iter().map(String::as_str).collect::<Vec<_>>();
            let start = now_ms().await;
            match builtins::process::spawn(
                program,
                &arguments,
                &batch.directory,
                &stdout,
                &stderr,
            )
            .await
            {
                Ok(process) => {
                    running.push((next, process, stdout, stderr, start))
                }
                Err(error) => {
                    unlink(&stdout).await;
                    unlink(&stderr).await;
                    exits[next] = Some(Exit {
                        program: program.clone(),
                        args: job.args.clone(),
                        code: consts::FAILED,
                        stderr: format!("spawn: {error}"),
                        ..Exit::default()
                    });
                }
            }
            next += 1;
        }
        let mut index = 0;
        let mut finished = false;
        while index < running.len() {
            let (job, process, _, _, start) = running[index];
            let mut code = builtins::process::status(process)
                .await
                .unwrap_or(consts::TERMINATED);
            if code == consts::RUNNING
                && now_ms().await.saturating_sub(start) >= batch.deadline_ms
            {
                let _ = builtins::process::terminate(process).await;
                code = builtins::process::status(process)
                    .await
                    .unwrap_or(consts::TERMINATED);
                if code == consts::RUNNING {
                    code = consts::TERMINATED;
                }
            }
            if code == consts::RUNNING {
                index += 1;
                continue;
            }
            let _ = builtins::process::release(process).await;
            let (_, _, out, err, _) = running.swap_remove(index);
            let millis = now_ms().await.saturating_sub(start);
            let stdout = output(&out).await;
            let stderr = output(&err).await;
            unlink(&out).await;
            unlink(&err).await;
            exits[job] = Some(Exit {
                program: batch.jobs[job].job.tool.clone(),
                args: batch.jobs[job].job.args.clone(),
                code,
                stdout: String::from_utf8_lossy(&stdout).into_owned(),
                stderr: String::from_utf8_lossy(&stderr).into_owned(),
                millis,
            });
            finished = true;
        }
        if !finished && !running.is_empty() {
            let _ = builtins::time::sleep(poll).await;
        }
    }
    Ok(exits.into_iter().map(Option::unwrap_or_default).collect())
}
