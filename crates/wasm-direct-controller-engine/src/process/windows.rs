//! One invocation owns a batch; the resident owns each native process handle.

use super::{Batch, Exit, Request, Run, consts};
use alloc::{boxed::Box, format, string::String, vec::Vec};
use core::{future::poll_fn, pin::Pin, task::Poll, time::Duration};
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

async fn output(path: &str) -> Result<Vec<u8>> {
    fs::read(&PathBuf::try_from(path)?).await
}

async fn unlink(path: &str) {
    if let Ok(path) = PathBuf::try_from(path) {
        let _ = builtins::fs::unlink(&path).await;
    }
}

async fn wait(process: u64, start: u64, batch: &Batch) -> Result<i32> {
    let poll = Duration::from_millis(batch.poll_ms.max(1));
    let result = async {
        loop {
            let code = builtins::process::status(process).await?;
            if code != consts::RUNNING {
                return Ok(code);
            }
            if now_ms().await.saturating_sub(start) >= batch.deadline_ms {
                builtins::process::terminate(process).await?;
                return builtins::process::status(process).await;
            }
            builtins::time::sleep(poll).await?;
        }
    }
    .await;
    if result.is_err() {
        let _ = builtins::process::terminate(process).await;
    }
    result
}

// 교시: "컨트롤러도 마찬가지로 내 화면에 터미널 따위를 띄우는 일이
// 없게 하라." The resident starts the child with CREATE_NO_WINDOW.
async fn run_one(run: &Run, batch: &Batch) -> Exit {
    let mut exit = Exit {
        program: run.job.tool.clone(),
        args: run.job.args.clone(),
        code: consts::FAILED,
        ..Exit::default()
    };
    let Some(program) = &run.program else {
        exit.stderr = format!("tool {} was not found", run.job.tool);
        return exit;
    };
    let arguments = run.job.args.iter().map(String::as_str).collect::<Vec<_>>();
    let start = now_ms().await;
    let mut random = [0; consts::RANDOM_BYTES];
    if let Err(error) = builtins::clock::fill_random(&mut random).await {
        exit.stderr = format!("process output: {error}");
        return exit;
    }
    let stem = format!("{:032x}", u128::from_le_bytes(random));
    let stdout = format!("{}/{stem}.out", batch.directory);
    let stderr = format!("{}/{stem}.err", batch.directory);
    // 교시: "wasm-direct-core 는 절대적인 성역으로 절대 수정할 수 없다."
    // Process creation uses the existing eDMA interface.
    let process = match builtins::process::spawn(
        program,
        &arguments,
        &batch.directory,
        &stdout,
        &stderr,
    )
    .await
    {
        Ok(child) => child,
        Err(error) => {
            unlink(&stdout).await;
            unlink(&stderr).await;
            exit.stderr = format!("spawn: {error}");
            return exit;
        }
    };
    let status = wait(process, start, batch).await;
    let out = output(&stdout).await;
    let err = output(&stderr).await;
    unlink(&stdout).await;
    unlink(&stderr).await;
    if let Ok(out) = &out {
        exit.stdout = String::from_utf8_lossy(out).into_owned();
    }
    if let Ok(err) = &err {
        exit.stderr = String::from_utf8_lossy(err).into_owned();
    }
    exit.code = match status {
        Ok(code) => code,
        Err(error) => {
            let _ = builtins::process::terminate(process).await;
            exit.stderr.push_str(&format!("\nprocess: {error}"));
            consts::FAILED
        }
    };
    let release = builtins::process::release(process).await;
    for (stream, result) in
        [("stdout", out.map(drop)), ("stderr", err.map(drop)), ("release", release)]
    {
        if let Err(error) = result {
            exit.code = consts::FAILED;
            exit.stderr.push_str(&format!("\n{stream}: {error}"));
        }
    }
    exit.millis = now_ms().await.saturating_sub(start);
    exit
}

async fn run(batch: Batch) -> Result<Vec<Exit>> {
    builtins::fs::mkdir(
        &PathBuf::try_from(batch.directory.as_str())?,
        consts::DIRECTORY_MODE,
        true,
    ).await?;
    let mut exits: Vec<Option<Exit>> =
        batch.jobs.iter().map(|_| None).collect();
    let mut running: Vec<(usize, Pin<Box<dyn Future<Output = Exit> + '_>>)> =
        Vec::new();
    let mut next = 0;
    while next < batch.jobs.len() || !running.is_empty() {
        while next < batch.jobs.len()
            && running.len() < batch.concurrency.max(1)
        {
            running.push((next, Box::pin(run_one(&batch.jobs[next], &batch))));
            next += 1;
        }
        // 교시: "작업이 없으면 스케줄러가 CPU를 할당하지 않고"
        // Every child uses this owner's native waker. Wrapping each child in
        // a foreign waker would turn the core eDMA wait into a polling loop.
        let (index, exit) = poll_fn(|cx| {
            for (index, (_, child)) in running.iter_mut().enumerate() {
                if let Poll::Ready(exit) = child.as_mut().poll(cx) {
                    return Poll::Ready((index, exit));
                }
            }
            Poll::Pending
        })
        .await;
        let (index, _) = running.swap_remove(index);
        exits[index] = Some(exit);
    }
    Ok(exits.into_iter().map(Option::unwrap_or_default).collect())
}
