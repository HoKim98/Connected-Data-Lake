//! One invocation owns a batch; the resident owns each native process handle.

use super::{
    Batch, Completion, Exit, Request, Run, consts, output::Output, owner,
};
use alloc::{boxed::Box, format, string::String, vec::Vec};
use core::{future::poll_fn, pin::Pin, task::Poll, time::Duration};
use wasm_direct_core::{builtins, result::Result};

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
            // 교시: "컨트롤러 파생을 포함해 모든 컨트롤러 생애주기에서
            // 로그 파일은 하나 뿐이다."
            let process = if stdout.is_empty() && stderr.is_empty() {
                builtins::process::spawn(
                    &program, &arguments, &directory, "", "",
                )
                .await?
            } else {
                owner::spawn(&program, &arguments, &directory).await?
            };
            Ok(serde_json::to_vec(&process)?)
        }
        Request::Status(process) if owner::owns(process) => {
            owner::execute(process, consts::STATUS).await
        }
        Request::Status(process) => Ok(serde_json::to_vec(
            &builtins::process::status(process).await?,
        )?),
        Request::Terminate(process) if owner::owns(process) => {
            owner::execute(process, consts::TERMINATE).await
        }
        Request::Terminate(process) => {
            builtins::process::terminate(process).await?;
            Ok(serde_json::to_vec(&())?)
        }
        Request::Release(process) if owner::owns(process) => {
            owner::execute(process, consts::RELEASE).await
        }
        Request::Release(process) => {
            builtins::process::release(process).await?;
            Ok(serde_json::to_vec(&Completion::default())?)
        }
    }
}

async fn now_ms() -> u64 {
    builtins::clock::wall_clock_now()
        .await
        .map(|now| u64::try_from(now.as_millisecond()).unwrap_or(0))
        .unwrap_or(0)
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
    // 교시: "인지가능한 모든 리소스를 등록해야 하므로, 클러스터 등록이나
    // 파일시스템 등록, 설정 가져오기, 새로고침 따위를 사용자가 직접 하는
    // 경우가 없어야 한다."
    #[cfg(feature = "inventory")]
    if run.job.tool == crate::inventory::PROGRAM {
        let start = now_ms().await;
        match crate::inventory::execute(&run.job.args).await {
            Ok(stdout) => {
                exit.code = 0;
                exit.stdout = stdout;
            }
            Err(error) => exit.stderr = error.to_string(),
        }
        exit.millis = now_ms().await.saturating_sub(start);
        return exit;
    }
    let Some(program) = &run.program else {
        exit.stderr = format!("tool {} was not found", run.job.tool);
        return exit;
    };
    let arguments = run.job.args.iter().map(String::as_str).collect::<Vec<_>>();
    // 교시: "컨트롤러가 생성하는 파일은 단일 JSON 설정 파일과 작은 로그
    // 파일밖에 없어야 한다."
    // eDMA pipes own child output. The resolved executable supplies an
    // existing working directory without a separate output directory.
    let directory = program
        .rfind(['/', '\\'])
        .map_or("", |separator| &program[..=separator]);
    let start = now_ms().await;
    let stdout = match Output::open().await {
        Ok(output) => output,
        Err(error) => {
            exit.stderr = format!("process output: {error}");
            return exit;
        }
    };
    let stderr = match Output::open().await {
        Ok(output) => output,
        Err(error) => {
            let _ = stdout.close().await;
            exit.stderr = format!("process output: {error}");
            return exit;
        }
    };
    // 교시: "wasm-direct-core 는 절대적인 성역으로 절대 수정할 수 없다."
    // Process creation uses the existing eDMA interface.
    let process = match builtins::process::spawn(
        program,
        &arguments,
        directory,
        &stdout.path,
        &stderr.path,
    )
    .await
    {
        Ok(child) => child,
        Err(error) => {
            let _ = stdout.close().await;
            let _ = stderr.close().await;
            exit.stderr = format!("spawn: {error}");
            return exit;
        }
    };
    // 교시: "모든 I/O 와 프로세스 관리는 eDMA 를 통해서만 가능하며"
    // Drain both streams while the process runs, using the same native task
    // waker as its completion wait. Pipe capacity never delays process exit.
    let mut status = core::pin::pin!(wait(process, start, batch));
    let mut stdout = core::pin::pin!(stdout.collect(None));
    let mut stderr = core::pin::pin!(stderr.collect(None));
    let (mut code, mut out, mut err) = (None, None, None);
    poll_fn(|cx| {
        if code.is_none() {
            if let Poll::Ready(value) = status.as_mut().poll(cx) {
                code = Some(value);
            }
        }
        if out.is_none() {
            if let Poll::Ready(value) = stdout.as_mut().poll(cx) {
                out = Some(value);
            }
        }
        if err.is_none() {
            if let Poll::Ready(value) = stderr.as_mut().poll(cx) {
                err = Some(value);
            }
        }
        if code.is_some() && out.is_some() && err.is_some() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
    let (status, out, err) = (code.unwrap(), out.unwrap(), err.unwrap());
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
    for (stream, result) in [
        ("stdout", out.map(drop)),
        ("stderr", err.map(drop)),
        ("release", release),
    ] {
        if let Err(error) = result {
            exit.code = consts::FAILED;
            exit.stderr.push_str(&format!("\n{stream}: {error}"));
        }
    }
    exit.millis = now_ms().await.saturating_sub(start);
    exit
}

async fn run(batch: Batch) -> Result<Vec<Exit>> {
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
