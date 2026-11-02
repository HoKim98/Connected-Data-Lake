// 교시: "영어 사용을 원칙으로 한다."
function result(status, value, authorization) {
  if (status < 200 || status >= 300) {
    const error = new Error(value.error || `The request failed (${status}).`);
    error.status = status;
    error.authorization = authorization;
    throw error;
  }
  return value;
}

function resume(interval, signal) {
  signal.throwIfAborted();
  return new Promise((resolve, reject) => {
    const abort = () => { clearTimeout(timer); reject(signal.reason); };
    const timer = setTimeout(() => {
      signal.removeEventListener("abort", abort);
      resolve();
    }, interval);
    signal.addEventListener("abort", abort, {once: true});
  });
}

// 교시: "항상 내가 console.mobilex.kr 에서 내 Windows PC 의 모든 제어가 즉각 가능하게 한다."
// A resident replacement resumes the same operation identifier. The controller
// returns its saved completion instead of executing an acknowledged write again.
export async function residentRequest(origin, handoff, path, method, body, authorize, signal) {
  const id = crypto.randomUUID();
  const request = JSON.stringify({id, path, method, body});
  let attempts = 0;
  for (;;) {
    signal.throwIfAborted();
    const authorization = await authorize();
    let response, reply;
    try {
      ++attempts;
      response = await fetch(origin + handoff.path, {
        method: "POST",
        // 교시: "오직 로컬 컨트롤러 제어만 가능하다."
        // 교시: "0.1초 반응도 안 지키고? 병렬 독립 에이전트도 안 하고?"
        // The resident reads its JSON envelope from the UTF-8 text body.
        headers: authorization ? {Authorization: `Bearer ${authorization}`} : {},
        body: request,
        signal,
      });
      reply = await response.json();
    } catch (error) {
      signal.throwIfAborted();
      if (!(error instanceof TypeError)) throw error;
      await resume(handoff.interval, signal);
      continue;
    }
    if (!response.ok) return result(response.status, reply, authorization);
    if (reply.state === "complete") {
      if (attempts > 1) console.info("Controller request resumed", {id, path, method, attempts});
      return result(reply.status, reply.value, authorization);
    }
    await resume(handoff.interval, signal);
  }
}
