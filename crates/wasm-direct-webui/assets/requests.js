// 교시: "연결 재사용 상태의 요청 제출부터 본문 수신 완료까지"
// "90% 가 10ms 내에, 99% 가 20ms 내에, 최악의 경우가 80ms 내에 반응할 수 있도록 실시간성을 보장해라."
// Recover one interrupted read with the original authorization and deadline.
// A completed HTTP reply or a submitted write keeps its original result.
export async function requestText(url, options = {}) {
  const method = options.method || "GET";
  return completeText(url, options, method === "GET" && options.body === undefined);
}

// 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을 보장해라."
// A client advances its namespace sequence only after receiving this complete
// response. Repeating the same batch returns its quorum-persisted result.
export async function kvBatch(origin, namespace, batch, options = {}) {
  // 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을 보장해라."
  // Content coding preserves the complete batch and its original sequence.
  // Encoding and any retry stay inside the original product request clock.
  options.signal?.throwIfAborted();
  const encoded = JSON.stringify(batch);
  const packed = encoded.length >= 1024;
  const body = packed
    ? await new Response(new Blob([encoded]).stream().pipeThrough(new CompressionStream("deflate"))).arrayBuffer()
    : encoded;
  options.signal?.throwIfAborted();
  return completeText(`${origin}/v1/kv/${encodeURIComponent(namespace)}`, {
    ...options,
    method: "POST",
    headers: {...options.headers, "Content-Type": "application/json", ...(packed ? {"Content-Encoding": "deflate"} : {})},
    body,
    cache: "no-store",
  }, true);
}

async function completeText(url, options, recover) {
  const method = options.method || "GET";
  for (;;) {
    options.signal?.throwIfAborted();
    const started = performance.now();
    try {
      const response = await fetch(url, options);
      const body = await response.text();
      return {response, body};
    } catch (error) {
      console.warn("HTTP request interrupted", {
        method, url, started: performance.timeOrigin + started,
        ended: performance.timeOrigin + performance.now(), error: error.message,
      });
      options.signal?.throwIfAborted();
      if (!recover || !(error instanceof TypeError)) throw error;
      recover = false;
    }
  }
}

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
