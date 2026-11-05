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
  const url = new URL(`/v1/kv/${encodeURIComponent(namespace)}`, origin);
  url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
  let channel = batchChannels.get(url.href);
  if (!channel) {
    channel = {socket: null, tail: Promise.resolve()};
    batchChannels.set(url.href, channel);
  }
  // 교시: "연결 재사용 상태의 요청 제출부터 본문 수신 완료까지"
  // One namespace owner queues complete operations on its reused connection.
  // A canceled queued operation retains the preceding operation's ownership.
  const previous = channel.tail;
  let release;
  const settled = new Promise(resolve => { release = resolve; });
  channel.tail = previous.then(() => settled);
  const attempts = [];
  try {
    await batchWait(previous, options.signal);
    for (let attempt = 0; ; ++attempt) {
      options.signal?.throwIfAborted();
      const trace = {transport: "websocket", start: performance.now(), status: 0};
      attempts.push(trace);
      try {
        if (!channel.socket || channel.socket.readyState !== WebSocket.OPEN) {
          channel.socket = new WebSocket(url.href);
          channel.socket.binaryType = "arraybuffer";
          await batchEvent(channel.socket, "open", options.signal);
        }
        const socket = channel.socket;
        const message = await batchEvent(socket, "message", options.signal, body);
        const text = typeof message.data === "string"
          ? message.data
          : await new Response(new Blob([message.data]).stream().pipeThrough(new DecompressionStream("deflate"))).text();
        if (options.signal?.aborted) {
          options.signal.reason.attempts = attempts;
          throw options.signal.reason;
        }
        const value = JSON.parse(text);
        const responseBody = JSON.stringify(value.body);
        trace.end = performance.now();
        trace.status = value.status;
        trace.bytes = new TextEncoder().encode(text).length;
        return {
          response: new Response(responseBody, {status: value.status, headers: {"Content-Type": "application/json", "Cache-Control": "no-store"}}),
          body: responseBody,
          attempts,
        };
      } catch (error) {
        trace.end = performance.now();
        trace.error = error.message;
        channel.socket?.close();
        channel.socket = null;
        console.warn("KV request interrupted", {url: url.href, ...trace});
        if (options.signal?.aborted) {
          options.signal.reason.attempts = attempts;
          throw options.signal.reason;
        }
        if (attempt || !(error instanceof TypeError)) {
          error.attempts = attempts;
          throw error;
        }
      }
    }
  } finally {
    release();
  }
}

// 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을 보장해라."
const batchChannels = new Map();

function batchWait(promise, signal) {
  signal?.throwIfAborted();
  if (!signal) return promise;
  return new Promise((resolve, reject) => {
    const abort = () => reject(signal.reason);
    signal.addEventListener("abort", abort, {once: true});
    promise.then(value => {
      signal.removeEventListener("abort", abort);
      resolve(value);
    }, error => {
      signal.removeEventListener("abort", abort);
      reject(error);
    });
  });
}

// 교시: "연결 재사용 상태의 요청 제출부터 본문 수신 완료까지"
// Frame failures remain separate attempts of the original sequenced request.
function batchEvent(socket, kind, signal, body) {
  return new Promise((resolve, reject) => {
    const clear = () => {
      socket.removeEventListener(kind, received);
      socket.removeEventListener("error", failed);
      socket.removeEventListener("close", failed);
      signal?.removeEventListener("abort", aborted);
    };
    const received = event => { clear(); resolve(event); };
    const failed = () => { clear(); reject(new TypeError("KV connection interrupted")); };
    const aborted = () => { clear(); socket.close(); reject(signal.reason); };
    socket.addEventListener(kind, received, {once: true});
    socket.addEventListener("error", failed, {once: true});
    socket.addEventListener("close", failed, {once: true});
    signal?.addEventListener("abort", aborted, {once: true});
    if (signal?.aborted) aborted();
    else if (body !== undefined) {
      try { socket.send(body); }
      catch (error) { clear(); reject(error); }
    }
  });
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
