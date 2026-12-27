import { ErrorCode, ZdbError } from "../types.ts";
import {
  ZdbWasmModule,
  decodeWorkerCommand,
  encodeWorkerResponse,
  executeWorkerOpOnModule,
  type LoadWasmOptions,
} from "./wasm_bridge.ts";

const textEncoder = new TextEncoder();

export interface WorkerPortLike {
  postMessage(message: ArrayBuffer, transfer?: ArrayBuffer[]): void;
  onmessage?: ((ev: { data: ArrayBuffer }) => void) | null;
  on?(event: "message", listener: (data: ArrayBuffer) => void): void;
  addEventListener?(type: "message", listener: (ev: { data: ArrayBuffer }) => void): void;
}

export function createWorkerMessageHandler(
  getModule: () => Promise<ZdbWasmModule>,
  postResponse: (resp: ArrayBuffer, transfer: ArrayBuffer[]) => void,
): (rawData: ArrayBuffer) => Promise<void> {
  return async (rawData: ArrayBuffer) => {
    const { cmdId, op, payload } = decodeWorkerCommand(rawData);
    try {
      const mod = await getModule();
      const resultBytes = executeWorkerOpOnModule(mod, op, payload);
      const copy = new Uint8Array(resultBytes.length);
      copy.set(resultBytes);
      const respBuf = encodeWorkerResponse(cmdId, true, copy);
      postResponse(respBuf, [respBuf]);
    } catch (err) {
      const code = err instanceof ZdbError ? err.code : ErrorCode.INTERNAL_ERROR;
      const msg = err instanceof Error ? err.message : String(err);
      const msgBytes = textEncoder.encode(msg);
      const errPayload = new Uint8Array(4 + msgBytes.length);
      new DataView(errPayload.buffer).setUint32(0, code, true);
      errPayload.set(msgBytes, 4);
      const respBuf = encodeWorkerResponse(cmdId, false, errPayload);
      postResponse(respBuf, [respBuf]);
    }
  };
}

export function attachWasmWorkerPort(port: WorkerPortLike, opts: LoadWasmOptions = {}): () => void {
  let modPromise: Promise<ZdbWasmModule> | null = null;
  const getModule = () => {
    if (!modPromise) {
      modPromise = ZdbWasmModule.load(opts);
    }
    return modPromise;
  };

  const handle = createWorkerMessageHandler(getModule, (resp, transfer) => {
    port.postMessage(resp, transfer);
  });

  if (port.on) {
    const listener = (data: ArrayBuffer) => {
      void handle(data);
    };
    port.on("message", listener);
    return () => {
      // node worker_threads MessagePort cleanup handled by caller
    };
  }

  if (port.addEventListener) {
    const listener = (ev: { data: ArrayBuffer }) => {
      void handle(ev.data);
    };
    port.addEventListener("message", listener);
    return () => {
      // browser MessagePort cleanup
    };
  }

  port.onmessage = (ev: { data: ArrayBuffer }) => {
    void handle(ev.data);
  };
  return () => {
    port.onmessage = null;
  };
}

// Auto-bootstrap when running inside a Dedicated Web Worker global scope
interface DedicatedWorkerGlobalLike {
  postMessage(message: ArrayBuffer, transfer?: ArrayBuffer[]): void;
  onmessage: ((ev: { data: ArrayBuffer }) => void) | null;
}

const g = globalThis as unknown as {
  WorkerGlobalScope?: unknown;
  self?: DedicatedWorkerGlobalLike;
};

if (typeof g.WorkerGlobalScope !== "undefined" && g.self && typeof g.self.postMessage === "function") {
  attachWasmWorkerPort(g.self);
}
