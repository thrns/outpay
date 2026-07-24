/**
 * Chainstack provider helpers for Base JSON-RPC access. This mirrors the
 * Alchemy client shape so the ProviderRouter can fail over without changing
 * call sites.
 */

import { parseRetryAfterMs } from "./retry-after";

interface ChainstackConfig {
  baseRpcUrl: string;
  rpcTimeoutMs: number;
}

let cachedChainstackConfig: ChainstackConfig | undefined;

/**
 * Lazily validates and caches the Chainstack RPC configuration.
 *
 * Deferred rather than read at module load so `next build`'s page-data
 * collection phase (which imports every route module, including this one
 * transitively, without a real runtime environment) does not require
 * `CHAINSTACK_BASE_RPC_URL` to be present. Configuration is validated once,
 * on first actual RPC call at request/worker-startup time.
 *
 * Throws:
 * - `Error` when `CHAINSTACK_BASE_RPC_URL`/`RPC_TIMEOUT_MS` are missing or
 *   malformed.
 */
function getChainstackConfig(): ChainstackConfig {
  if (cachedChainstackConfig) {
    return cachedChainstackConfig;
  }

  const baseRpcUrl = process.env.CHAINSTACK_BASE_RPC_URL?.trim();
  const rpcTimeoutMs = Number.parseInt(
    process.env.RPC_TIMEOUT_MS?.trim() || "8000",
    10,
  );

  if (!baseRpcUrl) {
    throw new Error(
      "Chainstack is not configured. Set CHAINSTACK_BASE_RPC_URL.",
    );
  }

  if (!URL.canParse(baseRpcUrl)) {
    throw new Error("CHAINSTACK_BASE_RPC_URL must be a valid absolute URL.");
  }

  if (!Number.isInteger(rpcTimeoutMs) || rpcTimeoutMs <= 0) {
    throw new Error("RPC_TIMEOUT_MS must be a positive integer.");
  }

  cachedChainstackConfig = { baseRpcUrl, rpcTimeoutMs };

  return cachedChainstackConfig;
}

interface JsonRpcErrorPayload {
  code: number;
  data?: unknown;
  message: string;
}

interface JsonRpcResponse<T> {
  error?: JsonRpcErrorPayload;
  id?: number | string | null;
  jsonrpc?: string;
  result?: T;
}

/**
 * Error raised when a Chainstack JSON-RPC call fails at the HTTP or provider
 * payload layer.
 */
export class ChainstackRpcError extends Error {
  code?: number;
  data?: unknown;
  httpStatus?: number;
  retryAfterMs?: number;

  constructor(
    message: string,
    options?: {
      code?: number;
      data?: unknown;
      httpStatus?: number;
      retryAfterMs?: number;
    },
  ) {
    super(message);
    this.name = "ChainstackRpcError";
    this.code = options?.code;
    this.data = options?.data;
    this.httpStatus = options?.httpStatus;
    this.retryAfterMs = options?.retryAfterMs;
  }
}

/**
 * Sends a JSON-RPC request to the configured Chainstack Base endpoint.
 *
 * Parameters:
 * - method: JSON-RPC method name.
 * - params: Ordered JSON-RPC parameters.
 *
 * Returns:
 * - Parsed `result` field from the JSON-RPC response.
 *
 * Throws:
 * - `ChainstackRpcError` when the HTTP call fails or Chainstack returns a
 *   JSON-RPC error payload.
 */
export async function chainstackRpcRequest<T>(
  method: string,
  params: readonly unknown[] = [],
): Promise<T> {
  const chainstackConfig = getChainstackConfig();
  const response = await fetch(chainstackConfig.baseRpcUrl, {
    body: JSON.stringify({
      id: Date.now(),
      jsonrpc: "2.0",
      method,
      params,
    }),
    headers: {
      "content-type": "application/json",
    },
    method: "POST",
    signal: AbortSignal.timeout(chainstackConfig.rpcTimeoutMs),
  });

  if (!response.ok) {
    throw new ChainstackRpcError(
      `Chainstack RPC request failed with HTTP ${response.status}.`,
      {
        httpStatus: response.status,
        retryAfterMs:
          parseRetryAfterMs(response.headers.get("retry-after")) ?? undefined,
      },
    );
  }

  const payload = (await response.json()) as JsonRpcResponse<T>;

  if (payload.error) {
    throw new ChainstackRpcError(payload.error.message, {
      code: payload.error.code,
      data: payload.error.data,
    });
  }

  if (!("result" in payload)) {
    throw new ChainstackRpcError(
      "Chainstack RPC response did not include a result field.",
    );
  }

  return payload.result as T;
}
