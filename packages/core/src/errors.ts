export type ApiErrorCode =
  | "invalid_record"
  | "invalid_cursor"
  | "pow_insufficient"
  | "invalid_filter"
  | "not_found"
  | "cursor_epoch_mismatch"
  | "payload_too_large"
  | "rate_limited"
  | "internal_error";

export class TailaiError extends Error {
  readonly reason: string;
  readonly status: number;
  readonly code: ApiErrorCode;

  constructor(reason: string, status = 400, code: ApiErrorCode = "invalid_record") {
    super(reason);
    this.name = "TailaiError";
    this.reason = reason;
    this.status = status;
    this.code = code;
  }
}

export interface ApiErrorBody {
  error: {
    code: ApiErrorCode;
    message: string;
    hint: string;
    retryable: boolean;
    required_bits?: number;
  };
}

export function toApiErrorBody(error: TailaiError, requiredBits?: number): ApiErrorBody {
  return {
    error: {
      code: error.code,
      message: error.reason,
      hint: "",
      retryable: error.status === 429 || error.status >= 500,
      ...(requiredBits === undefined ? {} : { required_bits: requiredBits }),
    },
  };
}
