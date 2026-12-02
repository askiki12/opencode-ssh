export type SshErrorCode =
  | "SSH_NOT_CONNECTED"
  | "SSH_COMMAND_TIMEOUT"
  | "SSH_CONNECTION_LOST"
  | "SSH_CHANNEL_NO_EXIT"
  | "SSH_COMMAND_ABORTED"
  | "SSH_CHANNEL_ERROR"
  | "SSH_PERMISSION_DENIED"
  | "SSH_CONNECT_DNS"
  | "SSH_CONNECT_REFUSED"
  | "SSH_CONNECT_TIMEOUT"
  | "SSH_CONNECT_UNREACHABLE"
  | "SSH_CONNECT_RESET"
  | "SSH_CONNECT_AUTH"
  | "SSH_CONNECT_HOST_KEY"
  | "SSH_CONNECT_FAILED"
  | "SSH_INVALID_INPUT"
  | "SSH_INTERNAL_ERROR";

export interface SshErrorDetails {
  readonly code: SshErrorCode;
  readonly retryable: boolean;
  readonly hint: string;
  readonly recommendedNextTool?: string;
  /**
   * True when the remote command may already have run and produced side
   * effects, even though this call failed. Never retry blindly in that case.
   */
  readonly executionMayHaveStarted: boolean;
}

export class SshOperationError extends Error {
  readonly code: SshErrorCode;
  readonly retryable: boolean;
  readonly hint: string;
  readonly recommendedNextTool?: string;
  readonly executionMayHaveStarted: boolean;

  constructor(message: string, details: SshErrorDetails) {
    super(message);
    this.name = "SshOperationError";
    this.code = details.code;
    this.retryable = details.retryable;
    this.hint = details.hint;
    this.executionMayHaveStarted = details.executionMayHaveStarted;
    if (details.recommendedNextTool !== undefined) {
      this.recommendedNextTool = details.recommendedNextTool;
    }
  }
}

/**
 * Marks a failure caused by the caller's input or by the target's observable
 * state (bad path, ambiguous match, wrong job_id). Anything else that escapes
 * a tool is treated as an internal error.
 */
export class InvalidInputError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "InvalidInputError";
  }
}
