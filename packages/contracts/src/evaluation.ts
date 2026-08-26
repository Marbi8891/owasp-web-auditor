import type { EvaluationStatus } from "./enums.js";

/** A safe-to-serialize error: never includes stack traces, secrets, or raw exception objects. */
export type SafeScannerError = {
  code: string;
  message: string;
};

/** Generic wrapper for the outcome of attempting to acquire or evaluate something. */
export type CheckResult<T> = {
  status: EvaluationStatus;
  data?: T;
  error?: SafeScannerError;
};

/** Per-rule record of whether/how a check was evaluated, independent of whether it produced findings. */
export type CheckEvaluation = {
  ruleId: string;
  ruleVersion: number;
  status: EvaluationStatus;
  error?: SafeScannerError;
};
