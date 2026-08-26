import type { Severity } from "@owasp-web-auditor/contracts";

/**
 * Versioned, centralized penalty table (spec #32) - individual rules never
 * invent their own scoring weight. Bump SCORING_VERSION whenever these
 * numbers change, since it changes score comparability across scans.
 */
export const BASE_PENALTY: Record<Severity, number> = {
  CRITICAL: 40,
  HIGH: 25,
  MEDIUM: 12,
  LOW: 5,
  INFO: 0
};

export const STARTING_SCORE = 100;
export const SCORING_VERSION = 1;
