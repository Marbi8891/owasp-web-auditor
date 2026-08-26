/**
 * Evidence backing a finding. Restricted to JSON-primitive values so it is
 * always safe to serialize and never accidentally carries a secret object
 * (e.g. a raw Headers instance, an Error, a Buffer).
 */
export type EvidenceValue = string | number | boolean | null | EvidenceValue[];
export type Evidence = Record<string, EvidenceValue>;
