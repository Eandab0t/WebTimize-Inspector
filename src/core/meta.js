export const VERSION = "0.1.0";
export const REPORT_SCHEMA_VERSION = 1;
// Bump whenever a rule id, severity or classification changes, so stored reports from an older
// generation can be detected and cannot be totalled as if they were produced by current rules.
export const RULE_GENERATION = 2;
