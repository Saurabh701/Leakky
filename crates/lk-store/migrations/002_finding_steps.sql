-- Evidence for multi-step (correlator) findings: JSON array of the events
-- that make up the sequence, each with its attribution. Secrets redacted.
ALTER TABLE findings ADD COLUMN steps TEXT;
