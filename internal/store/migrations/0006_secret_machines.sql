-- Which machines are known to hold which secret names.
--
-- 0005 records one row per (org, name): the namespace the injection guard and
-- the delete fan-out act on. That table deliberately says nothing about WHICH
-- machine holds the value, so a listing could only say "this org has a secret
-- called NAME". This table adds the machine dimension as metadata: a row is
-- evidence that one machine's store held the name, written by a successful
-- push and rewritten by the machine's own announce (which is a complete list
-- of what that machine holds).
--
-- There is still no value column, and the association is not authority: an
-- unknown name is refused by the machine at exec time, exactly as the
-- org-scoped registry is metadata rather than authority. machine_id, not the
-- machine name, is the key because deleting a machine frees its name for a
-- NEW enrollment — and that new row must not inherit the old box's secrets.
--
-- first_seen_at is when this control plane first recorded the placement;
-- last_seen_at is the freshest evidence (a push or an announce). A registry
-- row with no placement predates this table, or belongs to a machine that has
-- not announced since it was written; the UI says "not recorded" for it,
-- rather than claiming the machine does not hold the name.

CREATE TABLE IF NOT EXISTS secret_machines (
	org TEXT NOT NULL,
	name TEXT NOT NULL,
	machine_id BIGINT NOT NULL,
	first_seen_at TEXT NOT NULL,
	last_seen_at TEXT NOT NULL,
	PRIMARY KEY (org, name, machine_id)
);
CREATE INDEX IF NOT EXISTS secret_machines_machine ON secret_machines(machine_id);
CREATE INDEX IF NOT EXISTS secret_machines_name ON secret_machines(org, name);
