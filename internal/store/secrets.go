package store

// The secrets registry: names + org, never values. See 0005_secrets.sql for
// what the table is for and why it has no value column — the absence of the
// field is the control, the same way APIKeyInfo's missing hash columns are.

import (
	"database/sql"
	"errors"
	"time"
)

// SecretInfo is one registry row as any surface may see it: there is
// nothing secret in it, by construction.
type SecretInfo struct {
	Org        string
	Name       string
	CreatedAt  string
	CreatedBy  string
	LastSeenAt string
}

// SecretPlacement is one (secret name, machine) association: the control
// plane's record that a machine's own store held the name. It is metadata, not
// authority — the machine refuses an unknown name at exec time — and it has no
// value field, by construction.
type SecretPlacement struct {
	Org         string
	Name        string
	MachineID   int64
	Machine     string
	FirstSeenAt string
	LastSeenAt  string
}

const secretCols = `org, name, created_at, created_by, last_seen_at`

const placementCols = `sm.org, sm.name, sm.machine_id, m.name, sm.first_seen_at, sm.last_seen_at`

func scanSecret(row interface{ Scan(...any) error }) (*SecretInfo, error) {
	si := &SecretInfo{}
	if err := row.Scan(&si.Org, &si.Name, &si.CreatedAt, &si.CreatedBy, &si.LastSeenAt); err != nil {
		return nil, err
	}
	return si, nil
}

// UpsertSecret records that machine org now holds secret name, refreshing
// last_seen_at on an existing row. It is written from two places that are
// both evidence the machine holds the name: a successful push, and an
// announce from the machine itself. The upsert is spelled the shared way
// (ON CONFLICT) so both drivers agree.
func (s *Store) UpsertSecret(org, name, createdBy string) error {
	ts := now()
	_, err := s.exec(`INSERT INTO secrets (org, name, created_at, created_by, last_seen_at)
		VALUES (?,?,?,?,?)
		ON CONFLICT(org, name) DO UPDATE SET last_seen_at=excluded.last_seen_at`,
		org, name, ts, createdBy, ts)
	return err
}

// RemoveSecret drops one registry row, and every machine placement recorded
// for it, in one transaction. It is bookkeeping, not revocation — the machine
// still holds the value until it is removed on the box — so the return value
// reports presence the way RevokeAPIKey does: an unknown name is false, and the
// caller decides whether that is an error.
//
// Placements go with the name because they describe where a registry row
// exists; keeping them would leave the machine page claiming a secret the UI
// can no longer show or delete. A machine that still holds the value
// re-announces it at its next connect, which recreates both rows truthfully.
func (s *Store) RemoveSecret(org, name string) (bool, error) {
	sqltx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	tx := &storeTx{tx: sqltx, s: s}
	defer sqltx.Rollback()
	if _, err := tx.exec(`DELETE FROM secret_machines WHERE org=? AND name=?`, org, name); err != nil {
		return false, err
	}
	res, err := tx.exec(`DELETE FROM secrets WHERE org=? AND name=?`, org, name)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	if err := sqltx.Commit(); err != nil {
		return false, err
	}
	return n > 0, nil
}

// ListSecrets returns one org's registry rows, ordered by name. org ""
// lists every org's rows — the host CLI's view, and no other caller's.
func (s *Store) ListSecrets(org string) ([]SecretInfo, error) {
	q := `SELECT ` + secretCols + ` FROM secrets`
	var args []any
	if org != "" {
		q += ` WHERE org=?`
		args = append(args, org)
	}
	q += ` ORDER BY org, name`
	rows, err := s.query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SecretInfo
	for rows.Next() {
		si, err := scanSecret(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *si)
	}
	return out, rows.Err()
}

// SecretKnown reports whether the registry holds (org, name). The
// injection guard asks exactly this, one indexed probe per command.
func (s *Store) SecretKnown(org, name string) (bool, error) {
	var one int
	err := s.queryRow(`SELECT 1 FROM secrets WHERE org=? AND name=?`, org, name).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// TouchSecret refreshes last_seen_at without touching provenance — the
// registry's record of a live list from the machine itself.
func (s *Store) TouchSecret(org, name string) error {
	_, err := s.exec(`UPDATE secrets SET last_seen_at=? WHERE org=? AND name=?`,
		time.Now().UTC().Format(time.RFC3339), org, name)
	return err
}

// upsertSecretMachine is the shared write for a placement, usable inside a
// transaction (SyncMachineSecrets) and outside one (a successful push).
func upsertSecretMachine(ex execer, org, name string, machineID int64, ts string) error {
	_, err := ex.exec(`INSERT INTO secret_machines (org, name, machine_id, first_seen_at, last_seen_at)
		VALUES (?,?,?,?,?)
		ON CONFLICT(org, name, machine_id) DO UPDATE SET last_seen_at=excluded.last_seen_at`,
		org, name, machineID, ts, ts)
	return err
}

// UpsertSecretMachine records that one machine's store held name. Called after
// a successful push; an announce uses SyncMachineSecrets instead, because that
// is a complete list and can also retire associations the machine no longer
// holds.
func (s *Store) UpsertSecretMachine(org, name string, machineID int64) error {
	return upsertSecretMachine(s, org, name, machineID, now())
}

// SyncMachineSecrets makes this machine's placements exactly names, in one
// transaction. The announce is a complete list from the machine's own store,
// so the replacement is what keeps "which secrets exist on that machine"
// truthful after a local `mach secrets remove`: a stale association disappears
// here rather than waiting for an operator to delete the name from the org.
//
// A read failure on the machine side is NOT an announce, so callers must not
// call this with a guessed or partial list; the agent only sends this after a
// successful store read.
func (s *Store) SyncMachineSecrets(org string, machineID int64, names []string) error {
	sqltx, err := s.db.Begin()
	if err != nil {
		return err
	}
	tx := &storeTx{tx: sqltx, s: s}
	defer sqltx.Rollback()
	if _, err := tx.exec(`DELETE FROM secret_machines WHERE org=? AND machine_id=?`, org, machineID); err != nil {
		return err
	}
	ts := now()
	for _, name := range names {
		if err := upsertSecretMachine(tx, org, name, machineID, ts); err != nil {
			return err
		}
	}
	return sqltx.Commit()
}

func scanPlacement(row interface{ Scan(...any) error }) (*SecretPlacement, error) {
	p := &SecretPlacement{}
	if err := row.Scan(&p.Org, &p.Name, &p.MachineID, &p.Machine, &p.FirstSeenAt, &p.LastSeenAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	return p, nil
}

// listPlacements reads placements joined to the machine row, so the caller
// gets the machine's canonical name and id without a second lookup. The join
// requires the org to agree: a row whose machine has moved tenant is not
// evidence about either tenant's secret.
func (s *Store) listPlacements(where string, args ...any) ([]SecretPlacement, error) {
	q := `SELECT ` + placementCols + ` FROM secret_machines sm
		JOIN machines m ON m.id = sm.machine_id AND m.org = sm.org`
	if where != "" {
		q += ` WHERE ` + where
	}
	q += ` ORDER BY sm.org, sm.name, m.name`
	rows, err := s.query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SecretPlacement
	for rows.Next() {
		p, err := scanPlacement(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *p)
	}
	return out, rows.Err()
}

// ListSecretPlacements returns the (secret, machine) associations for one org,
// ordered by secret name then machine name. org "" lists every org's rows —
// the host CLI's view, and the same sentinel ListSecrets uses.
func (s *Store) ListSecretPlacements(org string) ([]SecretPlacement, error) {
	if org == "" {
		return s.listPlacements("")
	}
	return s.listPlacements(`sm.org=?`, org)
}

// ListSecretsForMachine returns the secret names known to live on one machine,
// ordered by name. It reads the recorded placements, not a live relay: this is
// the control plane's last evidence, which is what a page can render while the
// machine is offline.
func (s *Store) ListSecretsForMachine(org string, machineID int64) ([]SecretPlacement, error) {
	return s.listPlacements(`sm.org=? AND sm.machine_id=?`, org, machineID)
}
