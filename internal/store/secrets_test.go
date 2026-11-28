package store

import "testing"

func TestSecretsRegistry(t *testing.T) {
	st := testStore(t)
	if err := st.UpsertSecret("acme", "DB_PASSWORD", "console:ops"); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	if err := st.UpsertSecret("acme", "AWS_KEY", "agent"); err != nil {
		t.Fatalf("upsert 2: %v", err)
	}
	if err := st.UpsertSecret("xy", "DB_PASSWORD", "agent"); err != nil {
		t.Fatalf("upsert other org: %v", err)
	}
	rows, err := st.ListSecrets("acme")
	if err != nil || len(rows) != 2 || rows[0].Name != "AWS_KEY" || rows[1].Name != "DB_PASSWORD" {
		t.Fatalf("org list = %+v err=%v", rows, err)
	}
	if rows[1].CreatedBy != "console:ops" {
		t.Fatalf("created_by = %q", rows[1].CreatedBy)
	}
	// A re-announce refreshes last_seen, not provenance. Backdate first so
	// the refresh is observable despite RFC3339's second resolution.
	if _, err := st.db.Exec(`UPDATE secrets SET last_seen_at='2000-01-01T00:00:00Z' WHERE org='acme' AND name='DB_PASSWORD'`); err != nil {
		t.Fatalf("backdate: %v", err)
	}
	if err := st.UpsertSecret("acme", "DB_PASSWORD", "agent"); err != nil {
		t.Fatalf("re-upsert: %v", err)
	}
	rows, _ = st.ListSecrets("acme")
	if rows[1].CreatedBy != "console:ops" {
		t.Fatalf("re-upsert overwrote created_by: %+v", rows[1])
	}
	if rows[1].LastSeenAt == "2000-01-01T00:00:00Z" {
		t.Fatal("re-upsert did not refresh last_seen_at")
	}
	// The other org's row is untouched.
	if xy, _ := st.ListSecrets("xy"); len(xy) != 1 || xy[0].Name != "DB_PASSWORD" {
		t.Fatalf("xy list = %+v", xy)
	}
	// Known / not-known per org.
	if ok, _ := st.SecretKnown("acme", "DB_PASSWORD"); !ok {
		t.Fatal("acme should know DB_PASSWORD")
	}
	if ok, _ := st.SecretKnown("xy", "AWS_KEY"); ok {
		t.Fatal("xy should not know AWS_KEY (cross-org)")
	}
	// Removal reports presence.
	if ok, err := st.RemoveSecret("acme", "AWS_KEY"); err != nil || !ok {
		t.Fatalf("remove: %v %v", ok, err)
	}
	if ok, err := st.RemoveSecret("acme", "AWS_KEY"); err != nil || ok {
		t.Fatalf("second remove: ok=%v err=%v, want false", ok, err)
	}
}

// Secret placements are the second dimension of the registry: which machine
// holds a name. They are metadata (no value column), keyed by machine id so a
// deleted machine's name can be reused by a different box without inheriting
// its secrets, and reconciled from the machine's complete announce.
func TestSecretPlacements(t *testing.T) {
	st := testStore(t)
	for _, m := range []struct{ name, pub, org string }{
		{"acme-a", "pub-a", "acme"},
		{"acme-b", "pub-b", "acme"},
		{"xy-web", "pub-c", "xy"},
	} {
		if err := st.CreateMachine(m.name, m.pub, "h", "linux", "amd64", "v", "", false, m.org); err != nil {
			t.Fatalf("machine %s: %v", m.name, err)
		}
	}
	a, err := st.MachineByName("acme-a")
	if err != nil || a == nil {
		t.Fatalf("machine a: %v %+v", err, a)
	}
	b, err := st.MachineByName("acme-b")
	if err != nil || b == nil {
		t.Fatalf("machine b: %v %+v", err, b)
	}
	xy, err := st.MachineByName("xy-web")
	if err != nil || xy == nil {
		t.Fatalf("machine xy: %v %+v", err, xy)
	}
	if got, err := st.MachineByID(a.ID); err != nil || got == nil || got.Name != "acme-a" {
		t.Fatalf("machine by id: %v %+v", err, got)
	}
	if got, err := st.MachineByID(999999); err != nil || got != nil {
		t.Fatalf("unknown machine by id = %+v err=%v, want nil", got, err)
	}

	for _, n := range []string{"DB_PASSWORD", "API_KEY"} {
		if err := st.UpsertSecret("acme", n, "console:ops"); err != nil {
			t.Fatalf("registry %s: %v", n, err)
		}
	}
	if err := st.UpsertSecret("xy", "DB_PASSWORD", "agent"); err != nil {
		t.Fatalf("xy registry: %v", err)
	}
	// The same name may live on more than one machine.
	if err := st.UpsertSecretMachine("acme", "DB_PASSWORD", a.ID); err != nil {
		t.Fatalf("place a: %v", err)
	}
	if err := st.UpsertSecretMachine("acme", "DB_PASSWORD", b.ID); err != nil {
		t.Fatalf("place b: %v", err)
	}
	if err := st.UpsertSecretMachine("acme", "API_KEY", a.ID); err != nil {
		t.Fatalf("place key: %v", err)
	}
	if err := st.UpsertSecretMachine("xy", "DB_PASSWORD", xy.ID); err != nil {
		t.Fatalf("place xy: %v", err)
	}

	placements, err := st.ListSecretPlacements("acme")
	if err != nil || len(placements) != 3 {
		t.Fatalf("acme placements = %+v err=%v, want 3", placements, err)
	}
	for _, p := range placements {
		if p.Org != "acme" {
			t.Fatalf("acme listing leaked org %q", p.Org)
		}
	}
	onA, err := st.ListSecretsForMachine("acme", a.ID)
	if err != nil || len(onA) != 2 || onA[0].Name != "API_KEY" || onA[1].Name != "DB_PASSWORD" {
		t.Fatalf("machine a secrets = %+v err=%v", onA, err)
	}
	onB, err := st.ListSecretsForMachine("acme", b.ID)
	if err != nil || len(onB) != 1 || onB[0].Name != "DB_PASSWORD" {
		t.Fatalf("machine b secrets = %+v err=%v", onB, err)
	}

	// An announce is a complete list: b no longer holds DB_PASSWORD, and the
	// placement goes with it. The org registry row is untouched — another
	// machine still holds it.
	if err := st.SyncMachineSecrets("acme", b.ID, []string{"API_KEY"}); err != nil {
		t.Fatalf("sync b: %v", err)
	}
	if onB, _ := st.ListSecretsForMachine("acme", b.ID); len(onB) != 1 || onB[0].Name != "API_KEY" {
		t.Fatalf("machine b after sync = %+v, want just API_KEY", onB)
	}
	if ok, _ := st.SecretKnown("acme", "DB_PASSWORD"); !ok {
		t.Fatal("syncing placements removed the org's registry row")
	}

	// Removing a name removes its placements too; keeping them would leave
	// the machine page describing a secret no page can show or delete.
	if _, err := st.RemoveSecret("acme", "API_KEY"); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if got, _ := st.ListSecretPlacements("acme"); len(got) != 1 || got[0].Name != "DB_PASSWORD" {
		t.Fatalf("placements after remove = %+v, want only DB_PASSWORD", got)
	}

	// Deleting a machine clears the placements that describe it, so a new
	// enrollment under the same name (a new id) inherits nothing.
	if err := st.DeleteMachine("acme-a"); err != nil {
		t.Fatalf("delete machine: %v", err)
	}
	if got, _ := st.ListSecretPlacements("acme"); len(got) != 0 {
		t.Fatalf("placements after machine delete = %+v, want none", got)
	}
	if got, _ := st.ListSecretPlacements("xy"); len(got) != 1 || got[0].Machine != "xy-web" {
		t.Fatalf("xy placements were disturbed: %+v", got)
	}
}
