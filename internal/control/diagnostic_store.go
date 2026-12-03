package control

import (
	"bimeron/core"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

// The Windows service supplies a private directory under its protected install
// root. The pathname never comes from a control request.
type diagnosticRecord struct {
	WindowsVersion                           string
	ProfileID                                string
	Build                                    core.BuildDetails
	Facts                                    map[string]string
	Version                                  int
	ID, Kind, Session, Instance, Phase, Step string
	Attempt, Revision                        int
	Series                                   dnsSeries
}

func (d *diagnosticService) save(j *diagnosticJob) error {
	if d.store == "" {
		return nil
	}
	target := d.store
	if j.phase == "running" {
		target += ".active"
	}
	if err := d.writeRecord(j, target); err != nil {
		return err
	}
	if j.phase != "running" {
		d.last = j
		if err := os.Remove(d.store + ".active"); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}
func (d *diagnosticService) writeRecord(j *diagnosticJob, target string) error {
	r := diagnosticRecord{WindowsVersion: j.windowsVersion, Build: j.build, ProfileID: j.profileID, Facts: reportFacts(j.facts), Version: 1, ID: j.id, Kind: j.kind, Session: j.session, Instance: j.instance, Phase: j.phase, Step: j.step, Attempt: j.attempt, Revision: j.revision, Series: j.series}
	file, err := os.CreateTemp(filepath.Dir(d.store), ".diagnostic-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	err = json.NewEncoder(file).Encode(r)
	if err == nil {
		err = file.Sync()
	}
	if cerr := file.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(file.Name(), target)
}
func (d *diagnosticService) loadStore(path string) error {
	if !filepath.IsAbs(path) {
		return fmt.Errorf("invalid diagnostic store")
	}
	d.store = path
	last, err := readDiagnosticRecord(path)
	if err != nil {
		return err
	}
	d.last = last
	d.job = last
	active, err := readDiagnosticRecord(path + ".active")
	if err != nil {
		return err
	}
	if active == nil {
		if last == nil || last.phase != "running" {
			return nil
		}
		// Early v1 builds stored the active marker at the terminal-report path.
		active = last
		last = nil
		d.last = nil
	}
	if active.phase == "interrupted" && last != nil && last.id != active.id {
		d.job = active
		return nil
	}
	if last != nil && last.id == active.id && last.revision >= active.revision {
		return nil
	}
	active.phase, active.step = "interrupted", "service_restarted"
	active.revision++
	active.series.Finished = time.Now()
	if last != nil && last.id != active.id {
		d.job = active
		return d.writeRecord(active, path+".active")
	}
	if err = d.save(active); err != nil {
		return err
	}
	d.job = active
	return nil
}

func readDiagnosticRecord(path string) (*diagnosticJob, error) {
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	b, err := io.ReadAll(io.LimitReader(file, 64*1024+1))
	closeErr := file.Close()
	if closeErr != nil {
		return nil, closeErr
	}
	if err != nil || len(b) > 64*1024 {
		return nil, fmt.Errorf("invalid diagnostic record")
	}
	var r diagnosticRecord
	if json.Unmarshal(b, &r) != nil || r.Version != 1 || !restoreID(r.ID) || r.Revision < 1 {
		return nil, fmt.Errorf("unsupported diagnostic record")
	}
	j := &diagnosticJob{windowsVersion: r.WindowsVersion, build: r.Build, profileID: r.ProfileID, facts: reportFacts(r.Facts), id: r.ID, kind: r.Kind, session: r.Session, instance: r.Instance, phase: r.Phase, step: r.Step, attempt: r.Attempt, revision: r.Revision, series: r.Series}
	return j, nil
}
