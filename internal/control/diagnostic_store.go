package control

import (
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
	r := diagnosticRecord{j.facts, 1, j.id, j.kind, j.session, j.instance, j.phase, j.step, j.attempt, j.revision, j.series}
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
	return os.Rename(file.Name(), d.store)
}
func (s *Server) SetDiagnosticStore(path string) error {
	d := s.diagnostics
	if d == nil || !filepath.IsAbs(path) {
		return fmt.Errorf("invalid diagnostic store")
	}
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		d.store = path
		return nil
	}
	if err != nil {
		return err
	}
	b, err := io.ReadAll(io.LimitReader(file, 64*1024+1))
	closeErr := file.Close()
	if closeErr != nil {
		return closeErr
	}
	if err != nil || len(b) > 64*1024 {
		return fmt.Errorf("invalid diagnostic record")
	}
	var r diagnosticRecord
	if json.Unmarshal(b, &r) != nil || r.Version != 1 || !restoreID(r.ID) || r.Revision < 1 {
		return fmt.Errorf("unsupported diagnostic record")
	}
	d.store = path
	j := &diagnosticJob{facts: r.Facts, id: r.ID, kind: r.Kind, session: r.Session, instance: r.Instance, phase: r.Phase, step: r.Step, attempt: r.Attempt, revision: r.Revision, series: r.Series}
	if j.phase == "running" {
		j.phase, j.step = "interrupted", "service_restarted"
		j.revision++
		j.series.Finished = time.Now()
		if err = d.save(j); err != nil {
			return err
		}
	}
	d.job = j
	return nil
}
