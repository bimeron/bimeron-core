package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"testing"
	"time"
)

func TestChecks(t *testing.T) {
	for _, tc := range []struct {
		code    int
		timeout bool
		want    string
	}{{204, false, "204"}, {302, false, "redirect"}, {0, true, "timeout"}, {204, true, ""}, {0, false, ""}} {
		if got := (request{HTTPStatus: tc.code, Timeout: tc.timeout}).https(); got != tc.want {
			t.Fatal(tc, got)
		}
	}
	b := binding{"instance", "session", 1}
	d := new(diagnostics)
	finished := make(chan struct{})
	entered := make(chan struct{})
	ping := func(ctx context.Context, _ string, _ int) (string, time.Duration) {
		close(entered)
		<-ctx.Done()
		close(finished)
		return "timeout", 0
	}
	d.Lock()
	r := request{binding: b, Command: "start"}
	j := d.command(r, b, ping).(*check)
	d.Unlock()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("ping did not enter")
	}
	d.Lock()
	if d.command(r, b, ping) != j {
		t.Fatal("duplicate start")
	}
	r.JobID = j.JobID
	r.Command = "https"
	r.HTTPStatus = 204
	d.command(r, b, ping)
	r.Command = "cancel"
	d.command(r, b, ping)
	d.Unlock()
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("ping not cancelled")
	}
	d.Lock()
	r.Command = "result"
	if d.command(r, b, ping) != j || j.Completed != 1 || j.HTTPS != "204" || j.ICMP != "" || j.Phase != "cancelled" {
		t.Fatal(j)
	}
	for _, other := range []binding{{"other", "session", 1}, {"instance", "other", 1}, {"instance", "session", 2}} {
		if d.command(r, other, ping) != "stale_binding" {
			t.Fatal(other)
		}
	}
	d.Unlock()
	d.stop()
	if d.command(r, b, ping) != "stale_binding" {
		t.Fatal("stopped")
	}
}

func TestMeasuredZero(t *testing.T) {
	b := binding{"i", "s", 1}
	d := new(diagnostics)
	d.Lock()
	j := d.command(request{binding: b, Command: "start", Mode: "icmp"}, b, func(context.Context, string, int) (string, time.Duration) { return "measured", 0 }).(*check)
	d.Unlock()
	defer d.stop()
	for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); {
		d.Lock()
		if j.Completed == 1 {
			defer d.Unlock()
			if j.Elapsed == nil || *j.Elapsed != 0 {
				t.Fatal(j)
			}
			if j.Phase != "complete" {
				t.Fatal(j)
			}
			return
		}
		d.Unlock()
		time.Sleep(time.Millisecond)
	}
	t.Fatal("missing ping")
}

func BenchmarkResult(b *testing.B) {
	ms := int64(0)
	j := check{binding: binding{"01234567890123456789012345", "01234567890123456789012345678901", 1}, JobID: "01234567890123456789012345", Phase: "complete", Completed: 2, HTTPS: "204", ICMP: "measured", Elapsed: &ms}

	for b.Loop() {
		reply(j)
	}
	b.ReportMetric(float64(len(reply(j))), "bytes/reply")
}

func TestSnapshot(t *testing.T) {
	d := new(diagnostics)
	o := observation{binding: binding{Session: "s", Attempt: 1}, Snapshot: map[string]int{"bytes_up": 0}, Drops: 1}
	get := func() observation { return o }
	data := []byte(`{"version":1,"command":"snapshot"}`)
	got := d.dispatch(data, get, nil)
	o.Instance = d.instance
	if o.Instance == "" || string(got) != string(reply(o)) {
		t.Fatal(string(got))
	}
	other := new(diagnostics)
	if string(other.dispatch(data, get, nil)) == string(got) {
		t.Fatal("reused instance")
	}
	if string(d.dispatch([]byte(`{"version":2,"command":"snapshot"}`), get, nil)) != string(reply("invalid_request")) {
		t.Fatal("version")
	}
	d.stop()
	if string(d.dispatch(data, nil, nil)) != string(reply("stopped")) {
		t.Fatal("stale snapshot")
	}
}

func snapshotFixture(t testing.TB) observation {
	t.Helper()
	fixture, err := os.ReadFile("testdata/snapshot.json")
	if err != nil {
		t.Fatal(err)
	}
	var envelope struct {
		Version int
		Result  observation
	}
	if err := json.Unmarshal(fixture, &envelope); err != nil {
		t.Fatal(err)
	}
	if envelope.Version != 1 {
		t.Fatalf("fixture version = %d, want 1", envelope.Version)
	}
	return envelope.Result
}

func TestConnectedSnapshotFixture(t *testing.T) {
	const wantInstance = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	const wantSession = "0123456789abcdef0123456789abcdef"
	fixture := snapshotFixture(t)
	if fixture.Instance != wantInstance || fixture.Session != wantSession {
		t.Fatalf("unexpected fixture binding: %+v", fixture.binding)
	}
	d := &diagnostics{instance: wantInstance}
	get := func() observation { return fixture }
	data := d.dispatch([]byte(`{"version":1,"command":"snapshot"}`), get, nil)
	var reply struct {
		Version int
		Result  struct {
			binding
			Snapshot struct {
				Status   struct{ State string }
				Counters map[string]int64
			}
		}
	}
	if err := json.Unmarshal(data, &reply); err != nil {
		t.Fatal(err)
	}
	result := reply.Result
	udpActive, present := result.Snapshot.Counters["udp_active"]
	if reply.Version != 1 || result.Instance != wantInstance || result.Session != wantSession ||
		result.Attempt != 1 || result.Snapshot.Status.State != "connected" ||
		result.Snapshot.Counters["bytes_up"] != 100 || !present || udpActive != 0 {
		t.Fatalf("unexpected snapshot: %s", data)
	}
}

func BenchmarkSnapshot(b *testing.B) {
	d := new(diagnostics)
	data := []byte(`{"version":1,"command":"snapshot"}`)
	fixture := snapshotFixture(b)
	get := func() observation { return fixture }

	for b.Loop() {
		d.dispatch(data, get, nil)
	}
	b.ReportMetric(float64(len(d.dispatch(data, get, nil))), "bytes/reply")
}

func TestMissingHTTPSExpires(t *testing.T) {
	b := binding{"instance", "session", 1}
	d := new(diagnostics)
	defer d.stop()
	d.Lock()
	j := d.command(request{binding: b, Command: "start"}, b,
		func(context.Context, string, int) (string, time.Duration) { return "measured", 0 }).(*check)
	d.Unlock()

	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		d.Lock()
		if j.Phase == "expired" {
			defer d.Unlock()
			if j.Completed != 1 || j.HTTPS != "" || j.ICMP != "measured" {
				t.Fatal(j)
			}
			return
		}
		d.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("job with missing HTTPS sample did not expire")
}

type fixtureTransport func(*http.Request) (*http.Response, error)

func (f fixtureTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestHTTPSFakeTransport(t *testing.T) {
	for _, tc := range []struct {
		status int
		want   string
	}{{204, "204"}, {302, "redirect"}, {200, "unexpected"}, {0, "timeout"}} {
		calls := 0
		client := &http.Client{
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			Transport: fixtureTransport(func(*http.Request) (*http.Response, error) {
				calls++
				if tc.status == 0 {
					return nil, context.DeadlineExceeded
				}
				return &http.Response{StatusCode: tc.status, Header: http.Header{"Location": {"/redirect"}}}, nil
			}),
		}
		resp, err := client.Get("https://fixture.invalid/check")
		var sample request
		if err != nil {
			sample.Timeout = os.IsTimeout(err)
		} else {
			resp.Body.Close()
			sample.HTTPStatus = resp.StatusCode
		}
		if calls != 1 || sample.https() != tc.want {
			t.Fatal(tc.want, calls, sample, err)
		}
	}
}

func TestRetryNowDispatch(t *testing.T) {
	deadline := time.Now().Add(time.Minute)
	d := &diagnostics{instance: "provider"}
	calls := 0
	o := observation{
		binding:       binding{Session: "session", Attempt: 2},
		retryDeadline: deadline,
		retry: func(b binding, at time.Time) bool {
			calls++
			return b == (binding{"provider", "session", 2}) && at.Equal(deadline)
		},
	}
	get := func() observation { return o }
	send := func(command, instance string, attempt int, at time.Time) string {
		data, err := json.Marshal(request{Version: 1, Command: command,
			binding: binding{instance, "session", attempt}, NextAttemptAt: at})
		if err != nil {
			t.Fatal(err)
		}
		return string(d.dispatch(data, get, nil))
	}
	for command, want := range map[string]bool{"snapshot": false, "dev_snapshot": true} {
		var response struct{ Result observation }
		if err := json.Unmarshal([]byte(send(command, "", 0, time.Time{})), &response); err != nil ||
			response.Result.RetryNow != want {
			t.Fatal(command, response, err)
		}
	}
	stale := string(reply("stale_binding"))
	if send("retry_now", "old", 2, deadline) != stale ||
		send("retry_now", "provider", 1, deadline) != stale ||
		send("retry_now", "provider", 2, deadline.Add(time.Second)) != stale || calls != 0 {
		t.Fatal("stale request reached Engine")
	}
	if send("retry_now", "provider", 2, deadline) != `{"result":{"accepted":true},"version":1}` || calls != 1 {
		t.Fatal("current request was not accepted")
	}
	o.retryDeadline = time.Now().Add(-time.Second)
	if send("retry_now", "provider", 2, o.retryDeadline) != string(reply("unsupported")) || calls != 1 {
		t.Fatal("expired wait reached Engine")
	}
	d.stop()
	if send("retry_now", "provider", 2, deadline) != string(reply("stopped")) || calls != 1 {
		t.Fatal("retry reached Engine after Stop")
	}
}

func TestClientCancelledHTTPSFixtureDiscardsLateSample(t *testing.T) {
	b := binding{"instance", "session", 1}
	d := &diagnostics{instance: b.Instance}
	defer d.stop()
	observe := func() observation { return observation{binding: b, connected: true} }
	ping := func(ctx context.Context, _ string, _ int) (string, time.Duration) {
		<-ctx.Done()
		return "timeout", 0
	}
	send := func(r request) []byte {
		r.Version, r.binding = 1, b
		data, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		return d.dispatch(data, observe, ping)
	}
	var started struct{ Result check }
	if err := json.Unmarshal(send(request{Command: "start"}), &started); err != nil || started.Result.JobID == "" {
		t.Fatal(started, err)
	}
	id := started.Result.JobID
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	entered := make(chan struct{})
	done := make(chan error, 1)
	client := &http.Client{Transport: fixtureTransport(func(r *http.Request) (*http.Response, error) {
		close(entered)
		<-r.Context().Done()
		return nil, r.Context().Err()
	})}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://fixture.invalid/check", nil)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		_, err := client.Do(req)
		done <- err
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("fixture transport was not entered")
	}
	var stopped struct{ Result check }
	if err := json.Unmarshal(send(request{Command: "cancel", JobID: id}), &stopped); err != nil ||
		stopped.Result.Phase != "cancelled" {
		t.Fatal(stopped, err)
	}
	// The client owns the HTTP context. The fixture job only accepts samples.
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("fixture transport did not cancel")
	}
	if got := send(request{Command: "https", JobID: id, HTTPStatus: 204}); string(got) != string(reply("invalid_sample")) {
		t.Fatal(string(got))
	}
}

func TestAppleSnapshotOnlyRejectsProbeCommands(t *testing.T) {
	d := new(diagnostics)
	get := func() observation { return observation{connected: true} }
	for _, command := range []string{"start", "https", "dns_series", "cancel", "result"} {
		data, err := json.Marshal(request{Version: 1, Command: command})
		if err != nil {
			t.Fatal(err)
		}
		if got := d.dispatch(data, get, nil); string(got) != string(reply("unsupported")) {
			t.Fatalf("%s: %s", command, got)
		}
	}
}

func TestOfflineProbeOwner(t *testing.T) {
	for _, action := range []string{"cancel", "stale", "stop", "deadline"} {
		t.Run(action, func(t *testing.T) {
			current := binding{"instance", "session", 1}
			entered := make(chan struct{})
			exited := make(chan error, 1)
			block := func(ctx context.Context) error {
				close(entered)
				<-ctx.Done()
				exited <- ctx.Err()
				return ctx.Err()
			}
			client := &http.Client{Transport: fixtureTransport(func(r *http.Request) (*http.Response, error) {
				return nil, block(r.Context())
			})}
			d := &diagnostics{instance: current.Instance, offline: []probeStage{
				{"icmp", func(context.Context, binding) (string, time.Duration) { return "unavailable", 0 }},
				{"dns", func(ctx context.Context, _ binding) (string, time.Duration) {
					if action == "stale" {
						_ = block(ctx)
					}
					return "address", 0
				}},
				{"https", func(ctx context.Context, _ binding) (string, time.Duration) {
					req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://fixture.invalid/check", nil)
					if err != nil {
						return "error", 0
					}
					resp, err := client.Do(req)
					if err != nil {
						return "error", 0
					}
					resp.Body.Close()
					return (request{HTTPStatus: resp.StatusCode}).https(), 0
				}},
			}}
			defer d.stop()
			observe := func() observation { return observation{binding: current, connected: true} }
			send := func(r request) (check, string) {
				r.Version = 1
				data, err := json.Marshal(r)
				if err != nil {
					t.Fatal(err)
				}
				var reply struct {
					Result check
					Error  string
				}
				if err := json.Unmarshal(d.dispatch(data, observe, nil), &reply); err != nil {
					t.Fatal(err)
				}
				return reply.Result, reply.Error
			}
			start := request{binding: current, Command: "start", Mode: "offline"}
			job, reason := send(start)
			if reason != "" || job.JobID == "" {
				t.Fatal(job, reason)
			}
			select {
			case <-entered:
			case <-time.After(time.Second):
				t.Fatal("probe did not start")
			}
			if repeat, _ := send(start); repeat.JobID != job.JobID {
				t.Fatal("second worker admitted")
			}
			result := request{binding: current, Command: "result", JobID: job.JobID}
			want := context.Canceled
			switch action {
			case "cancel":
				cancel := result
				cancel.Command = "cancel"
				partial, _ := send(cancel)
				if partial.Phase != "cancelled" || partial.Completed != 2 || partial.DNS != "address" ||
					partial.HTTPS != "" || partial.ICMP != "unavailable" || partial.Elapsed != nil {
					t.Fatal(partial)
				}
			case "stale":
				current.Attempt++
				if _, reason := send(result); reason != "stale_binding" {
					t.Fatal(reason)
				}
			case "stop":
				d.stop()
			case "deadline":
				want = context.DeadlineExceeded
			}
			select {
			case got := <-exited:
				if got != want {
					t.Fatal(got)
				}
			case <-time.After(6 * time.Second):
				t.Fatal("job owner did not end transport")
			}
			if action == "stale" {
				result.binding = current
				if _, reason := send(result); reason != "unknown_job" {
					t.Fatal(reason)
				}
				return
			}
			if action == "stop" {
				if _, reason := send(result); reason != "stopped" {
					t.Fatal(reason)
				}
				return
			}
			for limit := time.Now().Add(time.Second); time.Now().Before(limit); {
				partial, _ := send(result)
				if partial.Phase != "running" {
					expected := "cancelled"
					if action == "deadline" {
						expected = "expired"
					}
					if partial.Phase != expected || partial.Completed != 2 || partial.HTTPS != "" ||
						partial.ICMP != "unavailable" || partial.Elapsed != nil {
						t.Fatal(partial)
					}
					return
				}
				time.Sleep(time.Millisecond)
			}
			t.Fatal("job did not terminate")
		})
	}
}

func TestOfflineProbeResultAfterDeadlineBeforeContextCancel(t *testing.T) {
	job := &check{Mode: "offline", Phase: "running", deadline: time.Now().Add(time.Hour),
		Completed: 1, DNS: "address"}
	d := &diagnostics{job: job, worker: true}
	ctx := context.Background()
	called := false
	d.runStages(ctx, job, []probeStage{{"https", func(ctx context.Context, _ binding) (string, time.Duration) {
		called = true
		// Model an elapsed deadline before the context timer signals cancellation.
		job.deadline = time.Now().Add(-time.Second)
		if ctx.Err() != nil {
			t.Fatal("fixture context cancelled early")
		}
		return "204", 0
	}}})
	if !called || job.Completed != 1 || job.DNS != "address" || job.HTTPS != "" {
		t.Fatalf("late sample changed partial result: %+v", job)
	}
}

func TestOwnedLocalJobCancelsOnlyForOwner(t *testing.T) {
	b := binding{"instance", "session", 1}
	owner := bytes.Repeat([]byte{42}, 32)
	wrong := bytes.Repeat([]byte{43}, 32)
	entered, cancelled := make(chan struct{}), make(chan struct{})
	d := &diagnostics{instance: b.Instance, owner: bytes.Clone(owner), local: probeStage{
		"local", func(ctx context.Context, _ binding) (string, time.Duration) {
			close(entered)
			<-ctx.Done()
			close(cancelled)
			return "connected", 0
		},
	}}
	defer d.stop()
	observe := func() observation { return observation{binding: b, connected: true} }
	send := func(command, id string, capability []byte) []byte {
		data, err := json.Marshal(request{Version: 1, Command: command, Mode: "local", JobID: id, binding: b, Owner: capability})
		if err != nil {
			t.Fatal(err)
		}
		return d.dispatch(data, observe, nil)
	}
	for _, command := range []string{"ping", "https", "dns_series"} {
		if got := send(command, "", owner); string(got) != string(reply("unsupported")) {
			t.Fatalf("%s: %s", command, got)
		}
	}
	var start struct{ Result check }
	if err := json.Unmarshal(send("start", "", owner), &start); err != nil || start.Result.JobID == "" {
		t.Fatal(start, err)
	}
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("local stage was not entered")
	}
	if got := send("cancel", start.Result.JobID, wrong); string(got) != string(reply("unauthorized")) {
		t.Fatal(string(got))
	}
	var stopped struct{ Result check }
	if err := json.Unmarshal(send("cancel", start.Result.JobID, owner), &stopped); err != nil ||
		stopped.Result.Phase != "cancelled" || stopped.Result.Local != "" {
		t.Fatal(stopped, err)
	}
	select {
	case <-cancelled:
	case <-time.After(time.Second):
		t.Fatal("owner cancellation did not reach local stage")
	}
	var result struct{ Result check }
	if err := json.Unmarshal(send("result", start.Result.JobID, owner), &result); err != nil ||
		result.Result.Phase != "cancelled" || result.Result.Local != "" {
		t.Fatal(result, err)
	}
}

func TestAttemptRetirementCancelsOwnedEchoWithoutDispatch(t *testing.T) {
	b := binding{"instance", "session", 1}
	owner := bytes.Repeat([]byte{42}, 32)
	lifetime, retire := context.WithCancel(context.Background())
	defer retire()
	entered, ended := make(chan struct{}), make(chan struct{})
	d := &diagnostics{instance: b.Instance, owner: bytes.Clone(owner)}
	defer d.stop()
	observe := func() observation {
		return observation{
			binding: b, connected: true,
			lifetime: func(binding) context.Context { return lifetime },
			ping: func(ctx context.Context, session string, attempt int) (string, time.Duration) {
				if session != b.Session || attempt != b.Attempt {
					return "stale_binding", 0
				}
				close(entered)
				<-ctx.Done()
				close(ended)
				return "measured", time.Millisecond
			},
		}
	}
	send := func(command, id string) []byte {
		data, err := json.Marshal(request{Version: 1, Command: command, JobID: id, binding: b, Owner: owner})
		if err != nil {
			t.Fatal(err)
		}
		return d.dispatch(data, observe, nil)
	}
	var start struct{ Result check }
	if err := json.Unmarshal(send("ping", ""), &start); err != nil || start.Result.JobID == "" {
		t.Fatal(start, err)
	}
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("owned echo was not invoked")
	}
	retire()
	select {
	case <-ended:
	case <-time.After(time.Second):
		t.Fatal("retirement did not cancel echo before another dispatch")
	}
	for until := time.Now().Add(time.Second); time.Now().Before(until); {
		d.Lock()
		cleared := d.job == nil
		if d.job != nil && d.job.ICMP != "" {
			d.Unlock()
			t.Fatal("retired attempt published a result")
		}
		d.Unlock()
		if cleared {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("retired attempt kept its job")
}
