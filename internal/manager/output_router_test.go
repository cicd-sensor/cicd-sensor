package manager

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/cicd-sensor/cicd-sensor/internal/jobcontext"
	"github.com/cicd-sensor/cicd-sensor/internal/logtype"
	"github.com/cicd-sensor/cicd-sensor/internal/manager/sink"
	"github.com/cicd-sensor/cicd-sensor/internal/manager/sink/sinktest"
)

func TestOutputRouter_Write_HappyPath(t *testing.T) {
	dst := sinktest.New("primary")
	router := newOutputRouterForTest(map[logtype.LogType]sink.Sink{
		logtype.Detection: dst,
	})
	batch := routerTestBatch(logtype.Detection)

	if err := router.Write(context.Background(), batch); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := dst.Batches()
	if len(got) != 1 {
		t.Fatalf("batches: got %d, want 1", len(got))
	}
	if string(got[0].Body) != string(batch.Body) {
		t.Fatal("body changed")
	}
	if got[0].LogType != batch.LogType || got[0].Scope != batch.Scope {
		t.Fatalf("batch: got %+v, want %+v", got[0], batch)
	}
}

func TestOutputRouter_Write_KindNotConfigured(t *testing.T) {
	router := newOutputRouterForTest(map[logtype.LogType]sink.Sink{
		logtype.Summary: sinktest.New("result"),
	})
	err := router.Write(context.Background(), routerTestBatch(logtype.Detection))
	if !errors.Is(err, errNoCollectorSinks) {
		t.Fatalf("err: got %v, want no sinks", err)
	}
}

func TestOutputRouter_Write_NilReceiverReturnsErr(t *testing.T) {
	var router *OutputRouter
	err := router.Write(context.Background(), routerTestBatch(logtype.Detection))
	if !errors.Is(err, errNoCollectorSinks) {
		t.Fatalf("err: got %v, want no sinks", err)
	}
}

func TestOutputRouter_Write_ReturnsErrThrottled(t *testing.T) {
	dst := sinktest.New("bad")
	dst.SetErrors(sink.ErrThrottled, sink.ErrThrottled, sink.ErrThrottled)
	router := newOutputRouterForTest(map[logtype.LogType]sink.Sink{
		logtype.Detection: dst,
	})

	err := router.Write(context.Background(), routerTestBatch(logtype.Detection))
	if !errors.Is(err, sink.ErrThrottled) {
		t.Fatalf("err: got %v, want throttled", err)
	}
}

func TestOutputRouter_Write_RetrySleepContextCanceled(t *testing.T) {
	dst := sinktest.New("retry")
	dst.SetErrors(sink.ErrThrottled)
	router := newOutputRouterForTest(map[logtype.LogType]sink.Sink{
		logtype.Detection: dst,
	})
	ctx, cancel := context.WithCancel(context.Background())
	router.sleep = func(context.Context, time.Duration) error {
		cancel()
		return ctx.Err()
	}

	err := router.Write(ctx, routerTestBatch(logtype.Detection))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err: got %v, want context canceled", err)
	}
	if got := dst.Calls(); got != 1 {
		t.Fatalf("calls: got %d, want 1", got)
	}
}

func TestOutputRouter_Write_RetriesThrottledThenSucceeds(t *testing.T) {
	dst := sinktest.New("retry")
	dst.SetErrors(sink.ErrThrottled, nil)
	router := newOutputRouterForTest(map[logtype.LogType]sink.Sink{
		logtype.Detection: dst,
	})

	err := router.Write(context.Background(), routerTestBatch(logtype.Detection))
	if err != nil {
		t.Fatalf("write: %v", err)
	}
	if got := dst.Calls(); got != 2 {
		t.Fatalf("calls: got %d, want 2", got)
	}
}

func TestOutputRouter_Write_ExhaustsRetriesOnPersistentThrottle(t *testing.T) {
	dst := sinktest.New("retry")
	dst.SetErrors(sink.ErrThrottled, sink.ErrThrottled, sink.ErrThrottled)
	router := newOutputRouterForTest(map[logtype.LogType]sink.Sink{
		logtype.Detection: dst,
	})

	err := router.Write(context.Background(), routerTestBatch(logtype.Detection))
	if !errors.Is(err, sink.ErrThrottled) {
		t.Fatalf("err: got %v, want throttled", err)
	}
	if got := dst.Calls(); got != outputRetryAttempts {
		t.Fatalf("calls: got %d, want %d", got, outputRetryAttempts)
	}
}

func TestOutputRouter_OutputSettings_UsesSinkFlushPolicy(t *testing.T) {
	detection := sinktest.New("detection")
	detection.SetFlushPolicy(sink.FlushPolicy{FlushThresholdBytes: 1, FlushIntervalSeconds: 1})
	runtimeEvent := sinktest.New("runtime_event")
	runtimeEvent.SetFlushPolicy(sink.FlushPolicy{FlushThresholdBytes: 4 * 1024 * 1024, FlushIntervalSeconds: 60})

	stubBuildSink(t, map[string]sink.Sink{"fake-detection": detection, "fake-runtime-event": runtimeEvent})

	//nolint:exhaustruct,exhaustruct_v5 // Omitted flush settings are the case under test.
	router, err := BuildOutputs(t.Context(), testLogger,
		SinksConfig{"d": {Type: "fake-detection"}, "r": {Type: "fake-runtime-event"}},
		LogsConfig{string(logtype.Detection): {Sink: "d"}, string(logtype.RuntimeEvent): {Sink: "r"}},
	)
	if err != nil {
		t.Fatalf("build outputs: %v", err)
	}

	got := router.OutputSettings()
	if !got.GetDetection().GetEnabled() ||
		got.GetDetection().GetFlushThresholdBytes() != 1 ||
		got.GetDetection().GetFlushIntervalSeconds() != 1 {
		t.Fatalf("detection output setting: got %+v", got.GetDetection())
	}
	if !got.GetRuntimeEvent().GetEnabled() ||
		got.GetRuntimeEvent().GetFlushThresholdBytes() != 4*1024*1024 ||
		got.GetRuntimeEvent().GetFlushIntervalSeconds() != 60 {
		t.Fatalf("runtime event output setting: got %+v", got.GetRuntimeEvent())
	}
	if got.GetSummary().GetEnabled() {
		t.Fatalf("result output setting: got enabled")
	}
}

func TestBuildOutputs_NoOutputReturnsNil(t *testing.T) {
	router, err := BuildOutputs(context.Background(), testLogger, nil, nil)
	if err != nil {
		t.Fatalf("build outputs: %v", err)
	}
	if router != nil {
		t.Fatalf("router: got %#v, want nil", router)
	}
}

const (
	testDefaultFlushBytes   = 128 * 1024 * 1024
	testDefaultFlushSeconds = 60
)

//nolint:paralleltest // buildRuntimeEventOutput replaces the package-level buildSink.
func TestBuildOutputs_AppliesFlushOverrides(t *testing.T) {
	tests := []struct {
		name        string
		bytes       *uint32
		seconds     *uint32
		wantBytes   uint32
		wantSeconds uint32
	}{
		{"omitted settings keep the sink defaults", nil, nil, testDefaultFlushBytes, testDefaultFlushSeconds},
		{"both settings override the defaults", new(uint32(32 << 20)), new(uint32(30)), 32 << 20, 30},
		{"minimum threshold keeps the default interval", new(uint32(1)), nil, 1, testDefaultFlushSeconds},
		{"minimum interval keeps the default threshold", nil, new(uint32(1)), testDefaultFlushBytes, 1},
		{
			"the defaults themselves are allowed",
			new(uint32(testDefaultFlushBytes)), new(uint32(testDefaultFlushSeconds)),
			testDefaultFlushBytes, testDefaultFlushSeconds,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			router, _, err := buildRuntimeEventOutput(t, test.bytes, test.seconds)
			if err != nil {
				t.Fatalf("build outputs: %v", err)
			}

			got := router.OutputSettings().GetRuntimeEvent()
			if !got.GetEnabled() ||
				got.GetFlushThresholdBytes() != test.wantBytes ||
				got.GetFlushIntervalSeconds() != test.wantSeconds {
				t.Fatalf("runtime event: got %+v, want %d bytes, %d seconds", got, test.wantBytes, test.wantSeconds)
			}
		})
	}
}

//nolint:paralleltest // buildRuntimeEventOutput replaces the package-level buildSink.
func TestBuildOutputs_RejectsOutOfRangeFlushOverrides(t *testing.T) {
	tests := []struct {
		name    string
		bytes   *uint32
		seconds *uint32
	}{
		{"agents read a zero threshold as disabled", new(uint32(0)), nil},
		{"threshold above the sink default", new(uint32(testDefaultFlushBytes + 1)), nil},
		{"agents read a zero interval as disabled", nil, new(uint32(0))},
		{"interval above the sink default", nil, new(uint32(testDefaultFlushSeconds + 1))},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, dst, err := buildRuntimeEventOutput(t, test.bytes, test.seconds)
			if !errors.Is(err, errFlushSettingOutOfRange) {
				t.Fatalf("error: got %v, want %v", err, errFlushSettingOutOfRange)
			}

			if got := dst.Closes(); got != 1 {
				t.Fatalf("sink closes: got %d, want 1", got)
			}
		})
	}
}

func buildRuntimeEventOutput(t *testing.T, flushBytes, flushSeconds *uint32) (*OutputRouter, *sinktest.Sink, error) {
	t.Helper()

	dst := sinktest.New("runtime_event")
	dst.SetFlushPolicy(sink.FlushPolicy{
		FlushThresholdBytes:  testDefaultFlushBytes,
		FlushIntervalSeconds: testDefaultFlushSeconds,
	})

	stubBuildSink(t, map[string]sink.Sink{"fake": dst})

	//nolint:exhaustruct,exhaustruct_v5 // stubBuildSink reads only Type.
	router, err := BuildOutputs(t.Context(), testLogger, SinksConfig{"out": {Type: "fake"}}, LogsConfig{
		string(logtype.RuntimeEvent): {Sink: "out", FlushThresholdBytes: flushBytes, FlushIntervalSeconds: flushSeconds},
	})

	return router, dst, err
}

// stubBuildSink makes BuildOutputs use the given sinks, keyed by SinkConfig.Type.
func stubBuildSink(t *testing.T, sinksByType map[string]sink.Sink) {
	t.Helper()

	originalBuilder := buildSink
	buildSink = func(_ context.Context, _ *slog.Logger, sc SinkConfig) (sink.Sink, error) {
		return sinksByType[sc.Type], nil
	}

	t.Cleanup(func() { buildSink = originalBuilder })
}

func TestBuildOutputs_ClosesCreatedSinksOnBuildFailure(t *testing.T) {
	originalBuilder := buildSink
	created := sinktest.New("created")
	calls := 0
	buildSink = func(context.Context, *slog.Logger, SinkConfig) (sink.Sink, error) {
		calls++
		if calls == 1 {
			return created, nil
		}
		return nil, errors.New("boom")
	}
	t.Cleanup(func() { buildSink = originalBuilder })

	_, err := BuildOutputs(
		context.Background(),
		testLogger,
		SinksConfig{
			"first":  {Type: "google_storage", URI: "gs://first"},
			"second": {Type: "google_storage", URI: "gs://second"},
		},
		LogsConfig{
			"detection": {Sink: "first"},
		},
	)
	if err == nil {
		t.Fatal("expected build error")
	}
	if got := created.Closes(); got != 1 {
		t.Fatalf("created sink closes: got %d, want 1", got)
	}
}

func TestOutputRouter_CloseClosesSinksOnce(t *testing.T) {
	dst := sinktest.New("primary")
	router := newOutputRouterForTest(map[logtype.LogType]sink.Sink{
		logtype.Detection: dst,
	})

	if err := router.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if err := router.Close(); err != nil {
		t.Fatalf("second close: %v", err)
	}
	if got := dst.Closes(); got != 1 {
		t.Fatalf("closes: got %d, want 1", got)
	}
}

func TestRetryDelay(t *testing.T) {
	tests := []struct {
		attempt int
		want    time.Duration
	}{
		{attempt: 1, want: outputRetryBaseDelay},
		{attempt: 2, want: outputRetryBaseDelay * 2},
		{attempt: 3, want: outputRetryMaxDelay},
	}
	for _, tt := range tests {
		if got := retryDelay(tt.attempt); got != tt.want {
			t.Fatalf("retryDelay(%d): got %s, want %s", tt.attempt, got, tt.want)
		}
	}
}

func newOutputRouterForTest(perKind map[logtype.LogType]sink.Sink) *OutputRouter {
	sinks := make([]sink.Sink, 0, len(perKind))
	for _, dst := range perKind {
		sinks = append(sinks, dst)
	}
	return &OutputRouter{
		logger:  testLogger,
		perKind: perKind,
		sinks:   sinks,
		sleep:   func(context.Context, time.Duration) error { return nil },
		jitter:  func(d time.Duration) time.Duration { return d },
	}
}

func routerTestBatch(logKind logtype.LogType) sink.IngestLogBatch {
	return sink.IngestLogBatch{
		LogType: logKind,
		Identity: jobcontext.GitHubJobIdentity(
			"github.com",
			"acme/example",
			"123",
			"build",
			"1",
			"runner-1",
		),
		Scope:      sink.ScopeHost,
		FlushAt:    fixtureFlushAtTime,
		ReceivedAt: time.Date(2026, 4, 26, 7, 0, 0, 0, time.UTC),
		Body:       []byte{0x1f, 0x8b},
	}
}
