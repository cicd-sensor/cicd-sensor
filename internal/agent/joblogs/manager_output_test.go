package joblogs

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cicd-sensor/cicd-sensor/internal/agent/managerclient"
	"github.com/cicd-sensor/cicd-sensor/internal/jobcontext"
	managerv1beta1 "github.com/cicd-sensor/cicd-sensor/internal/proto/cicd_sensor/manager/v1beta1"
)

type recordingLogBatchSender struct {
	mu      sync.Mutex
	batches []managerclient.LogBatch
	err     error
}

func (s *recordingLogBatchSender) sendBatch(_ context.Context, batch managerclient.LogBatch) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return s.err
	}
	s.batches = append(s.batches, batch)
	return nil
}

func (s *recordingLogBatchSender) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.batches)
}

func (s *recordingLogBatchSender) setErr(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.err = err
}

func TestNewManagerOutputNilSenderReturnsNil(t *testing.T) {
	t.Parallel()

	if got := testManagerOutput(nil, &managerv1beta1.OutputSetting{}); got != nil {
		t.Fatalf("new manager output with nil sender: got %#v, want nil", got)
	}
}

func TestManagerOutput_EmptyPayloadIsIgnored(t *testing.T) {
	poster := &recordingLogBatchSender{}
	out := testManagerOutput(poster.sendBatch, &managerv1beta1.OutputSetting{FlushThresholdBytes: 1})

	if err := out.Emit(context.Background(), nil); err != nil {
		t.Fatalf("emit nil payload: %v", err)
	}
	if err := out.Emit(context.Background(), []byte{}); err != nil {
		t.Fatalf("emit empty payload: %v", err)
	}
	if err := out.Close(context.Background()); err != nil {
		t.Fatalf("close: %v", err)
	}
	if got := poster.count(); got != 0 {
		t.Fatalf("sent batches: got %d, want 0", got)
	}
}

func TestManagerOutput_FlushesOnFlushThresholdBytes(t *testing.T) {
	poster := &recordingLogBatchSender{}
	out := testManagerOutput(poster.sendBatch, &managerv1beta1.OutputSetting{FlushThresholdBytes: 4})

	if err := out.Emit(context.Background(), []byte(`a`)); err != nil {
		t.Fatalf("emit first: %v", err)
	}
	if poster.count() != 0 {
		t.Fatalf("batches before threshold: got %d, want 0", poster.count())
	}
	if err := out.Emit(context.Background(), []byte(`b`)); err != nil {
		t.Fatalf("emit second: %v", err)
	}
	if err := out.Close(context.Background()); err != nil {
		t.Fatalf("close: %v", err)
	}
	if poster.count() != 1 {
		t.Fatalf("batches after threshold: got %d, want 1", poster.count())
	}
}

func TestManagerOutput_FlushesBeforeFlushThresholdBytesWouldBeExceeded(t *testing.T) {
	poster := &recordingLogBatchSender{}
	out := testManagerOutput(poster.sendBatch, &managerv1beta1.OutputSetting{FlushThresholdBytes: 16})

	if err := out.Emit(context.Background(), []byte(`{"n":1}`)); err != nil {
		t.Fatalf("emit first: %v", err)
	}
	if poster.count() != 0 {
		t.Fatalf("batches before byte threshold: got %d, want 0", poster.count())
	}
	if err := out.Emit(context.Background(), []byte(`{"n":2}`)); err != nil {
		t.Fatalf("emit second: %v", err)
	}
	if err := out.Emit(context.Background(), []byte(`{"n":3}`)); err != nil {
		t.Fatalf("emit third: %v", err)
	}
	if err := out.Close(context.Background()); err != nil {
		t.Fatalf("close: %v", err)
	}
	if got := poster.count(); got != 2 {
		t.Fatalf("batches after byte threshold and close: got %d, want 2", got)
	}
	if got := len(poster.batches[0].Records); got != 2 {
		t.Fatalf("first batch records: got %d, want 2", got)
	}
	if got := len(poster.batches[1].Records); got != 1 {
		t.Fatalf("second batch records: got %d, want 1", got)
	}
}

func TestManagerOutput_CloseFlushesPendingRecords(t *testing.T) {
	poster := &recordingLogBatchSender{}
	out := testManagerOutput(poster.sendBatch, &managerv1beta1.OutputSetting{})

	if err := out.Emit(context.Background(), []byte(`{"n":1}`)); err != nil {
		t.Fatalf("emit: %v", err)
	}
	if err := out.Close(context.Background()); err != nil {
		t.Fatalf("close: %v", err)
	}
	if poster.count() != 1 {
		t.Fatalf("batches after close: got %d, want 1", poster.count())
	}
}

func TestManagerOutput_CloseReturnsFlushErrorAndStaysClosed(t *testing.T) {
	poster := &recordingLogBatchSender{err: errors.New("manager unavailable")}
	out := testManagerOutput(poster.sendBatch, &managerv1beta1.OutputSetting{})

	if err := out.Emit(context.Background(), []byte(`{"n":1}`)); err != nil {
		t.Fatalf("emit: %v", err)
	}
	if err := out.Close(context.Background()); err == nil {
		t.Fatal("close: got nil, want send error")
	}
	if err := out.Emit(context.Background(), []byte(`{"n":2}`)); err != errManagerOutputClosed {
		t.Fatalf("emit after failed close: got %v, want %v", err, errManagerOutputClosed)
	}
	if got := poster.count(); got != 0 {
		t.Fatalf("sent successful batches: got %d, want 0", got)
	}
}

func TestManagerOutput_TimerFlushesPendingRecords(t *testing.T) {
	poster := &recordingLogBatchSender{}
	out := testManagerOutput(poster.sendBatch, &managerv1beta1.OutputSetting{FlushIntervalSeconds: 1})

	if err := out.Emit(context.Background(), []byte(`{"n":1}`)); err != nil {
		t.Fatalf("emit: %v", err)
	}
	waitForBatchCount(t, poster, 1)
	if err := out.Close(context.Background()); err != nil {
		t.Fatalf("close: %v", err)
	}
}

func TestManagerOutput_EmitAndCloseFlushesFinalRecord(t *testing.T) {
	poster := &recordingLogBatchSender{}
	out := testManagerOutput(poster.sendBatch, &managerv1beta1.OutputSetting{})

	if err := out.EmitAndClose(context.Background(), []byte(`{"final":true}`)); err != nil {
		t.Fatalf("emit and close: %v", err)
	}
	if poster.count() != 1 {
		t.Fatalf("batches after emit and close: got %d, want 1", poster.count())
	}
	if err := out.Emit(context.Background(), []byte(`{"late":true}`)); err != errManagerOutputClosed {
		t.Fatalf("emit after close: got %v, want %v", err, errManagerOutputClosed)
	}
}

func TestManagerOutput_FlushSendsBufferedRecordsAndKeepsWorkerOpen(t *testing.T) {
	poster := &recordingLogBatchSender{}
	out := testManagerOutput(poster.sendBatch, &managerv1beta1.OutputSetting{})

	if err := out.Emit(context.Background(), []byte(`{"n":1}`)); err != nil {
		t.Fatalf("emit before flush: %v", err)
	}
	if err := out.Flush(context.Background()); err != nil {
		t.Fatalf("flush: %v", err)
	}
	if got := poster.count(); got != 1 {
		t.Fatalf("batches after flush: got %d, want 1", got)
	}
	if err := out.Emit(context.Background(), []byte(`{"n":2}`)); err != nil {
		t.Fatalf("emit after flush: %v", err)
	}
	if err := out.Close(context.Background()); err != nil {
		t.Fatalf("close: %v", err)
	}
	if got := poster.count(); got != 2 {
		t.Fatalf("batches after close: got %d, want 2", got)
	}
}

func TestManagerOutput_FlushWithEmptyBufferSendsNothing(t *testing.T) {
	poster := &recordingLogBatchSender{}
	out := testManagerOutput(poster.sendBatch, &managerv1beta1.OutputSetting{})

	if err := out.Flush(context.Background()); err != nil {
		t.Fatalf("flush empty buffer: %v", err)
	}
	if err := out.Close(context.Background()); err != nil {
		t.Fatalf("close: %v", err)
	}
	if got := poster.count(); got != 0 {
		t.Fatalf("batches: got %d, want 0", got)
	}
}

func TestManagerOutput_FlushAfterCloseReturnsNil(t *testing.T) {
	poster := &recordingLogBatchSender{}
	out := testManagerOutput(poster.sendBatch, &managerv1beta1.OutputSetting{})

	if err := out.Close(context.Background()); err != nil {
		t.Fatalf("close: %v", err)
	}
	if err := out.Flush(context.Background()); err != nil {
		t.Fatalf("flush after close: got %v, want nil", err)
	}
}

func TestManagerOutput_FlushErrorRetainsRecordsForClose(t *testing.T) {
	poster := &recordingLogBatchSender{err: errors.New("manager unavailable")}
	out := testManagerOutput(poster.sendBatch, &managerv1beta1.OutputSetting{})

	if err := out.Emit(context.Background(), []byte(`{"n":1}`)); err != nil {
		t.Fatalf("emit: %v", err)
	}
	if err := out.Flush(context.Background()); err == nil {
		t.Fatal("flush: got nil, want send error")
	}
	poster.setErr(nil)
	if err := out.Close(context.Background()); err != nil {
		t.Fatalf("close after failed flush: %v", err)
	}
	if got := poster.count(); got != 1 {
		t.Fatalf("batches after close: got %d, want 1", got)
	}
	if got := len(poster.batches[0].Records); got != 1 {
		t.Fatalf("retained records in close batch: got %d, want 1", got)
	}
}

func TestManagerOutput_CloseIsIdempotent(t *testing.T) {
	poster := &recordingLogBatchSender{}
	out := testManagerOutput(poster.sendBatch, &managerv1beta1.OutputSetting{})

	if err := out.Close(context.Background()); err != nil {
		t.Fatalf("first close: %v", err)
	}
	if err := out.Close(context.Background()); err != nil {
		t.Fatalf("second close: %v", err)
	}
}

func TestManagerOutput_SendsSequentially(t *testing.T) {
	poster := &blockingLogBatchSender{
		entered: make(chan struct{}, 2),
		release: make(chan struct{}),
	}
	out := testManagerOutput(poster.sendBatch, &managerv1beta1.OutputSetting{FlushThresholdBytes: 1})

	if err := out.Emit(context.Background(), []byte(`{"n":1}`)); err != nil {
		t.Fatalf("emit first: %v", err)
	}
	select {
	case <-poster.entered:
	case <-time.After(time.Second):
		t.Fatal("first send did not start")
	}
	if err := out.Emit(context.Background(), []byte(`{"n":2}`)); err != nil {
		t.Fatalf("emit second: %v", err)
	}
	select {
	case <-poster.entered:
		t.Fatal("second send started before first send completed")
	case <-time.After(20 * time.Millisecond):
	}

	close(poster.release)
	if err := out.Close(context.Background()); err != nil {
		t.Fatalf("close: %v", err)
	}
	if got := poster.count(); got != 2 {
		t.Fatalf("send count: got %d, want 2", got)
	}
}

func TestManagerOutput_StreamEmitReturnsBacklogFull(t *testing.T) {
	poster := &blockingLogBatchSender{
		entered: make(chan struct{}, 2),
		release: make(chan struct{}),
	}
	out := &managerOutput{
		requests: make(chan managerOutputRequest, 1),
		control:  make(chan managerOutputRequest, 1),
		done:     make(chan struct{}),
	}
	go newManagerWorker(managerWorkerConfig{
		logger:    testLogger,
		sendBatch: poster.sendBatch,
		identity:  jobcontext.GitHubJobIdentity("github.com", "acme/example", "123", "build", "1", "runner-1"),
		scope:     managerv1beta1.Scope_SCOPE_HOST,
		logType:   managerv1beta1.LogType_LOG_TYPE_DETECTION,
		setting:   &managerv1beta1.OutputSetting{FlushThresholdBytes: 1},
	}).run(out.requests, out.control, out.done)

	if err := out.Emit(context.Background(), []byte(`{"n":1}`)); err != nil {
		t.Fatalf("emit first: %v", err)
	}
	select {
	case <-poster.entered:
	case <-time.After(time.Second):
		t.Fatal("first send did not start")
	}
	if err := out.Emit(context.Background(), []byte(`{"n":2}`)); err != nil {
		t.Fatalf("emit second: %v", err)
	}
	if err := out.Emit(context.Background(), []byte(`{"n":3}`)); err != errManagerOutputBacklogFull {
		t.Fatalf("emit third: got %v, want %v", err, errManagerOutputBacklogFull)
	}
	if got := out.droppedCount(); got != 1 {
		t.Fatalf("dropped records: got %d, want 1", got)
	}

	close(poster.release)
	if err := out.Close(context.Background()); err != nil {
		t.Fatalf("close: %v", err)
	}
}

func testManagerOutput(sendBatch func(context.Context, managerclient.LogBatch) error, setting *managerv1beta1.OutputSetting) *managerOutput {
	return newManagerOutput(
		testLogger,
		sendBatch,
		jobcontext.GitHubJobIdentity("github.com", "acme/example", "123", "build", "1", "runner-1"),
		jobcontext.ScopeTypeHost,
		managerv1beta1.LogType_LOG_TYPE_DETECTION,
		setting,
		managerOutputChannelCap,
	)
}

func waitForBatchCount(t *testing.T, poster *recordingLogBatchSender, want int) {
	t.Helper()
	deadline := time.After(2 * time.Second)
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		if got := poster.count(); got == want {
			return
		}
		select {
		case <-deadline:
			t.Fatalf("batch count: got %d, want %d", poster.count(), want)
		case <-tick.C:
		}
	}
}

type blockingLogBatchSender struct {
	mu      sync.Mutex
	counted int
	entered chan struct{}
	release chan struct{}
}

func (s *blockingLogBatchSender) sendBatch(ctx context.Context, _ managerclient.LogBatch) error {
	s.mu.Lock()
	s.counted++
	s.mu.Unlock()
	s.entered <- struct{}{}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-s.release:
		return nil
	}
}

func (s *blockingLogBatchSender) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.counted
}

// scriptedLogBatchSender records every send attempt, failed or not, with its
// offset from construction so tests can assert the retry schedule.
type scriptedLogBatchSender struct {
	mu        sync.Mutex
	start     time.Time
	err       error
	attempts  []time.Duration
	sizes     []int
	delivered []string
}

var errTestSendFailed = errors.New("manager unavailable")

func newScriptedLogBatchSender(err error) *scriptedLogBatchSender {
	s := new(scriptedLogBatchSender)
	s.start = time.Now()
	s.err = err

	return s
}

func (s *scriptedLogBatchSender) sendBatch(_ context.Context, batch managerclient.LogBatch) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.attempts = append(s.attempts, time.Since(s.start))

	s.sizes = append(s.sizes, len(batch.Records))
	if s.err != nil {
		return s.err
	}

	for _, record := range batch.Records {
		s.delivered = append(s.delivered, string(record))
	}

	return nil
}

func (s *scriptedLogBatchSender) setErr(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.err = err
}

func (s *scriptedLogBatchSender) attemptTimes() []time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()

	return slices.Clone(s.attempts)
}

func (s *scriptedLogBatchSender) batchSizes() []int {
	s.mu.Lock()
	defer s.mu.Unlock()

	return slices.Clone(s.sizes)
}

func (s *scriptedLogBatchSender) deliveredRecords() []string {
	s.mu.Lock()
	defer s.mu.Unlock()

	return slices.Clone(s.delivered)
}

// testRecord returns a 3-byte record, so it counts as 4 bytes toward the
// flush threshold: a threshold of 8 holds two records.
func testRecord(n int) []byte {
	return fmt.Appendf(nil, "r%02d", n)
}

// testRecordNames returns the names of records 0 through n-1.
func testRecordNames(n int) []string {
	names := make([]string, 0, n)

	for i := range n {
		names = append(names, string(testRecord(i)))
	}

	return names
}

func testOutputSetting(flushThresholdBytes, flushIntervalSeconds uint32) *managerv1beta1.OutputSetting {
	return &managerv1beta1.OutputSetting{
		Enabled:              true,
		FlushThresholdBytes:  flushThresholdBytes,
		FlushIntervalSeconds: flushIntervalSeconds,
	}
}

func emitTestRecords(t *testing.T, out *managerOutput, from, to int) {
	t.Helper()

	for n := from; n < to; n++ {
		err := out.Emit(t.Context(), testRecord(n))
		if err != nil {
			t.Fatalf("emit %d: %v", n, err)
		}
	}
}

func wantDurations(t *testing.T, name string, got []time.Duration, want ...time.Duration) {
	t.Helper()

	if !slices.Equal(got, want) {
		t.Fatalf("%s: got %v, want %v", name, got, want)
	}
}

func TestManagerOutput_FailedSendsRetryOnBackoffSchedule(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		sender := newScriptedLogBatchSender(errTestSendFailed)
		out := startTestManagerOutput(sender.sendBatch, testOutputSetting(8, 0), 4)

		emitTestRecords(t, out, 0, 2)
		synctest.Wait()
		// The buffer is full and the sink keeps failing: later records must not
		// trigger sends. Four fit in the queue; the rest are dropped.
		var dropped int

		for n := 2; n < 100; n++ {
			err := out.Emit(t.Context(), testRecord(n))
			if errors.Is(err, errManagerOutputBacklogFull) {
				dropped++
			}
		}

		synctest.Wait()
		time.Sleep(91 * time.Second)
		synctest.Wait()

		wantDurations(t, "attempt offsets", sender.attemptTimes(),
			0, 1*time.Second, 3*time.Second, 7*time.Second, 15*time.Second,
			31*time.Second, 61*time.Second, 91*time.Second)

		for i, size := range sender.batchSizes() {
			if size != 2 {
				t.Fatalf("attempt %d batch records: got %d, want 2 (buffer must stay at the threshold)", i, size)
			}
		}

		if dropped != 94 {
			t.Fatalf("backlog-full emits: got %d, want 94", dropped)
		}

		if got := out.droppedCount(); got != 94 {
			t.Fatalf("droppedCount: got %d, want 94", got)
		}

		sender.setErr(nil)

		err := out.Close(t.Context())
		if err != nil {
			t.Fatalf("close: %v", err)
		}
	})
}

func TestManagerOutput_BackoffResetsAfterSuccessfulSend(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		sender := newScriptedLogBatchSender(errTestSendFailed)
		out := startTestManagerOutput(sender.sendBatch, testOutputSetting(8, 0), 4)

		emitTestRecords(t, out, 0, 2)
		synctest.Wait()
		time.Sleep(1 * time.Second) // second failure at 1s, next retry at 3s
		synctest.Wait()
		sender.setErr(nil)
		time.Sleep(2 * time.Second) // success at 3s
		synctest.Wait()

		sender.setErr(errTestSendFailed)
		emitTestRecords(t, out, 2, 4)
		synctest.Wait()
		time.Sleep(1 * time.Second) // a reset backoff retries after 1s, not 4s
		synctest.Wait()

		wantDurations(t, "attempt offsets", sender.attemptTimes(),
			0, 1*time.Second, 3*time.Second, 3*time.Second, 4*time.Second)

		sender.setErr(nil)

		err := out.Close(t.Context())
		if err != nil {
			t.Fatalf("close: %v", err)
		}
	})
}

func TestManagerOutput_RecoveryDeliversAcceptedRecordsOnceInOrder(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		sender := newScriptedLogBatchSender(errTestSendFailed)
		out := startTestManagerOutput(sender.sendBatch, testOutputSetting(8, 0), 4)

		emitTestRecords(t, out, 0, 2)
		synctest.Wait()

		var accepted []string

		for n := 2; n < 20; n++ {
			if out.Emit(t.Context(), testRecord(n)) == nil {
				accepted = append(accepted, string(testRecord(n)))
			}
		}

		synctest.Wait()
		sender.setErr(nil)
		time.Sleep(1 * time.Second)
		synctest.Wait()

		err := out.Close(t.Context())
		if err != nil {
			t.Fatalf("close: %v", err)
		}

		want := append(testRecordNames(2), accepted...)
		if got := sender.deliveredRecords(); !slices.Equal(got, want) {
			t.Fatalf("delivered records: got %v, want %v", got, want)
		}

		if got := len(accepted); got != 4 {
			t.Fatalf("accepted records: got %d, want 4", got)
		}

		if got := out.droppedCount(); got != 14 {
			t.Fatalf("droppedCount: got %d, want 14", got)
		}
	})
}

func TestManagerOutput_FlushDuringBackoffSendsAtOnceWithQueuedRecords(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		sender := newScriptedLogBatchSender(errTestSendFailed)
		out := startTestManagerOutput(sender.sendBatch, testOutputSetting(8, 0), 4)

		emitTestRecords(t, out, 0, 2)
		synctest.Wait()
		emitTestRecords(t, out, 2, 4)
		synctest.Wait()
		sender.setErr(nil)

		err := out.Flush(t.Context())
		if err != nil {
			t.Fatalf("flush: %v", err)
		}

		if got, want := sender.deliveredRecords(), testRecordNames(4); !slices.Equal(got, want) {
			t.Fatalf("delivered records: got %v, want %v", got, want)
		}

		wantDurations(t, "attempt offsets", sender.attemptTimes(), 0, 0, 0)

		err = out.Close(t.Context())
		if err != nil {
			t.Fatalf("close: %v", err)
		}
	})
}

func TestManagerOutput_FlushFailureStopsAtFirstSendAndKeepsRecords(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		sender := newScriptedLogBatchSender(errTestSendFailed)
		out := startTestManagerOutput(sender.sendBatch, testOutputSetting(8, 0), 8)

		emitTestRecords(t, out, 0, 2)
		synctest.Wait()
		emitTestRecords(t, out, 2, 6)
		synctest.Wait()

		err := out.Flush(t.Context())
		if !errors.Is(err, errTestSendFailed) {
			t.Fatalf("flush: got %v, want %v", err, errTestSendFailed)
		}
		// One attempt from the original failure, one from the flush; the four
		// queued records must not each cost another attempt.
		wantDurations(t, "attempt offsets", sender.attemptTimes(), 0, 0)

		sender.setErr(nil)

		err = out.Close(t.Context())
		if err != nil {
			t.Fatalf("close after failed flush: %v", err)
		}

		if got, want := sender.deliveredRecords(), testRecordNames(6); !slices.Equal(got, want) {
			t.Fatalf("delivered records: got %v, want %v", got, want)
		}
	})
}

func TestManagerOutput_EmitAndCloseDuringBackoffSendsAtOnceWithQueuedRecords(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		sender := newScriptedLogBatchSender(errTestSendFailed)
		out := startTestManagerOutput(sender.sendBatch, testOutputSetting(8, 0), 4)

		emitTestRecords(t, out, 0, 2)
		synctest.Wait()
		emitTestRecords(t, out, 2, 4)
		synctest.Wait()
		sender.setErr(nil)

		err := out.EmitAndClose(t.Context(), testRecord(4))
		if err != nil {
			t.Fatalf("emit and close: %v", err)
		}

		if got, want := sender.deliveredRecords(), testRecordNames(5); !slices.Equal(got, want) {
			t.Fatalf("delivered records: got %v, want %v", got, want)
		}

		wantDurations(t, "attempt offsets", sender.attemptTimes(), 0, 0, 0, 0)
	})
}

func TestManagerOutput_CloseWithFailingSinkMakesOneAttempt(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		sender := newScriptedLogBatchSender(errTestSendFailed)
		out := startTestManagerOutput(sender.sendBatch, testOutputSetting(8, 0), 8)

		emitTestRecords(t, out, 0, 2)
		synctest.Wait()
		emitTestRecords(t, out, 2, 6)
		synctest.Wait()

		err := out.Close(t.Context())
		if !errors.Is(err, errTestSendFailed) {
			t.Fatalf("close: got %v, want %v", err, errTestSendFailed)
		}

		wantDurations(t, "attempt offsets", sender.attemptTimes(), 0, 0)

		err = out.Emit(t.Context(), testRecord(6))
		if !errors.Is(err, errManagerOutputClosed) {
			t.Fatalf("emit after failed close: got %v, want %v", err, errManagerOutputClosed)
		}

		time.Sleep(time.Minute)
		synctest.Wait()
		wantDurations(t, "attempt offsets after close", sender.attemptTimes(), 0, 0)
	})
}

func TestManagerOutput_IntervalFlushFailureRetriesOnBackoff(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		sender := newScriptedLogBatchSender(errTestSendFailed)
		out := startTestManagerOutput(sender.sendBatch, testOutputSetting(0, 5), 4)

		emitTestRecords(t, out, 0, 1)
		synctest.Wait()
		time.Sleep(7 * time.Second) // attempts at 5s and 6s fail; the 2s backoff retries at 8s
		synctest.Wait()
		sender.setErr(nil)
		time.Sleep(time.Minute)
		synctest.Wait()

		wantDurations(t, "attempt offsets", sender.attemptTimes(), 5*time.Second, 6*time.Second, 8*time.Second)

		if got, want := sender.deliveredRecords(), testRecordNames(1); !slices.Equal(got, want) {
			t.Fatalf("delivered records: got %v, want %v", got, want)
		}

		err := out.Close(t.Context())
		if err != nil {
			t.Fatalf("close: %v", err)
		}
	})
}

func TestManagerOutput_BuffersBelowThresholdWhileBackingOff(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		sender := newScriptedLogBatchSender(errTestSendFailed)
		out := startTestManagerOutput(sender.sendBatch, testOutputSetting(20, 5), 4)

		emitTestRecords(t, out, 0, 1)
		synctest.Wait()
		time.Sleep(5 * time.Second) // interval send fails; next retry at 6s
		synctest.Wait()
		emitTestRecords(t, out, 1, 3) // below the threshold: buffered, not sent
		synctest.Wait()
		wantDurations(t, "attempt offsets before retry", sender.attemptTimes(), 5*time.Second)

		sender.setErr(nil)
		time.Sleep(1 * time.Second)
		synctest.Wait()
		wantDurations(t, "attempt offsets", sender.attemptTimes(), 5*time.Second, 6*time.Second)

		if got, want := sender.deliveredRecords(), testRecordNames(3); !slices.Equal(got, want) {
			t.Fatalf("delivered records: got %v, want %v", got, want)
		}

		err := out.Close(t.Context())
		if err != nil {
			t.Fatalf("close: %v", err)
		}
	})
}

func TestManagerOutput_RepeatedFailedFlushesDoNotGrowBuffer(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		sender := newScriptedLogBatchSender(errTestSendFailed)
		out := startTestManagerOutput(sender.sendBatch, testOutputSetting(8, 0), 4)

		emitTestRecords(t, out, 0, 2)
		synctest.Wait()
		emitTestRecords(t, out, 2, 6)

		for range 5 {
			err := out.Flush(t.Context())
			if !errors.Is(err, errTestSendFailed) {
				t.Fatalf("flush: got %v, want %v", err, errTestSendFailed)
			}
		}

		if got, want := sender.batchSizes(), []int{2, 2, 2, 2, 2, 2}; !slices.Equal(got, want) {
			t.Fatalf("batch records per attempt: got %v, want %v", got, want)
		}

		sender.setErr(nil)

		err := out.Close(t.Context())
		if err != nil {
			t.Fatalf("close: %v", err)
		}

		if got, want := sender.deliveredRecords(), testRecordNames(6); !slices.Equal(got, want) {
			t.Fatalf("delivered records: got %v, want %v", got, want)
		}
	})
}

// A process in the job can trigger Flush and cancel it, so a failed Flush must
// not hold back the automatic sends.
func TestManagerOutput_FailedFlushDoesNotDelaySizeTriggeredSend(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		sender := newScriptedLogBatchSender(errTestSendFailed)
		out := startTestManagerOutput(sender.sendBatch, testOutputSetting(8, 0), 4)

		emitTestRecords(t, out, 0, 1)

		err := out.Flush(t.Context())
		if !errors.Is(err, errTestSendFailed) {
			t.Fatalf("flush: got %v, want %v", err, errTestSendFailed)
		}

		sender.setErr(nil)
		emitTestRecords(t, out, 1, 2) // fills the batch
		synctest.Wait()

		wantDurations(t, "attempt offsets", sender.attemptTimes(), 0, 0)

		if got, want := sender.deliveredRecords(), testRecordNames(2); !slices.Equal(got, want) {
			t.Fatalf("delivered records: got %v, want %v", got, want)
		}

		err = out.Close(t.Context())
		if err != nil {
			t.Fatalf("close: %v", err)
		}
	})
}

func TestManagerOutput_FailedFlushesDoNotPostponeScheduledRetry(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		sender := newScriptedLogBatchSender(errTestSendFailed)
		out := startTestManagerOutput(sender.sendBatch, testOutputSetting(8, 0), 4)

		emitTestRecords(t, out, 0, 2)
		synctest.Wait()
		time.Sleep(500 * time.Millisecond)

		err := out.Flush(t.Context())
		if !errors.Is(err, errTestSendFailed) {
			t.Fatalf("flush: got %v, want %v", err, errTestSendFailed)
		}

		time.Sleep(3 * time.Second)
		synctest.Wait()

		wantDurations(t, "attempt offsets", sender.attemptTimes(),
			0, 500*time.Millisecond, 1*time.Second, 3*time.Second)

		sender.setErr(nil)

		err = out.Close(t.Context())
		if err != nil {
			t.Fatalf("close: %v", err)
		}
	})
}

// A process in the job can request a Flush and then drop the request.
func TestManagerOutput_CanceledFlushesDoNotDelayIntervalSend(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		const sendTime = 100 * time.Millisecond

		sender := newScriptedLogBatchSender(nil)
		sendBatch := func(ctx context.Context, batch managerclient.LogBatch) error {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(sendTime):
				return sender.sendBatch(ctx, batch)
			}
		}
		out := startTestManagerOutput(sendBatch, testOutputSetting(20, 5), 4)

		emitTestRecords(t, out, 0, 1)

		for range 8 {
			time.Sleep(500 * time.Millisecond)

			ctx, cancel := context.WithTimeout(t.Context(), sendTime/2)
			err := out.Flush(ctx)

			cancel()

			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("flush: got %v, want %v", err, context.DeadlineExceeded)
			}
		}

		time.Sleep(10 * time.Second)
		synctest.Wait()

		wantDurations(t, "delivery offsets", sender.attemptTimes(), 5*time.Second+sendTime)

		err := out.Close(t.Context())
		if err != nil {
			t.Fatalf("close: %v", err)
		}
	})
}

func TestManagerOutput_ConcurrentFlushesDeliverEachRecordOnceInOrder(t *testing.T) {
	t.Parallel()

	sender := newScriptedLogBatchSender(nil)
	out := startTestManagerOutput(sender.sendBatch, testOutputSetting(8, 0), 100)

	var flushers sync.WaitGroup
	for range 4 {
		flushers.Go(func() {
			for range 25 {
				err := out.Flush(t.Context())
				if err != nil {
					t.Errorf("flush: %v", err)
				}
			}
		})
	}

	emitTestRecords(t, out, 0, 100)

	err := out.Close(t.Context())
	if err != nil {
		t.Fatalf("close: %v", err)
	}

	flushers.Wait()

	if got, want := sender.deliveredRecords(), testRecordNames(100); !slices.Equal(got, want) {
		t.Fatalf("delivered records: got %v, want %v", got, want)
	}
}

// startTestManagerOutput starts a manager output whose record queue holds
// queueCap records.
func startTestManagerOutput(
	sendBatch func(context.Context, managerclient.LogBatch) error,
	setting *managerv1beta1.OutputSetting,
	queueCap int,
) *managerOutput {
	out := new(managerOutput)
	out.requests = make(chan managerOutputRequest, queueCap)
	out.control = make(chan managerOutputRequest, 1)
	out.done = make(chan struct{})

	worker := newManagerWorker(managerWorkerConfig{
		logger:    testLogger,
		sendBatch: sendBatch,
		identity:  jobcontext.GitHubJobIdentity("github.com", "acme/example", "123", "build", "1", "runner-1"),
		scope:     managerv1beta1.Scope_SCOPE_HOST,
		logType:   managerv1beta1.LogType_LOG_TYPE_RUNTIME_EVENT,
		setting:   setting,
		now:       time.Now,
	})
	go worker.run(out.requests, out.control, out.done)

	return out
}
