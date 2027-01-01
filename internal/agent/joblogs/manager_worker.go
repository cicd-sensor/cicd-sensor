package joblogs

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/cicd-sensor/cicd-sensor/internal/agent/managerclient"
	"github.com/cicd-sensor/cicd-sensor/internal/jobcontext"
	managerv1beta1 "github.com/cicd-sensor/cicd-sensor/internal/proto/cicd_sensor/manager/v1beta1"
)

const (
	managerOutputChannelCap             = 10_000
	runtimeEventManagerOutputChannelCap = 65_536

	// A failed automatic send delays the next one by minSendBackoff, doubling
	// per consecutive failure up to maxSendBackoff. Retrying per record would
	// resend the whole buffer while the manager keeps rejecting it.
	minSendBackoff    = time.Second
	maxSendBackoff    = 30 * time.Second
	sendBackoffFactor = 2
)

type managerWorkerConfig struct {
	logger    *slog.Logger
	sendBatch func(context.Context, managerclient.LogBatch) error
	identity  jobcontext.JobIdentity
	scope     managerv1beta1.Scope
	logType   managerv1beta1.LogType
	setting   *managerv1beta1.OutputSetting
	now       func() time.Time
}

type managerWorker struct {
	logger    *slog.Logger
	sendBatch func(context.Context, managerclient.LogBatch) error
	identity  jobcontext.JobIdentity
	scope     managerv1beta1.Scope
	logType   managerv1beta1.LogType
	now       func() time.Time

	// Flush policy, snapshotted once; workers are scope-local and immutable.
	flushThresholdBytes int
	flushInterval       time.Duration

	// Buffer state, owned by the run goroutine.
	records       [][]byte
	bufferedBytes int
	// backoff is the wait between automatic sends while they keep failing; zero
	// once any send succeeds.
	backoff time.Duration
	// timer is armed only while buffered records are waiting. It serves both
	// the flush interval and the retry backoff.
	timer *time.Timer
}

// managerOutputRequest is either a streaming record (ctx and payload) or a
// control request (reply set). A control request without close flushes the
// buffered records and keeps the worker open; a failed send keeps the buffer.
// With close it sends payload as the final record and ends the worker.
type managerOutputRequest struct {
	ctx     context.Context
	payload []byte
	close   bool
	reply   chan error
}

func newManagerWorker(cfg managerWorkerConfig) *managerWorker {
	if cfg.now == nil {
		cfg.now = time.Now
	}

	return &managerWorker{
		logger:              componentLogger(cfg.logger, "manager_output_worker"),
		sendBatch:           cfg.sendBatch,
		identity:            cfg.identity,
		scope:               cfg.scope,
		logType:             cfg.logType,
		now:                 cfg.now,
		flushThresholdBytes: int(cfg.setting.GetFlushThresholdBytes()),
		flushInterval:       time.Duration(cfg.setting.GetFlushIntervalSeconds()) * time.Second,
		records:             nil,
		bufferedBytes:       0,
		backoff:             0,
		timer:               nil,
	}
}

// run consumes streaming records from requests. control carries flush and close
// requests separately, because the worker stops receiving from requests while
// it waits out a backoff with a full buffer.
func (w *managerWorker) run(requests, control <-chan managerOutputRequest, done chan<- struct{}) {
	defer close(done)

	for {
		// A full buffer cannot be sent during a backoff. Leave later records in
		// the bounded requests queue, where Emit drops and counts them.
		streaming := requests
		if w.backoff > 0 && w.full() {
			streaming = nil
		}

		select {
		case req := <-streaming:
			if len(req.payload) == 0 {
				continue
			}

			w.backOffAfter(req.ctx, w.add(req.ctx, req.payload, w.backoff == 0))
		case req := <-control:
			req.reply <- w.handleControl(req, requests)

			if req.close {
				return
			}
		case <-w.timerC():
			w.timer = nil
			ctx := context.Background()
			w.backOffAfter(ctx, w.flush(ctx))
		}

		w.startTimer()
	}
}

// handleControl sends the buffered records without waiting for the backoff. It
// first takes the records already queued: Emit enqueued them before the caller
// got here, and a closing output accepts no more. The first failed send ends
// the request and leaves the rest of the queue unread.
func (w *managerWorker) handleControl(req managerOutputRequest, requests <-chan managerOutputRequest) error {
	for range len(requests) {
		// Without this, each failed Flush would move one more queued record into
		// a buffer that is already full.
		if w.full() {
			err := w.flush(req.ctx)
			if err != nil {
				return err
			}
		}

		queued := <-requests
		if len(queued.payload) == 0 {
			continue
		}

		err := w.add(req.ctx, queued.payload, true)
		if err != nil {
			return err
		}
	}

	if len(req.payload) > 0 {
		err := w.add(req.ctx, req.payload, true)
		if err != nil {
			return err
		}
	}

	return w.flush(req.ctx)
}

// full reports whether the buffer holds a complete batch.
func (w *managerWorker) full() bool {
	return w.flushThresholdBytes > 0 && w.bufferedBytes >= w.flushThresholdBytes
}

// add buffers record and returns the error of the send it triggered. When
// canSend is set, it sends before the record would overflow the batch and again
// once the batch is full. After a failed send, record is still buffered.
func (w *managerWorker) add(ctx context.Context, record []byte, canSend bool) error {
	overflows := w.flushThresholdBytes > 0 && w.bufferedBytes+recordBytes(record) > w.flushThresholdBytes

	var err error
	if canSend && overflows {
		err = w.flush(ctx)
	}

	w.records = append(w.records, record)
	w.bufferedBytes += recordBytes(record)

	// Size threshold keeps manager-bound runtime event batches bounded.
	if canSend && err == nil && w.full() {
		err = w.flush(ctx)
	}

	return err
}

// recordBytes sizes a record for the flush threshold.
// BuildCollectorIngestLogBatch writes each record plus one trailing newline
// into the gzip stream, so thresholds use uncompressed JSONL bytes.
func recordBytes(record []byte) int {
	return len(record) + 1
}

// flush keeps the buffered slice until SendLogBatch accepts the batch so a
// transient manager-side failure does not silently drop runtime event.
func (w *managerWorker) flush(ctx context.Context) error {
	if len(w.records) == 0 {
		return nil
	}

	err := w.sendBatchToManager(ctx, w.records, w.now().UTC())
	if err != nil {
		return err
	}

	w.records = nil
	w.bufferedBytes = 0
	w.backoff = 0
	w.stopTimer()

	return nil
}

// backOffAfter delays the next automatic send if err shows that this one failed.
// A failed Flush does not back off: a process in the job can trigger one and
// cancel it, and must not be able to hold back the job's events that way.
func (w *managerWorker) backOffAfter(ctx context.Context, err error) {
	if err == nil {
		return
	}

	w.backoff = min(max(sendBackoffFactor*w.backoff, minSendBackoff), maxSendBackoff)
	w.stopTimer()

	if w.logger != nil {
		w.logger.ErrorContext(ctx, "agent_ingest_send_failed",
			"log_type", w.logType.String(),
			"scope", w.scope.String(),
			"error", err,
		)
	}
}

// startTimer arms the timer for the next automatic send unless it is running.
func (w *managerWorker) startTimer() {
	delay := cmp.Or(w.backoff, w.flushInterval)
	if w.timer != nil || delay == 0 || len(w.records) == 0 {
		return
	}

	w.timer = time.NewTimer(delay)
}

func (w *managerWorker) stopTimer() {
	if w.timer != nil {
		w.timer.Stop()
		w.timer = nil
	}
}

// timerC returns a nil channel, which blocks forever, while no timer is armed.
func (w *managerWorker) timerC() <-chan time.Time {
	if w.timer == nil {
		return nil
	}

	return w.timer.C
}

func (w *managerWorker) sendBatchToManager(ctx context.Context, records [][]byte, flushAt time.Time) error {
	return w.sendBatch(ctx, managerclient.LogBatch{
		Identity: w.identity,
		Scope:    w.scope,
		Type:     w.logType,
		Records:  records,
		FlushAt:  flushAt,
	})
}

var (
	errManagerOutputClosed      = errors.New("manager output is closed")
	errManagerOutputBacklogFull = errors.New("manager output backlog is full")
)
