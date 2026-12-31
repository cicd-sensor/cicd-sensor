package sink

import (
	"bytes"
	"compress/gzip"
	"context"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"cloud.google.com/go/pubsub/v2/apiv1/pubsubpb" //nolint:depguard // The test runs a fake Pub/Sub server.
	"google.golang.org/grpc"                       //nolint:depguard // The test runs a fake Pub/Sub server.
	"google.golang.org/grpc/codes"                 //nolint:depguard // The test runs a fake Pub/Sub server.
	"google.golang.org/grpc/status"                //nolint:depguard // The test runs a fake Pub/Sub server.

	"github.com/cicd-sensor/cicd-sensor/internal/logtype"
)

func TestPubSubFlushPolicy(t *testing.T) {
	tests := []struct {
		name    string
		logKind logtype.LogType
		want    FlushPolicy
	}{
		{
			name:    "detection is immediate",
			logKind: logtype.Detection,
			want:    FlushPolicy{FlushThresholdBytes: 1, FlushIntervalSeconds: 1},
		},
		{
			name:    "runtime event batches briefly",
			logKind: logtype.RuntimeEvent,
			want:    FlushPolicy{FlushThresholdBytes: 256 * 1024, FlushIntervalSeconds: 5},
		},
		{
			name:    "result is immediate",
			logKind: logtype.Summary,
			want:    FlushPolicy{FlushThresholdBytes: 1, FlushIntervalSeconds: 1},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := (&pubsubSink{}).FlushPolicy(tt.logKind); got != tt.want {
				t.Fatalf("FlushPolicy(%q): got %+v, want %+v", tt.logKind, got, tt.want)
			}
		})
	}
}

// TestPubSubWriteLogsPublishOutcome is the regression guard for issue #250. The
// request context ends as soon as Write's caller responds, before Pub/Sub does.
//
//nolint:paralleltest // The SDK reads the fake server's address from an environment variable.
func TestPubSubWriteLogsPublishOutcome(t *testing.T) {
	tests := []struct {
		name       string
		publishErr error
		wantLog    string
	}{
		{"delivered record logs nothing", nil, ""},
		{"missing topic logs the cause", status.Error(codes.NotFound, "topic not found"), "NotFound"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			logs := publishAfterRequestEnds(t, test.publishErr)

			if test.wantLog == "" {
				select {
				case line := <-logs:
					t.Fatalf("log for a delivered record: %s", line)
				default:
				}

				return
			}

			select {
			case line := <-logs:
				if !strings.Contains(line, "pubsub_publish_failed") || !strings.Contains(line, test.wantLog) {
					t.Fatalf("log: got %s, want pubsub_publish_failed with %s", line, test.wantLog)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("no log for a record that was not delivered")
			}
		})
	}
}

// publishAfterRequestEnds writes one record, ends the request, and only then
// lets the fake server answer the publish with publishErr.
func publishAfterRequestEnds(t *testing.T, publishErr error) logLines {
	t.Helper()

	release := make(chan struct{})

	startFakePublisherServer(t, func() error {
		<-release

		return publishErr
	})

	logs := make(logLines, 1)

	pubsubSink, err := NewPubSub(t.Context(), slog.New(slog.NewTextHandler(logs, nil)), "p", "topic")
	if err != nil {
		t.Fatalf("new pubsub sink: %v", err)
	}

	requestCtx, endRequest := context.WithCancel(t.Context())
	defer endRequest()

	//nolint:exhaustruct,exhaustruct_v5 // The other fields only fill message attributes.
	err = pubsubSink.Write(requestCtx, IngestLogBatch{Body: gzipBytes(t, `{"n":1}`)})
	if err != nil {
		t.Fatalf("write: %v", err)
	}

	endRequest()
	close(release)

	// Close returns after every publish has completed.
	err = pubsubSink.Close()
	if err != nil {
		t.Fatalf("close: %v", err)
	}

	return logs
}

type fakePublisherServer struct {
	pubsubpb.UnimplementedPublisherServer

	publish func() error
}

func (s *fakePublisherServer) Publish(
	_ context.Context, req *pubsubpb.PublishRequest,
) (*pubsubpb.PublishResponse, error) {
	return &pubsubpb.PublishResponse{MessageIds: make([]string, len(req.GetMessages()))}, s.publish()
}

func startFakePublisherServer(t *testing.T, publish func() error) {
	t.Helper()

	var listenConfig net.ListenConfig

	listener, err := listenConfig.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	server := grpc.NewServer()
	t.Cleanup(server.Stop)
	//nolint:exhaustruct,exhaustruct_v5 // The embedded type only fills the methods the sink never calls.
	pubsubpb.RegisterPublisherServer(server, &fakePublisherServer{publish: publish})

	go func() { _ = server.Serve(listener) }()

	t.Setenv("PUBSUB_EMULATOR_HOST", listener.Addr().String())
}

// logLines receives one formatted log record per Write.
type logLines chan string

func (l logLines) Write(p []byte) (int, error) {
	l <- string(p)

	return len(p), nil
}

func gzipBytes(t *testing.T, content string) []byte {
	t.Helper()

	var body bytes.Buffer

	writer := gzip.NewWriter(&body)

	_, err := writer.Write([]byte(content))
	if err != nil {
		t.Fatalf("gzip content: %v", err)
	}

	err = writer.Close()
	if err != nil {
		t.Fatalf("close gzip: %v", err)
	}

	return body.Bytes()
}
