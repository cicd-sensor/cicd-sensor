//go:build linux && bpf_integration

package kernelio //nolint:testpackage // Needs the unexported drop counter.

import (
	"bytes"
	"context"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
	"unsafe"

	bpfprog "github.com/cicd-sensor/cicd-sensor/internal/agent/bpf/generated" //nolint:depguard // Sample layouts.
	"golang.org/x/sys/unix"                                                   //nolint:depguard // stat and affinity.
)

// TestLinuxFileOpenBurstKeepsLifecycleSamples is the regression test for issue
// #255. Nothing reads the ring buffer until the end, so it is as full as file
// opens can make it when the processes and the cgroup are created.
//
//nolint:paralleltest // Other tests in this cgroup would add samples.
func TestLinuxFileOpenBurstKeepsLifecycleSamples(t *testing.T) {
	kernelIO, ownCgroup := newKernelIOTrackingOwnCgroup(t)
	fillRingbufWithFileOpens(t, kernelIO)

	filesBefore := countHTTPDiscoveryCacheEntries(t, kernelIO)
	pids := runShortProcesses(t, 20)

	// BPF removes the entry again when it cannot send the attach candidate.
	if countHTTPDiscoveryCacheEntries(t, kernelIO) == filesBefore {
		t.Error("HTTP uprobe attach candidate for the processes' executable was lost")
	}

	cgroupID := createAndRemoveCgroup(t, ownCgroup)

	samples := readSamples(t, kernelIO, func(raw KernelSample) (bool, bool) {
		kind := binary.LittleEndian.Uint32(raw)

		return kind != SampleKindFileOpen, kind == SampleKindCgroupRmdir
	})
	forks := samplesOfKind[bpfprog.BPFProgramForkSample](t, samples, SampleKindFork)
	execs := samplesOfKind[bpfprog.BPFProgramExecSample](t, samples, SampleKindExec)
	mkdirs := samplesOfKind[bpfprog.BPFProgramCgroupMkdirSample](t, samples, SampleKindCgroupMkdir)
	rmdirs := samplesOfKind[bpfprog.BPFProgramCgroupRmdirSample](t, samples, SampleKindCgroupRmdir)

	for _, pid := range pids {
		forked := slices.ContainsFunc(forks, func(s bpfprog.BPFProgramForkSample) bool { return int(s.ChildTgid) == pid })
		execed := slices.ContainsFunc(execs, func(s bpfprog.BPFProgramExecSample) bool { return int(s.Tgid) == pid })

		if !forked || !execed {
			t.Errorf("process %d: fork sample %t, exec sample %t, want both", pid, forked, execed)
		}
	}

	if !slices.ContainsFunc(mkdirs, func(s bpfprog.BPFProgramCgroupMkdirSample) bool { return s.CgroupId == cgroupID }) {
		t.Error("cgroup mkdir sample was lost")
	}

	if !slices.ContainsFunc(rmdirs, func(s bpfprog.BPFProgramCgroupRmdirSample) bool { return s.CgroupId == cgroupID }) {
		t.Error("cgroup rmdir sample was lost")
	}
}

// TestLinuxFileOpenSampleEndsAfterPath checks that a file_open sample takes only
// the space its path needs and carries nothing of the longer path before it.
//
//nolint:paralleltest // Runs on one CPU so that both opens share the scratch map entry.
func TestLinuxFileOpenSampleEndsAfterPath(t *testing.T) {
	kernelIO, _ := newKernelIOTrackingOwnCgroup(t)
	pinToOneCPU(t)

	dir := t.TempDir()
	longPath := filepath.Join(dir, strings.Repeat("l", 200))
	shortPath := filepath.Join(dir, "s")

	for _, path := range []string{longPath, shortPath} {
		err := os.WriteFile(path, nil, 0o600)
		if err != nil {
			t.Fatalf("open %q: %v", path, err)
		}
	}

	pathField := func(raw KernelSample) string {
		if binary.LittleEndian.Uint32(raw) != SampleKindFileOpen {
			return ""
		}

		var layout bpfprog.BPFProgramFileOpenSample

		return string(raw[unsafe.Offsetof(layout.Path):])
	}
	samples := readSamples(t, kernelIO, func(raw KernelSample) (bool, bool) {
		return true, strings.HasPrefix(pathField(raw), shortPath+"\x00")
	})

	for _, want := range []string{longPath + "\x00", shortPath + "\x00"} {
		if !slices.ContainsFunc(samples, func(raw KernelSample) bool { return pathField(raw) == want }) {
			t.Errorf("no file_open sample has exactly the path field %q", want)
		}
	}
}

func newKernelIOTrackingOwnCgroup(t *testing.T) (*LinuxKernelIO, string) {
	t.Helper()

	config := testLinuxConfig(t)
	config.EnableHTTPRequest = true

	kernelIO, err := NewLinux(nil, config)
	if err != nil {
		t.Fatalf("NewLinux: %v", err)
	}

	t.Cleanup(func() { _ = kernelIO.Close() })

	data, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		t.Fatalf("read own cgroup: %v", err)
	}

	_, path, found := strings.Cut(strings.TrimSpace(string(data)), "0::")
	if !found {
		t.Fatalf("no cgroup v2 entry in /proc/self/cgroup: %q", data)
	}

	ownCgroup := filepath.Join(config.CgroupV2RootPath, path)

	err = kernelIO.PutCgroupIDInTrackedCgroupsMap(t.Context(), cgroupIDFromPath(t, ownCgroup))
	if err != nil {
		t.Fatalf("track own cgroup: %v", err)
	}

	return kernelIO, ownCgroup
}

// fillRingbufWithFileOpens opens files until the BPF program drops a sample.
func fillRingbufWithFileOpens(t *testing.T, kernelIO *LinuxKernelIO) {
	t.Helper()

	// A long path fills the buffer with fewer opens.
	dir := t.TempDir()
	for len(dir) < 800 {
		dir = filepath.Join(dir, strings.Repeat("d", 80))
	}

	err := os.MkdirAll(dir, 0o750)
	if err != nil {
		t.Fatalf("create long directory: %v", err)
	}

	for start := time.Now(); time.Since(start) < time.Minute; {
		file, err := os.Open(dir) //nolint:gosec // The path comes from t.TempDir.
		if err != nil {
			t.Fatalf("open %q: %v", dir, err)
		}

		_ = file.Close()

		dropped, err := kernelIO.readRingbufDropCount(0)
		if err != nil {
			t.Fatalf("read drop count: %v", err)
		}

		if dropped > 0 {
			return
		}
	}

	t.Fatal("file opens did not fill the ring buffer")
}

// runShortProcesses runs count processes one after another and returns their PIDs.
func runShortProcesses(t *testing.T, count int) []int {
	t.Helper()

	pids := make([]int, 0, count)

	for range count {
		cmd := exec.CommandContext(t.Context(), "/proc/self/exe", "-test.run=^$")

		err := cmd.Run()
		if err != nil {
			t.Fatalf("run process: %v", err)
		}

		pids = append(pids, cmd.Process.Pid)
	}

	return pids
}

func countHTTPDiscoveryCacheEntries(t *testing.T, kernelIO *LinuxKernelIO) int {
	t.Helper()

	var (
		file  bpfprog.BPFProgramFileClassificationKey
		value uint8
		count int
	)

	entries := kernelIO.objs.HttpUprobeDiscoveryCache.Iterate()
	for entries.Next(&file, &value) {
		count++
	}

	err := entries.Err()
	if err != nil {
		t.Fatalf("read HTTP uprobe discovery cache: %v", err)
	}

	return count
}

func createAndRemoveCgroup(t *testing.T, parent string) uint64 {
	t.Helper()

	path, err := os.MkdirTemp(parent, "burst-") //nolint:usetesting // Must be in the cgroup file system.
	if err != nil {
		t.Fatalf("create cgroup: %v", err)
	}

	cgroupID := cgroupIDFromPath(t, path)

	err = os.Remove(path)
	if err != nil {
		t.Fatalf("remove cgroup: %v", err)
	}

	return cgroupID
}

// cgroupIDFromPath relies on a cgroup v2 ID being its directory's inode number.
func cgroupIDFromPath(t *testing.T, path string) uint64 {
	t.Helper()

	var stat unix.Stat_t

	err := unix.Stat(path, &stat)
	if err != nil {
		t.Fatalf("stat %q: %v", path, err)
	}

	return stat.Ino
}

func pinToOneCPU(t *testing.T) {
	t.Helper()
	runtime.LockOSThread()
	t.Cleanup(runtime.UnlockOSThread)

	var allowed, one unix.CPUSet

	err := unix.SchedGetaffinity(0, &allowed)
	if err != nil {
		t.Fatalf("get CPU affinity: %v", err)
	}

	cpu := 0
	for !allowed.IsSet(cpu) {
		cpu++
	}

	one.Set(cpu)

	err = unix.SchedSetaffinity(0, &one)
	if err != nil {
		t.Fatalf("pin to CPU %d: %v", cpu, err)
	}

	t.Cleanup(func() { _ = unix.SchedSetaffinity(0, &allowed) })
}

// readSamples starts the reader and passes each sample to visit until visit
// reports the last one or the timeout ends. It returns the samples that visit
// keeps, and closes kernelIO.
func readSamples(
	t *testing.T, kernelIO *LinuxKernelIO, visit func(KernelSample) (keep, last bool),
) []KernelSample {
	t.Helper()

	var samples []KernelSample

	last := make(chan struct{})
	seenLast := false

	err := kernelIO.StartKernelSampleLoop(t.Context(), func(_ context.Context, raw KernelSample) error {
		if seenLast {
			return nil
		}

		keep, isLast := visit(raw)
		if keep {
			samples = append(samples, slices.Clone(raw))
		}

		if isLast {
			seenLast = true

			close(last)
		}

		return nil
	})
	if err != nil {
		t.Fatalf("StartKernelSampleLoop: %v", err)
	}

	select {
	case <-last:
	case <-time.After(10 * time.Second):
	}

	// Close waits for the reader, so samples is safe to use after it.
	err = kernelIO.Close()
	if err != nil {
		t.Fatalf("Close: %v", err)
	}

	return samples
}

func samplesOfKind[T any](t *testing.T, samples []KernelSample, kind uint32) []T {
	t.Helper()

	var decoded []T

	for _, raw := range samples {
		if binary.LittleEndian.Uint32(raw) != kind {
			continue
		}

		var sample T

		err := binary.Read(bytes.NewReader(raw), binary.LittleEndian, &sample)
		if err != nil {
			t.Fatalf("decode %T: %v", sample, err)
		}

		decoded = append(decoded, sample)
	}

	return decoded
}
