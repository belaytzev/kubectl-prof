package profiler

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sync"
	"syscall"
	"testing"

	"github.com/josepdcs/kubectl-prof/api"
	"github.com/josepdcs/kubectl-prof/internal/agent/config"
	"github.com/josepdcs/kubectl-prof/internal/agent/job"
	"github.com/josepdcs/kubectl-prof/internal/agent/profiler/common"
	"github.com/josepdcs/kubectl-prof/pkg/util/compressor"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// memrayTarget is a temporary directory tree that stands in for the target container.
type memrayTarget struct {
	proc    string // <pid> links that lead to root, as /proc/<pid>/root does
	root    string // root of the target
	outside string // directory outside the root
	tmp     string // temporary directory of the agent, which has the same path in the target
	lib     string // memray library of the agent, which has the same path in the target
}

func newMemrayTarget(t *testing.T, pids ...string) memrayTarget {
	base := t.TempDir()
	target := memrayTarget{
		proc:    filepath.Join(base, "proc"),
		root:    filepath.Join(base, "root"),
		outside: filepath.Join(base, "outside"),
		tmp:     filepath.Join(base, "tmp"),
		lib:     filepath.Join(base, "memray", "_inject.abi3.so"),
	}
	for _, dir := range []string{target.proc, target.outside, target.tmp, filepath.Dir(target.lib), target.root + target.tmp} {
		require.NoError(t, os.MkdirAll(dir, 0755))
	}
	require.NoError(t, os.WriteFile(target.lib, []byte("agent library"), 0755))
	for _, pid := range pids {
		require.NoError(t, os.Symlink(target.root, filepath.Join(target.proc, pid)))
	}

	realTargetRootPath, realLocateMemrayLib, realTmpDir := targetRootPath, locateMemrayLib, common.TmpDir
	t.Cleanup(func() {
		targetRootPath, locateMemrayLib, common.TmpDir = realTargetRootPath, realLocateMemrayLib, realTmpDir
	})
	targetRootPath = func(pid string) string { return filepath.Join(target.proc, pid) }
	locateMemrayLib = func() (string, error) { return target.lib, nil }
	common.TmpDir = func() string { return target.tmp }
	return target
}

func (m memrayTarget) exit(t *testing.T, pid string) {
	require.NoError(t, os.Remove(filepath.Join(m.proc, pid)))
}

func (m memrayTarget) rawFile(pid string) string {
	return m.root + filepath.Join(m.tmp, config.ProfilingPrefix+"memray-raw-"+pid+"-1.bin")
}

func (m memrayTarget) job(outputType api.OutputType) *job.ProfilingJob {
	return &job.ProfilingJob{OutputType: outputType, Tool: api.Memray, Compressor: compressor.None, Iteration: 1}
}

func assertContent(t *testing.T, path string, want string) {
	t.Helper()
	got, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, want, string(got))
}

func assertFiles(t *testing.T, dir string, want ...string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	got := []string{}
	for _, entry := range entries {
		got = append(got, entry.Name())
	}
	assert.ElementsMatch(t, want, got)
}

func assertEmptyDir(t *testing.T, path string) {
	t.Helper()
	assertFiles(t, path)
}

// memrayCommander replaces nsenter with shell commands that act as the target does.
type memrayCommander struct {
	mu      sync.Mutex
	root    string
	attach  string // script that gets the PID as $1 and the raw file in the target as $2
	report  string // script that gets the inherited descriptors
	reports [][]string
	attachs int
}

const (
	writeRawFile    = `printf 'raw %s' "$1" > "$2"`
	writeFlamegraph = `cat /proc/self/fd/3 > /proc/self/fd/4`
	writeText       = `cat /proc/self/fd/3`
)

func (c *memrayCommander) Command(_ string, args ...string) *exec.Cmd {
	c.mu.Lock()
	defer c.mu.Unlock()
	if slices.Contains(args, "attach") {
		c.attachs++
		return exec.Command("sh", "-c", c.attach, "sh", args[len(args)-1], c.root+args[slices.Index(args, "-o")+1])
	}
	c.reports = append(c.reports, args)
	return exec.Command("sh", "-c", c.report)
}

func (c *memrayCommander) Execute(*exec.Cmd) (int, []byte, error) { return 0, nil, nil }

type memrayPublisher struct {
	mu    sync.Mutex
	files []string
}

func (p *memrayPublisher) Do(_ compressor.Type, file string, _ api.OutputType) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.files = append(p.files, file)
	return nil
}

func (p *memrayPublisher) DoWithNativeGzipAndSplit(string, string, api.OutputType) error { return nil }

func Test_stageMemrayLib_severalProcesses(t *testing.T) {
	tests := []struct {
		name     string
		original string
	}{
		{name: "should restore the library of the target", original: "a longer library of the target"},
		{name: "should restore an empty library of the target", original: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			target := newMemrayTarget(t, "1000", "2000")
			staged := target.root + target.lib
			require.NoError(t, os.MkdirAll(filepath.Dir(staged), 0755))
			require.NoError(t, os.WriteFile(staged, []byte(tt.original), 0640))
			mapped, err := os.Open(staged)
			require.NoError(t, err)
			defer mapped.Close()
			original, err := mapped.Stat()
			require.NoError(t, err)

			cleanup1, err := stageMemrayLib("1000")
			require.NoError(t, err)
			cleanup2, err := stageMemrayLib("2000")
			require.NoError(t, err)
			assertContent(t, staged, "agent library")
			inUse, err := io.ReadAll(mapped)
			require.NoError(t, err)
			assert.Equal(t, tt.original, string(inUse), "a file that the target has open must not change")

			cleanup1()
			assertContent(t, staged, "agent library")

			target.exit(t, "1000")
			target.exit(t, "2000")
			cleanup2()
			assertContent(t, staged, tt.original)
			info, err := os.Stat(staged)
			require.NoError(t, err)
			assert.True(t, os.SameFile(original, info))
			assert.Equal(t, os.FileMode(0640), info.Mode())
			assertFiles(t, filepath.Dir(staged), filepath.Base(staged))
			assert.Empty(t, stageMemrayLibRefs)
			assert.Empty(t, stageMemrayLibRoots)
		})
	}
}

func Test_stageMemrayLib_removesStagedLibrary(t *testing.T) {
	target := newMemrayTarget(t, "1000")

	for range 2 {
		cleanup, err := stageMemrayLib("1000")
		require.NoError(t, err)
		assertContent(t, target.root+target.lib, "agent library")

		cleanup()
		assert.NoFileExists(t, target.root+target.lib)
	}
}

func Test_stageMemrayLib_errors(t *testing.T) {
	tests := []struct {
		name  string
		given func(t *testing.T, target memrayTarget)
	}{
		{
			name: "should fail when an absolute link leads outside the root",
			given: func(t *testing.T, target memrayTarget) {
				require.NoError(t, os.MkdirAll(filepath.Dir(target.root+target.lib), 0755))
				require.NoError(t, os.Symlink(filepath.Join(target.outside, "file"), target.root+target.lib))
			},
		},
		{
			name: "should fail when a relative link leads outside the root",
			given: func(t *testing.T, target memrayTarget) {
				dir := filepath.Dir(target.root + target.lib)
				require.NoError(t, os.MkdirAll(dir, 0755))
				link, err := filepath.Rel(dir, filepath.Join(target.outside, "file"))
				require.NoError(t, err)
				require.NoError(t, os.Symlink(link, target.root+target.lib))
			},
		},
		{
			name: "should fail when a link leads to a file inside the root",
			given: func(t *testing.T, target memrayTarget) {
				dir := filepath.Dir(target.root + target.lib)
				require.NoError(t, os.MkdirAll(dir, 0755))
				require.NoError(t, os.WriteFile(filepath.Join(dir, "other"), []byte("other"), 0644))
				require.NoError(t, os.Symlink("other", target.root+target.lib))
				t.Cleanup(func() { assertContent(t, filepath.Join(dir, "other"), "other") })
			},
		},
		{
			name: "should fail when a link in place of the directory leads outside the root",
			given: func(t *testing.T, target memrayTarget) {
				require.NoError(t, os.Symlink(target.outside, filepath.Dir(target.root+target.lib)))
			},
		},
		{
			name: "should fail when a directory is in place of the library",
			given: func(t *testing.T, target memrayTarget) {
				require.NoError(t, os.MkdirAll(target.root+target.lib, 0755))
			},
		},
		{
			name: "should fail when the target has exited",
			given: func(t *testing.T, target memrayTarget) {
				target.exit(t, "1000")
			},
		},
		{
			name: "should fail when the library is not located",
			given: func(t *testing.T, target memrayTarget) {
				locateMemrayLib = func() (string, error) { return "", assert.AnError }
			},
		},
		{
			name: "should fail when the agent has no library",
			given: func(t *testing.T, target memrayTarget) {
				require.NoError(t, os.Remove(target.lib))
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			target := newMemrayTarget(t, "1000")
			tt.given(t, target)

			cleanup, err := stageMemrayLib("1000")

			require.Error(t, err)
			assert.Nil(t, cleanup)
			assertEmptyDir(t, target.outside)
			assert.Empty(t, stageMemrayLibRefs)
			assert.Empty(t, stageMemrayLibRoots)
		})
	}
}

func Test_stageMemrayLib_cleanupDoesNotFollowLink(t *testing.T) {
	target := newMemrayTarget(t, "1000")
	staged := target.root + target.lib
	require.NoError(t, os.MkdirAll(filepath.Dir(staged), 0755))
	require.NoError(t, os.WriteFile(staged, []byte("target library"), 0755))
	cleanup, err := stageMemrayLib("1000")
	require.NoError(t, err)

	require.NoError(t, os.Remove(staged))
	require.NoError(t, os.Symlink(filepath.Join(target.outside, "file"), staged))
	cleanup()

	assertContent(t, staged, "target library")
	assertEmptyDir(t, target.outside)
	assert.Empty(t, stageMemrayLibRefs)
}

func Test_stageMemrayLib_undoAfterFailure(t *testing.T) {
	tests := []struct {
		name     string
		original bool
		// write acts instead of the write to the new file next to the library
		write   func(f *os.File, staged string) error
		wantErr error
		want    []string
	}{
		{
			name:     "should keep the library of the target when the write fails",
			original: true,
			write: func(f *os.File, _ string) error {
				_, _ = f.WriteString("agent")
				return syscall.ENOSPC
			},
			wantErr: syscall.ENOSPC,
			want:    []string{"_inject.abi3.so"},
		},
		{
			name: "should leave no file when the write fails and the target has no library",
			write: func(f *os.File, _ string) error {
				_, _ = f.WriteString("agent")
				return syscall.ENOSPC
			},
			wantErr: syscall.ENOSPC,
		},
		{
			name:     "should leave no file when the library of the target disappears",
			original: true,
			write: func(_ *os.File, staged string) error {
				return os.Remove(staged)
			},
			wantErr: os.ErrNotExist,
		},
		{
			name:     "should move the library of the target back when the new file disappears",
			original: true,
			write: func(_ *os.File, staged string) error {
				return removeNewFile(staged)
			},
			wantErr: os.ErrNotExist,
			want:    []string{"_inject.abi3.so"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			target := newMemrayTarget(t, "1000")
			staged := target.root + target.lib
			require.NoError(t, os.MkdirAll(filepath.Dir(staged), 0755))
			if tt.original {
				require.NoError(t, os.WriteFile(staged, []byte("target library"), 0755))
			}
			realWriteStagedFile := writeStagedFile
			t.Cleanup(func() { writeStagedFile = realWriteStagedFile })
			writeStagedFile = func(f *os.File, _ []byte) error { return tt.write(f, staged) }

			cleanup, err := stageMemrayLib("1000")

			require.ErrorIs(t, err, tt.wantErr)
			assert.Nil(t, cleanup)
			assertFiles(t, filepath.Dir(staged), tt.want...)
			if len(tt.want) > 0 {
				assertContent(t, staged, "target library")
			}
			assert.Empty(t, stageMemrayLibRefs)
			assert.Empty(t, stageMemrayLibRoots)
		})
	}
}

func removeNewFile(staged string) error {
	files, err := filepath.Glob(staged + ".*.tmp")
	if err != nil {
		return err
	}
	for _, file := range files {
		if err := os.Remove(file); err != nil {
			return err
		}
	}
	return nil
}

func Test_createInRoot_reportsFailedUndo(t *testing.T) {
	target := newMemrayTarget(t)
	root, err := os.OpenRoot(target.root)
	require.NoError(t, err)
	defer root.Close()
	realWriteStagedFile := writeStagedFile
	t.Cleanup(func() { writeStagedFile = realWriteStagedFile })
	writeStagedFile = func(*os.File, []byte) error {
		require.NoError(t, os.Remove(filepath.Join(target.root, "file")))
		return syscall.ENOSPC
	}

	err = createInRoot(root, "file", []byte("new"))

	require.ErrorIs(t, err, syscall.ENOSPC)
	require.ErrorContains(t, err, "undo failed")
}

func Test_createInRoot_fileMustNotExist(t *testing.T) {
	target := newMemrayTarget(t)
	root, err := os.OpenRoot(target.root)
	require.NoError(t, err)
	defer root.Close()
	require.NoError(t, os.WriteFile(filepath.Join(target.root, "file"), []byte("old"), 0644))
	require.NoError(t, os.Symlink(filepath.Join(target.outside, "file"), filepath.Join(target.root, "link")))

	require.ErrorIs(t, createInRoot(root, "file", []byte("new")), os.ErrExist)
	require.ErrorIs(t, createInRoot(root, "link", []byte("new")), os.ErrExist)

	assertContent(t, filepath.Join(target.root, "file"), "old")
	assertEmptyDir(t, target.outside)
}

func TestMemrayProfiler_severalProcesses(t *testing.T) {
	tests := []struct {
		outputType api.OutputType
		report     string
		wantArgs   []string
	}{
		{outputType: api.FlameGraph, report: writeFlamegraph, wantArgs: []string{"flamegraph", "--force", "/proc/self/fd/3", "-o", "/proc/self/fd/4"}},
		{outputType: api.Summary, report: writeText, wantArgs: []string{"summary", "/proc/self/fd/3"}},
		{outputType: api.Tree, report: writeText, wantArgs: []string{"tree", "/proc/self/fd/3"}},
	}
	for _, tt := range tests {
		t.Run(string(tt.outputType), func(t *testing.T) {
			target := newMemrayTarget(t, "1000", "2000")
			require.NoError(t, os.WriteFile(target.rawFile("1000"), []byte("raw file of a previous run"), 0644))
			commander := &memrayCommander{root: target.root, attach: writeRawFile, report: tt.report}
			publisher := &memrayPublisher{}
			profiler := NewMemrayProfiler(commander, publisher)
			profiler.delay = 0
			profiler.targetPIDs = []string{"1000", "2000"}

			err, _ := profiler.Invoke(target.job(tt.outputType))

			require.NoError(t, err)
			require.Len(t, commander.reports, 2)
			for _, args := range commander.reports {
				assert.Equal(t, tt.wantArgs, args[len(args)-len(tt.wantArgs):])
			}
			assert.Len(t, publisher.files, 2)
			for _, pid := range profiler.targetPIDs {
				result := common.GetResultFile(target.tmp, api.Memray, tt.outputType, pid, 1)
				assert.Contains(t, publisher.files, result)
				assertContent(t, result, "raw "+pid)
			}
			assertEmptyDir(t, target.root+target.tmp)
			assert.NoFileExists(t, target.root+target.lib)
		})
	}
}

func Test_memrayManager_invoke_targetPaths(t *testing.T) {
	tests := []struct {
		name    string
		attach  string
		report  string
		given   func(t *testing.T, target memrayTarget)
		wantErr string
		attachs int
		reports int
	}{
		{
			name:    "should fail when a link is in place of the raw file",
			attach:  `ln -s "$OUTSIDE/file" "$2"`,
			wantErr: "is not a regular file",
			attachs: 1,
		},
		{
			name:    "should fail when a FIFO is in place of the raw file",
			attach:  `mkfifo "$2"`,
			wantErr: "is not a regular file",
			attachs: 1,
		},
		{
			name: "should fail when a link in place of the directory leads outside the root",
			given: func(t *testing.T, target memrayTarget) {
				require.NoError(t, os.Remove(target.root+target.tmp))
				require.NoError(t, os.Symlink(target.outside, target.root+target.tmp))
			},
			wantErr: "could not remove previous raw file",
		},
		{
			name: "should fail when the directory is an absolute link that stays inside the root",
			given: func(t *testing.T, target memrayTarget) {
				require.NoError(t, os.Mkdir(filepath.Join(target.root, "var"), 0755))
				require.NoError(t, os.Remove(target.root+target.tmp))
				require.NoError(t, os.Symlink("/var", target.root+target.tmp))
			},
			wantErr: "could not remove previous raw file",
		},
		{
			name:    "should remove the link of a previous run and not its target",
			attach:  writeRawFile,
			report:  writeFlamegraph,
			attachs: 1,
			reports: 1,
			given: func(t *testing.T, target memrayTarget) {
				require.NoError(t, os.Symlink(filepath.Join(target.outside, "file"), target.rawFile("1000")))
			},
		},
		{
			name:    "should skip when the tracker writes no raw file",
			attach:  `true`,
			attachs: 1,
		},
		{
			name: "should skip when the target has exited before the attach",
			given: func(t *testing.T, target memrayTarget) {
				target.exit(t, "1000")
			},
		},
		{
			name:    "should skip when the target exits during the interval",
			attach:  writeRawFile + `; rm "$PROC/1000"`,
			attachs: 1,
		},
		{
			name:    "should fail when the report fails",
			attach:  writeRawFile,
			report:  `echo "report error" >&2; exit 1`,
			wantErr: "report error",
			attachs: 1,
			reports: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			target := newMemrayTarget(t, "1000")
			outsideFile := filepath.Join(target.outside, "file")
			require.NoError(t, os.WriteFile(outsideFile, []byte("outside"), 0644))
			t.Setenv("OUTSIDE", target.outside)
			t.Setenv("PROC", target.proc)
			if tt.given != nil {
				tt.given(t, target)
			}
			commander := &memrayCommander{root: target.root, attach: tt.attach, report: tt.report}
			publisher := &memrayPublisher{}

			err, _ := NewMemrayProfiler(commander, publisher).invoke(target.job(api.FlameGraph), "1000")

			published := 0
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
			} else {
				require.NoError(t, err)
				published = tt.reports
			}
			assert.Equal(t, tt.attachs, commander.attachs)
			assert.Len(t, commander.reports, tt.reports)
			assert.Len(t, publisher.files, published)
			assertContent(t, outsideFile, "outside")
			entries, err := os.ReadDir(target.outside)
			require.NoError(t, err)
			assert.Len(t, entries, 1)
		})
	}
}

func Test_handleReportInMountNs_errors(t *testing.T) {
	target := newMemrayTarget(t)
	raw, err := os.Open(target.lib)
	require.NoError(t, err)
	defer raw.Close()
	commander := &memrayCommander{report: writeText}

	err = handleReportInMountNs(commander, target.job(api.Raw), "1000", raw, filepath.Join(target.tmp, "result"))
	require.ErrorContains(t, err, "unsupported output type")

	err = handleReportInMountNs(commander, target.job(api.FlameGraph), "1000", raw, filepath.Join(target.tmp, "missing", "result"))
	require.ErrorIs(t, err, os.ErrNotExist)
	assert.Empty(t, commander.reports)
}
