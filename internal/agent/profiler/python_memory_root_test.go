package profiler

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/josepdcs/kubectl-prof/api"
	"github.com/josepdcs/kubectl-prof/internal/agent/config"
	"github.com/josepdcs/kubectl-prof/internal/agent/job"
	"github.com/josepdcs/kubectl-prof/internal/agent/profiler/common"
	"github.com/josepdcs/kubectl-prof/pkg/util/compressor"
	"github.com/josepdcs/kubectl-prof/pkg/util/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// memrayTarget is a temporary directory tree that stands in for the target container.
type memrayTarget struct {
	proc     string // <pid> links that lead to root, as /proc/<pid>/root does
	root     string // root of the target
	outside  string // directory outside the root
	tmp      string // temporary directory of the agent, which has the same path in the target
	lib      string // memray library of the agent, which has the same path in the target
	packages string // memray packages of the agent
}

func newMemrayTarget(t *testing.T, pids ...string) memrayTarget {
	base := t.TempDir()
	target := memrayTarget{
		proc:     filepath.Join(base, "proc"),
		root:     filepath.Join(base, "root"),
		outside:  filepath.Join(base, "outside"),
		tmp:      filepath.Join(base, "tmp"),
		lib:      filepath.Join(base, "memray", "_inject.abi3.so"),
		packages: filepath.Join(base, "packages"),
	}
	for _, dir := range []string{target.proc, target.outside, target.tmp, filepath.Dir(target.lib), target.root + target.tmp} {
		require.NoError(t, os.MkdirAll(dir, 0755))
	}
	require.NoError(t, os.WriteFile(target.lib, []byte("agent library"), 0755))
	for _, version := range []string{"3.11", "3.12"} {
		dir := filepath.Join(target.packages, version, "memray")
		require.NoError(t, os.MkdirAll(dir, 0755))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "__init__.py"), []byte("# memray "+version), 0644))
	}
	for _, pid := range pids {
		require.NoError(t, os.Symlink(target.root, filepath.Join(target.proc, pid)))
	}

	realTargetRootPath, realLocateMemrayLib, realTmpDir := targetRootPath, locateMemrayLib, common.TmpDir
	realPackagesDir, realDetect, realTargetUID := memrayPackagesDir, detectTargetPythonVersion, targetUID
	realChown := chownMemrayDir
	t.Cleanup(func() {
		targetRootPath, locateMemrayLib, common.TmpDir = realTargetRootPath, realLocateMemrayLib, realTmpDir
		memrayPackagesDir, detectTargetPythonVersion, targetUID = realPackagesDir, realDetect, realTargetUID
		chownMemrayDir = realChown
		memrayStagesClosed = false
	})
	targetRootPath = func(pid string) string { return filepath.Join(target.proc, pid) }
	locateMemrayLib = func() (string, error) { return target.lib, nil }
	common.TmpDir = func() string { return target.tmp }
	memrayPackagesDir = target.packages
	detectTargetPythonVersion = func(string) (string, error) { return "3.12", nil }
	targetUID = func(string) (int, error) { return os.Geteuid(), nil }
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

func (m memrayTarget) stagingDirs(t *testing.T) []string {
	dirs, err := filepath.Glob(m.root + memrayStagingPrefix + "*")
	require.NoError(t, err)
	return dirs
}

func (m memrayTarget) openRoot(t *testing.T) *os.Root {
	root, err := os.OpenRoot(m.root)
	require.NoError(t, err)
	t.Cleanup(func() { _ = root.Close() })
	return root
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

// memrayCommander replaces nsenter and python3 with shell commands that act as they do.
type memrayCommander struct {
	mu      sync.Mutex
	root    string
	attach  string // script that gets the PID as $1 and the raw file in the target as $2
	report  string // script that gets the local raw file as $1 and the output file as $2
	attachs int
	reports int
}

const (
	// writeRawFile needs the staged package, as the patched payload does.
	writeRawFile    = `test -f "$ROOT$KUBECTL_PROF_MEMRAY_DIR/memray/__init__.py" && printf 'raw %s' "$1" > "$2"`
	writeFlamegraph = `cat "$1" > "$2"`
	writeText       = `cat "$1"`
)

func (c *memrayCommander) Command(name string, args ...string) *exec.Cmd {
	c.mu.Lock()
	defer c.mu.Unlock()
	output := ""
	if i := slices.Index(args, "-o"); i >= 0 {
		output = args[i+1]
	}
	if name == "nsenter" {
		c.attachs++
		return exec.Command("sh", "-c", c.attach, "sh", args[len(args)-1], c.root+output)
	}
	c.reports++
	return exec.Command("sh", "-c", c.report, "sh", args[3], output)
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

func Test_stageMemrayPackage_severalProcesses(t *testing.T) {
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
			lib := target.root + target.lib
			require.NoError(t, os.MkdirAll(filepath.Dir(lib), 0755))
			require.NoError(t, os.WriteFile(lib, []byte(tt.original), 0640))
			mapped, err := os.Open(lib)
			require.NoError(t, err)
			defer func() { _ = mapped.Close() }()
			original, err := mapped.Stat()
			require.NoError(t, err)

			dir1, cleanup1, err := stageMemrayPackage("1000")
			require.NoError(t, err)
			dir2, cleanup2, err := stageMemrayPackage("2000")
			require.NoError(t, err)

			assert.Equal(t, dir1, dir2)
			assert.Equal(t, []string{target.root + dir1}, target.stagingDirs(t))
			info, err := os.Stat(target.root + dir1)
			require.NoError(t, err)
			assert.Equal(t, os.ModeDir|0700, info.Mode())
			assertContent(t, target.root+dir1+"/memray/__init__.py", "# memray 3.12")
			assertContent(t, lib, "agent library")
			inUse, err := io.ReadAll(mapped)
			require.NoError(t, err)
			assert.Equal(t, tt.original, string(inUse), "a file that the target has open must not change")

			cleanup1()
			assertContent(t, lib, "agent library")
			assert.Len(t, target.stagingDirs(t), 1)

			target.exit(t, "1000")
			target.exit(t, "2000")
			cleanup2()
			assertContent(t, lib, tt.original)
			info, err = os.Stat(lib)
			require.NoError(t, err)
			assert.True(t, os.SameFile(original, info))
			assert.Equal(t, os.FileMode(0640), info.Mode())
			assertFiles(t, filepath.Dir(lib), filepath.Base(lib))
			assert.Empty(t, target.stagingDirs(t))
			assert.Empty(t, memrayStages)
		})
	}
}

func Test_stageMemrayPackage_repeatedRunsUseNewDirectory(t *testing.T) {
	target := newMemrayTarget(t, "1000")
	dirs := map[string]bool{}

	for range 2 {
		dir, cleanup, err := stageMemrayPackage("1000")
		require.NoError(t, err)
		assertContent(t, target.root+target.lib, "agent library")
		dirs[dir] = true

		cleanup()
		assert.NoFileExists(t, target.root+target.lib)
		assert.Empty(t, target.stagingDirs(t))
	}
	assert.Len(t, dirs, 2)
}

func Test_stageMemrayPackage_differentPythonVersions(t *testing.T) {
	target := newMemrayTarget(t, "1000", "2000")
	detectTargetPythonVersion = func(pid string) (string, error) {
		return map[string]string{"1000": "3.11", "2000": "3.12"}[pid], nil
	}

	dir1, cleanup1, err := stageMemrayPackage("1000")
	require.NoError(t, err)
	dir2, cleanup2, err := stageMemrayPackage("2000")
	require.NoError(t, err)

	assertContent(t, target.root+dir1+"/memray/__init__.py", "# memray 3.11")
	assertContent(t, target.root+dir2+"/memray/__init__.py", "# memray 3.12")
	cleanup1()
	assert.Equal(t, []string{target.root + dir2}, target.stagingDirs(t))
	assertContent(t, target.root+target.lib, "agent library")
	cleanup2()
	assert.Empty(t, target.stagingDirs(t))
	assert.NoFileExists(t, target.root+target.lib)
}

func Test_stageMemrayPackage_differentUsers(t *testing.T) {
	target := newMemrayTarget(t, "1000", "2000")
	targetUID = func(pid string) (int, error) { return strconv.Atoi(pid) }
	owners := map[string]int{}
	chownMemrayDir = func(dir *os.Root, uid int) error {
		owners[dir.Name()] = uid
		return nil
	}

	dir1, cleanup1, err := stageMemrayPackage("1000")
	require.NoError(t, err)
	dir2, cleanup2, err := stageMemrayPackage("2000")
	require.NoError(t, err)

	assert.NotEqual(t, dir1, dir2)
	assert.Len(t, target.stagingDirs(t), 2)
	gotOwners := map[string]int{}
	for name, uid := range owners {
		gotOwners[filepath.Base(name)] = uid
	}
	assert.Equal(t, map[string]int{filepath.Base(dir1): 1000, filepath.Base(dir2): 2000}, gotOwners)
	assertFiles(t, filepath.Dir(target.root+target.lib), filepath.Base(target.lib))

	cleanup1()
	assert.Equal(t, []string{target.root + dir2}, target.stagingDirs(t))
	assertContent(t, target.root+target.lib, "agent library")
	cleanup2()
	assert.Empty(t, target.stagingDirs(t))
	assert.NoFileExists(t, target.root+target.lib)
}

func TestMemrayProfiler_CleanUp_revertsStages(t *testing.T) {
	target := newMemrayTarget(t, "1000", "2000")
	lib := target.root + target.lib
	require.NoError(t, os.MkdirAll(filepath.Dir(lib), 0755))
	require.NoError(t, os.WriteFile(lib, []byte("target library"), 0755))
	_, release1, err := stageMemrayPackage("1000")
	require.NoError(t, err)
	_, release2, err := stageMemrayPackage("2000")
	require.NoError(t, err)
	raw := filepath.Join(target.tmp, "raw")
	_, releaseRaw, err := acquireMemrayStage("1000", raw, raw, stageRawFile)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(target.root+raw, []byte("raw"), 0644))

	require.NoError(t, NewMemrayProfiler(&memrayCommander{}, &memrayPublisher{}).CleanUp(nil))

	assertClean := func() {
		assertContent(t, lib, "target library")
		assertFiles(t, filepath.Dir(lib), filepath.Base(lib))
		assertFiles(t, target.root+target.tmp)
		assert.Empty(t, target.stagingDirs(t))
		assert.Empty(t, memrayStages)
	}
	assertClean()

	releaseRaw()
	release1()
	release2()
	assertClean()

	_, _, err = stageMemrayPackage("1000")
	require.ErrorContains(t, err, "the agent is stopping")
	assertClean()
}

func Test_stageMemrayPackage_errors(t *testing.T) {
	tests := []struct {
		name    string
		given   func(t *testing.T, target memrayTarget)
		wantErr string
	}{
		{
			name: "should fail when an absolute link in place of the library leads outside the root",
			given: func(t *testing.T, target memrayTarget) {
				require.NoError(t, os.MkdirAll(filepath.Dir(target.root+target.lib), 0755))
				require.NoError(t, os.Symlink(filepath.Join(target.outside, "file"), target.root+target.lib))
			},
			wantErr: "is not a regular file",
		},
		{
			name: "should fail when a relative link in place of the library leads outside the root",
			given: func(t *testing.T, target memrayTarget) {
				dir := filepath.Dir(target.root + target.lib)
				require.NoError(t, os.MkdirAll(dir, 0755))
				link, err := filepath.Rel(dir, filepath.Join(target.outside, "file"))
				require.NoError(t, err)
				require.NoError(t, os.Symlink(link, target.root+target.lib))
			},
			wantErr: "is not a regular file",
		},
		{
			name: "should fail when a link in place of the library leads to a file inside the root",
			given: func(t *testing.T, target memrayTarget) {
				dir := filepath.Dir(target.root + target.lib)
				require.NoError(t, os.MkdirAll(dir, 0755))
				require.NoError(t, os.WriteFile(filepath.Join(dir, "other"), []byte("other"), 0644))
				require.NoError(t, os.Symlink("other", target.root+target.lib))
				t.Cleanup(func() { assertContent(t, filepath.Join(dir, "other"), "other") })
			},
			wantErr: "is not a regular file",
		},
		{
			name: "should fail when a link in place of the library directory leads outside the root",
			given: func(t *testing.T, target memrayTarget) {
				require.NoError(t, os.Symlink(target.outside, filepath.Dir(target.root+target.lib)))
			},
			wantErr: "could not stage",
		},
		{
			name: "should fail when a directory is in place of the library",
			given: func(t *testing.T, target memrayTarget) {
				require.NoError(t, os.MkdirAll(target.root+target.lib, 0755))
			},
			wantErr: "is not a regular file",
		},
		{
			name: "should fail when a link in place of /tmp leads outside the root",
			given: func(t *testing.T, target memrayTarget) {
				require.NoError(t, os.RemoveAll(target.root+"/tmp"))
				require.NoError(t, os.Symlink(target.outside, target.root+"/tmp"))
			},
			wantErr: "could not stage",
		},
		{
			name: "should fail when there is no package for the Python version",
			given: func(t *testing.T, _ memrayTarget) {
				detectTargetPythonVersion = func(string) (string, error) { return "3.7", nil }
			},
			wantErr: "no such file or directory",
		},
		{
			name: "should fail when the target has exited",
			given: func(t *testing.T, target memrayTarget) {
				target.exit(t, "1000")
			},
			wantErr: "could not open target root",
		},
		{
			name: "should fail when the Python version is not detected",
			given: func(*testing.T, memrayTarget) {
				detectTargetPythonVersion = func(string) (string, error) { return "", assert.AnError }
			},
			wantErr: "could not detect target Python version",
		},
		{
			name: "should fail when the user is not detected",
			given: func(*testing.T, memrayTarget) {
				targetUID = func(string) (int, error) { return -1, assert.AnError }
			},
			wantErr: "could not detect target user",
		},
		{
			name: "should fail when the library is not located",
			given: func(*testing.T, memrayTarget) {
				locateMemrayLib = func() (string, error) { return "", assert.AnError }
			},
			wantErr: assert.AnError.Error(),
		},
		{
			name: "should fail when the agent has no library",
			given: func(t *testing.T, target memrayTarget) {
				require.NoError(t, os.Remove(target.lib))
			},
			wantErr: "could not read",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			target := newMemrayTarget(t, "1000")
			tt.given(t, target)

			_, cleanup, err := stageMemrayPackage("1000")

			require.ErrorContains(t, err, tt.wantErr)
			assert.Nil(t, cleanup)
			assertFiles(t, target.outside)
			assert.Empty(t, target.stagingDirs(t))
			assert.Empty(t, memrayStages)
		})
	}
}

func Test_stageMemrayPackage_undoesLibraryWhenPackageFails(t *testing.T) {
	target := newMemrayTarget(t, "1000")
	lib := target.root + target.lib
	require.NoError(t, os.MkdirAll(filepath.Dir(lib), 0755))
	require.NoError(t, os.WriteFile(lib, []byte("target library"), 0755))
	require.NoError(t, os.RemoveAll(target.packages))

	_, _, err := stageMemrayPackage("1000")

	require.ErrorIs(t, err, os.ErrNotExist)
	assertContent(t, lib, "target library")
	assertFiles(t, filepath.Dir(lib), filepath.Base(lib))
	assert.Empty(t, target.stagingDirs(t))
}

func Test_stageMemrayPackage_cleanupDoesNotFollowLinks(t *testing.T) {
	target := newMemrayTarget(t, "1000")
	lib := target.root + target.lib
	require.NoError(t, os.MkdirAll(filepath.Dir(lib), 0755))
	require.NoError(t, os.WriteFile(lib, []byte("target library"), 0755))
	outsideFile := filepath.Join(target.outside, "file")
	require.NoError(t, os.WriteFile(outsideFile, []byte("outside"), 0644))
	dir, cleanup, err := stageMemrayPackage("1000")
	require.NoError(t, err)

	require.NoError(t, os.Remove(lib))
	require.NoError(t, os.Symlink(outsideFile, lib))
	require.NoError(t, os.Rename(target.root+dir, target.root+"/moved"))
	require.NoError(t, os.Symlink(target.outside, target.root+dir))
	cleanup()

	link, err := os.Readlink(lib)
	require.NoError(t, err)
	assert.Equal(t, outsideFile, link)
	backups, err := filepath.Glob(lib + ".*.orig")
	require.NoError(t, err)
	require.Len(t, backups, 1)
	assertContent(t, backups[0], "target library")
	assertContent(t, outsideFile, "outside")
	assert.Empty(t, target.stagingDirs(t))
	assert.Empty(t, memrayStages)
}

func Test_stageMemrayLib_twoAgents(t *testing.T) {
	tests := []struct {
		name         string
		original     bool
		firstReverts bool // the agent that staged first also reverts first
		wantLib      string
		wantBackup   string
	}{
		{name: "should restore the original when the second agent reverts first", original: true, wantLib: "original"},
		{name: "should keep the original when the first agent reverts first", original: true, firstReverts: true, wantLib: "agent A", wantBackup: "original"},
		{name: "should not remove the library of the other agent", firstReverts: true, wantLib: "agent A"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			target := newMemrayTarget(t)
			root := target.openRoot(t)
			lib := target.root + target.lib
			require.NoError(t, os.MkdirAll(filepath.Dir(lib), 0755))
			if tt.original {
				require.NoError(t, os.WriteFile(lib, []byte("original"), 0755))
			}
			undoA, err := stageMemrayLib(root, target.lib, strings.NewReader("agent A"))
			require.NoError(t, err)
			undoB, err := stageMemrayLib(root, target.lib, strings.NewReader("agent B"))
			require.NoError(t, err)

			if tt.firstReverts {
				require.ErrorContains(t, undoA(), "was replaced after staging")
				require.NoError(t, undoB())
			} else {
				require.NoError(t, undoB())
				require.NoError(t, undoA())
			}

			assertContent(t, lib, tt.wantLib)
			backups, err := filepath.Glob(lib + ".*")
			require.NoError(t, err)
			if tt.wantBackup == "" {
				assert.Empty(t, backups)
			} else {
				require.Len(t, backups, 1)
				assertContent(t, backups[0], tt.wantBackup)
			}
		})
	}
}

func Test_stageMemrayDir_pathMustNotExist(t *testing.T) {
	tests := []struct {
		name  string
		given func(t *testing.T, target memrayTarget, path string)
	}{
		{
			name: "should fail when the directory exists",
			given: func(t *testing.T, _ memrayTarget, path string) {
				require.NoError(t, os.Mkdir(path, 0700))
			},
		},
		{
			name: "should fail when a link is in place of the directory",
			given: func(t *testing.T, target memrayTarget, path string) {
				require.NoError(t, os.Symlink(target.outside, path))
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			target := newMemrayTarget(t)
			path := target.root + "/staging"
			tt.given(t, target, path)

			_, err := stageMemrayDir(target.openRoot(t), "/staging", target.packages, os.Geteuid())

			require.ErrorIs(t, err, os.ErrExist)
			assertFiles(t, target.outside)
			assertFiles(t, path)
		})
	}
}

func Test_stageMemrayDir_removesDirectoryWhenOwnerIsNotSet(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can change the owner")
	}
	target := newMemrayTarget(t)

	_, err := stageMemrayDir(target.openRoot(t), "/staging", target.packages, os.Geteuid()+1)

	require.ErrorIs(t, err, os.ErrPermission)
	assert.NoDirExists(t, target.root+"/staging")
}

func Test_checkNewDir(t *testing.T) {
	tests := []struct {
		name    string
		perm    os.FileMode
		file    bool
		wantErr string
	}{
		{name: "should accept a new directory", perm: 0700},
		{name: "should accept a directory that inherits the group", perm: os.ModeSetgid | 0700},
		{name: "should reject a directory that is open to others", perm: 0755, wantErr: "was replaced"},
		{name: "should reject a directory with content", perm: 0700, file: true, wantErr: "is not empty"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := t.TempDir()
			require.NoError(t, os.Chmod(path, tt.perm))
			if tt.file {
				require.NoError(t, os.WriteFile(filepath.Join(path, "file"), nil, 0600))
			}
			dir, err := os.OpenRoot(path)
			require.NoError(t, err)
			defer func() { _ = dir.Close() }()

			err = checkNewDir(dir)

			if tt.wantErr == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, tt.wantErr)
			}
		})
	}
}

// readerFunc is the content of the agent's library that acts while the agent writes it.
type readerFunc func(p []byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

func Test_stageMemrayLib_undoAfterFailure(t *testing.T) {
	tests := []struct {
		name     string
		original bool
		// during runs while the agent writes the new file next to the library
		during  func(lib string) error
		wantErr error
		want    []string
	}{
		{
			name:     "should keep the library of the target when the write fails",
			original: true,
			during:   func(string) error { return syscall.ENOSPC },
			wantErr:  syscall.ENOSPC,
			want:     []string{"_inject.abi3.so"},
		},
		{
			name:    "should leave no file when the write fails and the target has no library",
			during:  func(string) error { return syscall.ENOSPC },
			wantErr: syscall.ENOSPC,
		},
		{
			name:     "should leave no file when the library of the target disappears",
			original: true,
			during:   os.Remove,
			wantErr:  os.ErrNotExist,
		},
		{
			name:     "should move the library of the target back when the new file disappears",
			original: true,
			during: func(lib string) error {
				files, _ := filepath.Glob(lib + ".*.tmp")
				return os.Remove(strings.Join(files, " "))
			},
			wantErr: os.ErrNotExist,
			want:    []string{"_inject.abi3.so"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			target := newMemrayTarget(t)
			lib := target.root + target.lib
			require.NoError(t, os.MkdirAll(filepath.Dir(lib), 0755))
			if tt.original {
				require.NoError(t, os.WriteFile(lib, []byte("target library"), 0755))
			}
			src := readerFunc(func(p []byte) (int, error) {
				if err := tt.during(lib); err != nil {
					return copy(p, "agent"), err
				}
				return copy(p, "agent"), io.EOF
			})

			undo, err := stageMemrayLib(target.openRoot(t), target.lib, src)

			require.ErrorIs(t, err, tt.wantErr)
			assert.Nil(t, undo)
			assertFiles(t, filepath.Dir(lib), tt.want...)
			if len(tt.want) > 0 {
				assertContent(t, lib, "target library")
			}
		})
	}
}

func TestMemrayProfiler_severalProcesses(t *testing.T) {
	tests := []struct {
		outputType api.OutputType
		report     string
	}{
		{outputType: api.FlameGraph, report: writeFlamegraph},
		{outputType: api.Summary, report: writeText},
	}
	for _, tt := range tests {
		t.Run(string(tt.outputType), func(t *testing.T) {
			target := newMemrayTarget(t, "1000", "2000")
			t.Setenv("ROOT", target.root)
			require.NoError(t, os.WriteFile(target.rawFile("1000"), []byte("raw file of a previous run"), 0644))
			commander := &memrayCommander{root: target.root, attach: writeRawFile, report: tt.report}
			publisher := &memrayPublisher{}
			profiler := NewMemrayProfiler(commander, publisher)
			profiler.delay = 0
			profiler.targetPIDs = []string{"1000", "2000"}

			err, _ := profiler.Invoke(target.job(tt.outputType))

			require.NoError(t, err)
			assert.Len(t, publisher.files, 2)
			for _, pid := range profiler.targetPIDs {
				result := common.GetResultFile(target.tmp, api.Memray, tt.outputType, pid, 1)
				assert.Contains(t, publisher.files, result)
				assertContent(t, result, "raw "+pid)
			}
			assertFiles(t, target.root+target.tmp)
			assert.NoFileExists(t, target.root+target.lib)
			assert.Empty(t, target.stagingDirs(t))
			assert.Empty(t, memrayStages)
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
			name: "should fail when a link in place of the raw file directory leads outside the root",
			given: func(t *testing.T, target memrayTarget) {
				require.NoError(t, os.Remove(target.root+target.tmp))
				require.NoError(t, os.Symlink(target.outside, target.root+target.tmp))
			},
			wantErr: "could not remove previous raw file",
		},
		{
			name: "should fail when the raw file directory is an absolute link that stays inside the root",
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
			t.Setenv("ROOT", target.root)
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
			assert.Equal(t, tt.reports, commander.reports)
			assert.Len(t, publisher.files, published)
			assertContent(t, outsideFile, "outside")
			assertFiles(t, target.outside, "file")
			assert.Empty(t, target.stagingDirs(t))
			assert.Empty(t, memrayStages)
		})
	}
}

func Test_memrayManager_invoke_targetExitsAfterStaging(t *testing.T) {
	target := newMemrayTarget(t, "1000")
	realStageMemrayPackage := stageMemrayPackage
	t.Cleanup(func() { stageMemrayPackage = realStageMemrayPackage })
	stageMemrayPackage = func(pid string) (string, func(), error) {
		dir, cleanup, err := realStageMemrayPackage(pid)
		target.exit(t, pid)
		return dir, cleanup, err
	}
	commander := &memrayCommander{root: target.root}

	err, _ := NewMemrayProfiler(commander, &memrayPublisher{}).invoke(target.job(api.FlameGraph), "1000")

	require.NoError(t, err)
	assert.Zero(t, commander.attachs)
	assert.Empty(t, target.stagingDirs(t))
}

func Test_memrayManager_invoke_removesRawFileWhenTargetExitsDuringReport(t *testing.T) {
	target := newMemrayTarget(t, "1000")
	t.Setenv("PROC", target.proc)
	t.Setenv("ROOT", target.root)
	commander := &memrayCommander{root: target.root, attach: writeRawFile, report: writeFlamegraph + `; rm "$PROC/1000"`}

	err, _ := NewMemrayProfiler(commander, &memrayPublisher{}).invoke(target.job(api.FlameGraph), "1000")

	require.NoError(t, err)
	assert.Equal(t, 1, commander.reports)
	assertFiles(t, target.root+target.tmp)
}

func Test_memrayManager_invoke_warnsWhenRawFileIsNotRemoved(t *testing.T) {
	target := newMemrayTarget(t, "1000")
	t.Setenv("ROOT", target.root)
	t.Setenv("DIR", target.root+target.tmp)
	log.SetPrintLogs(true)
	commander := &memrayCommander{root: target.root, attach: writeRawFile, report: writeFlamegraph + `; mv "$DIR" "$DIR.moved"; touch "$DIR"`}
	realStdout := os.Stdout
	t.Cleanup(func() { os.Stdout = realStdout })
	output, err := os.Create(filepath.Join(target.outside, "log"))
	require.NoError(t, err)
	defer func() { _ = output.Close() }()
	os.Stdout = output

	err, _ = NewMemrayProfiler(commander, &memrayPublisher{}).invoke(target.job(api.FlameGraph), "1000")

	os.Stdout = realStdout
	require.NoError(t, err)
	got, err := os.ReadFile(output.Name())
	require.NoError(t, err)
	assert.Contains(t, string(got), "could not clean up "+strings.TrimPrefix(target.rawFile("1000"), target.root))
}

func Test_copyRawFileFromTarget_doesNotFollowLink(t *testing.T) {
	target := newMemrayTarget(t, "1000")
	outsideFile := filepath.Join(target.outside, "file")
	require.NoError(t, os.WriteFile(outsideFile, []byte("outside"), 0644))
	require.NoError(t, os.Symlink(outsideFile, filepath.Join(target.root, "raw")))
	local := filepath.Join(target.tmp, "raw.local")

	err := copyRawFileFromTarget("1000", "/raw", local)

	require.ErrorContains(t, err, "is not a regular file")
	assert.NoFileExists(t, local)
}
