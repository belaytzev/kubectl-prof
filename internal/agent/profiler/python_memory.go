package profiler

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/agrison/go-commons-lang/stringUtils"
	"github.com/alitto/pond"
	"github.com/josepdcs/kubectl-prof/api"
	"github.com/josepdcs/kubectl-prof/internal/agent/config"
	"github.com/josepdcs/kubectl-prof/internal/agent/job"
	"github.com/josepdcs/kubectl-prof/internal/agent/profiler/common"
	"github.com/josepdcs/kubectl-prof/internal/agent/profiler/jvm"
	"github.com/josepdcs/kubectl-prof/internal/agent/util"
	executil "github.com/josepdcs/kubectl-prof/internal/agent/util/exec"
	"github.com/josepdcs/kubectl-prof/internal/agent/util/publish"
	"github.com/josepdcs/kubectl-prof/pkg/util/file"
	"github.com/josepdcs/kubectl-prof/pkg/util/log"
	"github.com/pkg/errors"
)

const (
	memrayLocation         = "/app/memray"
	memrayDelayBetweenJobs = 2 * time.Second
	// memrayStagingPrefix is the path prefix of the staging directory in the target. The full
	// name is random, so the target cannot create the directory in advance.
	memrayStagingPrefix = "/tmp/.kubectl-prof-memray-"
	// memrayStagingEnv passes the staging directory to the patched payload of memray attach
	// (see docker/python/Dockerfile).
	memrayStagingEnv = "KUBECTL_PROF_MEMRAY_DIR"
)

// memrayPackagesDir holds one memray package per Python version in the profiling container.
// It is a var so that tests can override it.
var memrayPackagesDir = "/opt/memray"

// memrayCommand runs memray attach --aggregate inside the target's network namespace via nsenter.
// --aggregate makes the tracker write directly to a file (no TCP back-channel), which avoids
// gevent's socket monkey-patching breaking the connection.
var memrayCommand = func(commander executil.Commander, job *job.ProfilingJob, pid string, rawFileName string, stagingDir string) *exec.Cmd {
	interval := strconv.Itoa(int(job.Interval.Seconds()))
	netNs := fmt.Sprintf("/proc/%s/ns/net", pid)
	args := []string{"--net=" + netNs, "--", memrayLocation, "attach", "--aggregate", "--verbose", "-o", rawFileName, "--duration", interval, pid}
	cmd := commander.Command("nsenter", args...)
	cmd.Env = append(cmd.Environ(), memrayStagingEnv+"="+stagingDir)
	return cmd
}

// libpythonRe matches lines in /proc/<pid>/maps that reference a libpython3.XX shared library.
var libpythonRe = regexp.MustCompile(`libpython(3\.\d+)`)

// pythonBinaryVersionRe extracts a version like "3.11" from a Python binary name (e.g. python3.11).
var pythonBinaryVersionRe = regexp.MustCompile(`python(3\.\d+)`)

// detectTargetPythonVersion determines the Python minor version of the target process.
// Primary: reads /proc/<pid>/maps to find the loaded libpython3.XX shared library.
// Fallback: resolves /proc/<pid>/exe symlink and checks if the binary name contains a version.
// Returns a string like "3.10", "3.11", "3.12", "3.13".
// Exposed as a package-level var so tests can override it.
var detectTargetPythonVersion = func(pid string) (string, error) {
	// Primary: read /proc/<pid>/maps for libpython reference.
	mapsPath := fmt.Sprintf("/proc/%s/maps", pid)
	mapsData, err := os.ReadFile(mapsPath)
	if err == nil {
		if m := libpythonRe.FindSubmatch(mapsData); m != nil {
			return string(m[1]), nil
		}
	}

	// Fallback: resolve /proc/<pid>/exe and extract version from binary name.
	exePath := fmt.Sprintf("/proc/%s/exe", pid)
	target, err := os.Readlink(exePath)
	if err == nil {
		base := filepath.Base(target)
		if m := pythonBinaryVersionRe.FindStringSubmatch(base); m != nil {
			return m[1], nil
		}
	}

	return "", fmt.Errorf("could not detect Python version for PID %s: no libpython in /proc/%s/maps and binary name has no version (statically-linked Python not supported)", pid, pid)
}

// targetRootPath returns the path of the target's root directory. Exposed as a package-level var
// so tests can use a temporary directory as the root.
var targetRootPath = func(pid string) string {
	return fmt.Sprintf("/proc/%s/root", pid)
}

// targetUID returns the filesystem user ID of the target process.
// Exposed as a package-level var so tests can override it.
var targetUID = jvm.TargetUID

// nameInRoot turns an absolute path of the target into the relative name that os.Root expects.
// A directory of the path that is an absolute link (for example /tmp -> /var/tmp) is an error,
// even if it stays inside the container: os.Root does not follow absolute links.
func nameInRoot(path string) string {
	return strings.TrimPrefix(path, "/")
}

// withUndoError adds the error of a failed undo step to err.
func withUndoError(err error, undoErr error) error {
	if undoErr == nil {
		return err
	}
	return fmt.Errorf("%w (undo failed: %s)", err, undoErr)
}

// chownMemrayDir gives dir to the user uid of the target. Exposed as a package-level var so tests
// can run without root.
var chownMemrayDir = func(dir *os.Root, uid int) error {
	return dir.Chown(".", uid, -1)
}

// stageMemrayLib puts the content of src at path under root and returns a function that reverts
// this. It moves an existing file aside and never writes to it, because a process of the target
// may have it mapped. If the agent is killed before the revert, the original stays next to path
// as *.orig. It also stays there if another agent has replaced the file at path: the revert then
// changes nothing, because it could put the library of an agent over the original.
func stageMemrayLib(root *os.Root, path string, src io.Reader) (undo func() error, err error) {
	name := nameInRoot(path)
	if err := root.MkdirAll(filepath.Dir(name), 0755); err != nil {
		return nil, err
	}
	info, err := root.Lstat(name)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	exists := err == nil
	if exists && !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file (%s)", path, info.Mode())
	}

	unique := name + "." + rand.Text()
	staged, backup := unique+".tmp", unique+".orig"
	stagedInfo, err := file.CreateInRoot(root, staged, src, 0755)
	if err != nil {
		return nil, err
	}
	// The open file keeps its inode number in use. Otherwise a file that replaces the staged one
	// could get the same number, and undo would take it for the staged file.
	held, err := root.OpenFile(staged, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, withUndoError(err, root.Remove(staged))
	}
	defer func() {
		if err != nil {
			_ = held.Close()
		}
	}()
	if exists {
		if err := root.Rename(name, backup); err != nil {
			return nil, withUndoError(err, root.Remove(staged))
		}
	}
	undo = func() error {
		defer func() { _ = held.Close() }()
		current, err := root.Lstat(name)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		replaced := err == nil && !os.SameFile(stagedInfo, current)
		switch {
		case replaced && exists:
			return fmt.Errorf("%s was replaced after staging, the original stays at /%s", path, backup)
		case replaced:
			return fmt.Errorf("%s was replaced after staging", path)
		case exists:
			return root.Rename(backup, name)
		default:
			return root.Remove(name)
		}
	}
	if err := root.Rename(staged, name); err != nil {
		if exists {
			err = withUndoError(err, undo())
		}
		return nil, withUndoError(err, root.Remove(staged))
	}
	return undo, nil
}

// stageMemrayDir copies the src directory into a new directory under root, at path. Only the
// user uid of the target can open the new directory.
func stageMemrayDir(root *os.Root, path string, src string, uid int) (undo func() error, err error) {
	name := nameInRoot(path)
	if err := root.MkdirAll(filepath.Dir(name), 0755); err != nil {
		return nil, err
	}
	if err := root.Mkdir(name, 0700); err != nil {
		return nil, err
	}
	undo = func() error { return root.RemoveAll(name) }
	if err := fillMemrayDir(root, name, src, uid); err != nil {
		return nil, withUndoError(err, undo())
	}
	return undo, nil
}

func fillMemrayDir(root *os.Root, name string, src string, uid int) error {
	dir, err := root.OpenRoot(name)
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	if err := checkNewDir(dir); err != nil {
		return err
	}
	if err := file.CopyDir(src, dir); err != nil {
		return err
	}
	return chownMemrayDir(dir, uid)
}

// stageRawFile removes the raw file of a previous run from path under root. The returned function
// removes the raw file that the tracker writes there.
func stageRawFile(root *os.Root, path string) (undo func() error, err error) {
	undo = func() error {
		if err := root.Remove(nameInRoot(path)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	return undo, undo()
}

// checkNewDir verifies that dir is the directory that the agent has just created. In a /tmp
// without the sticky bit, the target can replace it before the agent opens it. The agent would
// then give another directory of the container to the target's user.
func checkNewDir(dir *os.Root) error {
	f, err := dir.Open(".")
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(stat.Uid) != os.Geteuid() || info.Mode().Perm() != 0700 {
		return fmt.Errorf("%s was replaced after its creation", dir.Name())
	}
	if _, err := f.Readdirnames(1); err != io.EOF {
		return fmt.Errorf("%s is not empty after its creation", dir.Name())
	}
	return nil
}

// memrayStage is a file or a directory staged in the target and shared by several PIDs.
type memrayStage struct {
	refs int
	path string
	root *os.Root
	undo func() error
}

// revertMemrayStage reverts the stage for key once: a later call for the same stage does nothing.
// The caller holds memrayStagesMu.
func revertMemrayStage(key string, s *memrayStage) {
	if memrayStages[key] != s {
		return
	}
	delete(memrayStages, key)
	if err := s.undo(); err != nil {
		log.WarningLogLn(fmt.Sprintf("could not clean up %s in the target (it may remain staged): %s", s.path, err))
	}
	_ = s.root.Close()
}

// closeMemrayStages reverts all stages and makes new ones fail. On SIGTERM, the agent exits right
// after CleanUp, so the deferred releases do not run and nobody would revert a new stage.
func closeMemrayStages() {
	memrayStagesMu.Lock()
	defer memrayStagesMu.Unlock()
	memrayStagesClosed = true
	for key, s := range memrayStages {
		revertMemrayStage(key, s)
	}
}

// Multiple PIDs from the same container share a mount namespace, so path under each PID's root is
// the same physical file. The stages are ref-counted by key: the first caller stages the files,
// subsequent callers increment the counter, and the last release reverts the staging. The revert
// goes through the root that the first caller opened, which stays valid after that PID exits.
var (
	memrayStagesMu     sync.Mutex
	memrayStages       = map[string]*memrayStage{}
	memrayStagesClosed bool
)

// acquireMemrayStage returns the path of the stage for key and a function that releases it.
// It calls stage with path only if no other PID holds the stage.
func acquireMemrayStage(pid string, key string, path string, stage func(root *os.Root, path string) (func() error, error)) (string, func(), error) {
	memrayStagesMu.Lock()
	defer memrayStagesMu.Unlock()
	if memrayStagesClosed {
		return "", nil, fmt.Errorf("could not stage %s: the agent is stopping", path)
	}
	s := memrayStages[key]
	if s == nil {
		root, err := os.OpenRoot(targetRootPath(pid))
		if err != nil {
			return "", nil, fmt.Errorf("could not open target root: %w", err)
		}
		undo, err := stage(root, path)
		if err != nil {
			_ = root.Close()
			return "", nil, fmt.Errorf("could not stage %s under %s: %w", path, root.Name(), err)
		}
		s = &memrayStage{path: path, root: root, undo: undo}
		memrayStages[key] = s
	}
	s.refs++

	return s.path, func() {
		memrayStagesMu.Lock()
		defer memrayStagesMu.Unlock()
		s.refs--
		if s.refs == 0 {
			revertMemrayStage(key, s)
		}
	}, nil
}

// locateMemrayLib returns the path of _inject.abi3.so in the agent's memray installation.
// Exposed as a package-level var so tests can run without memray.
var locateMemrayLib = func() (string, error) {
	out, err := exec.Command("python3", "-c",
		"import memray, pathlib\n"+
			"print(pathlib.Path(memray.__file__).parent / '_inject.abi3.so')").Output()
	if err != nil {
		return "", fmt.Errorf("could not locate memray inject library: %w", err)
	}
	libSrc := strings.TrimSpace(string(out))
	if libSrc == "" {
		return "", fmt.Errorf("could not locate memray inject library: empty output")
	}
	return libSrc, nil
}

// stageMemrayPackage stages the version-matched memray package and _inject.abi3.so into the
// target container's filesystem. The full package is copied to a new directory in /tmp, which
// the patched payload adds to sys.path, and _inject.abi3.so is placed at its agent-install path
// so gdb's dlopen() can find it. Returns the package directory and a cleanup function.
//
// PIDs share the package directory only if they have the same Python version and the same user,
// because the directory is closed to other users.
var stageMemrayPackage = func(pid string) (string, func(), error) {
	// Detect target Python version to select the correct memray build.
	pyVersion, err := detectTargetPythonVersion(pid)
	if err != nil {
		return "", nil, fmt.Errorf("could not detect target Python version for memray staging: %w", err)
	}
	uid, err := targetUID(pid)
	if err != nil {
		return "", nil, fmt.Errorf("could not detect target user for memray staging: %w", err)
	}
	libSrc, err := locateMemrayLib()
	if err != nil {
		return "", nil, err
	}
	libData, err := os.ReadFile(libSrc)
	if err != nil {
		return "", nil, fmt.Errorf("could not read %s: %w", libSrc, err)
	}

	_, releaseLib, err := acquireMemrayStage(pid, libSrc, libSrc, func(root *os.Root, path string) (func() error, error) {
		return stageMemrayLib(root, path, bytes.NewReader(libData))
	})
	if err != nil {
		return "", nil, err
	}
	dirKey := fmt.Sprintf("%s uid %d", pyVersion, uid)
	dir, releaseDir, err := acquireMemrayStage(pid, dirKey, memrayStagingPrefix+rand.Text(), func(root *os.Root, path string) (func() error, error) {
		return stageMemrayDir(root, path, filepath.Join(memrayPackagesDir, pyVersion), uid)
	})
	if err != nil {
		releaseLib()
		return "", nil, err
	}

	return dir, func() {
		releaseDir()
		releaseLib()
	}, nil
}

// pidExists checks whether a process with the given PID still exists by stat-ing /proc/<pid>.
// Returns false only when the error is definitively "not exist"; any other error (EACCES,
// transient procfs failure) returns true so that callers do not incorrectly skip a live PID.
// Exposed as a package-level var so tests can override it.
var pidExists = func(pid string) bool {
	_, err := os.Stat(fmt.Sprintf("/proc/%s", pid))
	if err == nil {
		return true
	}
	return !os.IsNotExist(err)
}

// openRegularInTarget opens an existing regular file under the target's root for reading.
// A symbolic link in place of the file is an error: os.Root follows links that stay inside the
// root, even with O_NOFOLLOW. O_NONBLOCK keeps the open from hanging if the file is swapped for
// a FIFO after the check.
func openRegularInTarget(pid string, path string) (*os.File, error) {
	root, err := os.OpenRoot(targetRootPath(pid))
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	want, err := root.Lstat(nameInRoot(path))
	if err != nil {
		return nil, err
	}
	if !want.Mode().IsRegular() {
		return nil, fmt.Errorf("%s under %s is not a regular file (%s)", path, root.Name(), want.Mode())
	}
	f, err := root.OpenFile(nameInRoot(path), os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	got, err := f.Stat()
	if err == nil && !os.SameFile(want, got) {
		err = fmt.Errorf("%s under %s changed while it was opened", path, root.Name())
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

// checkRawFile verifies that the raw file exists in the target and is a regular file. Exposed as
// a package-level var so tests can override it without requiring /proc filesystem access.
var checkRawFile = func(pid string, rawFileName string) error {
	f, err := openRegularInTarget(pid, rawFileName)
	if err != nil {
		return err
	}
	return f.Close()
}

// MemrayProfiler profiles Python processes using Memray memory profiler.
type MemrayProfiler struct {
	targetPIDs []string
	delay      time.Duration
	MemrayManager
}

// MemrayManager abstracts the inner profiling operations so they can be mocked in tests.
type MemrayManager interface {
	invoke(*job.ProfilingJob, string) (error, time.Duration)
}

type memrayManager struct {
	commander executil.Commander
	publisher publish.Publisher
}

func NewMemrayProfiler(commander executil.Commander, publisher publish.Publisher) *MemrayProfiler {
	return &MemrayProfiler{
		delay: memrayDelayBetweenJobs,
		MemrayManager: &memrayManager{
			commander: commander,
			publisher: publisher,
		},
	}
}

func (p *MemrayProfiler) SetUp(job *job.ProfilingJob) error {
	if stringUtils.IsNotBlank(job.PID) {
		p.targetPIDs = []string{job.PID}
		return nil
	}
	pids, err := util.GetCandidatePIDs(job)
	if err != nil {
		return err
	}
	log.DebugLogLn(fmt.Sprintf("The PIDs to be profiled: %s", pids))
	p.targetPIDs = pids

	return nil
}

func (p *MemrayProfiler) Invoke(job *job.ProfilingJob) (error, time.Duration) {
	start := time.Now()

	pool := pond.New(len(p.targetPIDs), 0, pond.MinWorkers(len(p.targetPIDs)))
	defer pool.StopAndWait()

	// create a task group associated to a context
	group, _ := pool.GroupContext(context.Background())

	// submit tasks to profile
	for _, pid := range p.targetPIDs {
		pid := pid
		group.Submit(func() error {
			err, _ := p.invoke(job, pid)
			return err
		})
		// wait a bit between jobs for not overloading the system
		time.Sleep(p.delay)
	}

	// wait for all tasks to finish
	err := group.Wait()

	return err, time.Since(start)
}

// waitForProfilingInterval waits for the profiling interval to elapse, emitting periodic
// heartbeat events to keep the log stream alive through proxies/load balancers.
// If heartbeatInterval is zero or negative the default of 30 seconds is used.
func waitForProfilingInterval(interval, heartbeatInterval time.Duration) {
	if heartbeatInterval <= 0 {
		heartbeatInterval = 30 * time.Second
	}
	remaining := interval
	for remaining > 0 {
		sleep := heartbeatInterval
		if remaining < sleep {
			sleep = remaining
		}
		time.Sleep(sleep)
		remaining -= sleep
		if remaining > 0 {
			_ = log.EventLn(api.Progress, &api.ProgressData{Time: time.Now(), Stage: api.Profiling})
		}
	}
}

func (p *memrayManager) invoke(job *job.ProfilingJob, pid string) (error, time.Duration) {
	start := time.Now()

	var out bytes.Buffer
	var stderr bytes.Buffer

	// Stage the memray package and _inject.abi3.so into the target container's filesystem.
	// Staging is required for profiling — without it, gdb injection and import memray will fail.
	stagingDir, cleanup, err := stageMemrayPackage(pid)
	if err != nil {
		// The PID may have exited between discovery and staging — if the process is gone,
		// skip it rather than failing the entire profiling run.
		if !pidExists(pid) {
			log.WarningLogLn(fmt.Sprintf("PID %s no longer exists during staging, skipping: %s", pid, err))
			return nil, time.Since(start)
		}
		return fmt.Errorf("could not stage memray package for PID %s: %w", pid, err), time.Since(start)
	}
	defer cleanup()

	// intermediate raw binary file (not a user-facing output type, so built directly)
	rawFileName := filepath.Join(common.TmpDir(), fmt.Sprintf("%smemray-raw-%s-%d.bin", config.ProfilingPrefix, pid, job.Iteration))

	// The tracker (--aggregate) writes the raw file to its own /tmp (target's mount namespace).
	// Clean both locations before running to avoid "file exists" errors from prior runs.
	_ = file.Remove(rawFileName)
	_, removeRawFile, err := acquireMemrayStage(pid, rawFileName, rawFileName, stageRawFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			log.WarningLogLn(fmt.Sprintf("PID %s no longer exists, skipping: %s", pid, err))
			return nil, time.Since(start)
		}
		return errors.Wrapf(err, "could not remove previous raw file for PID %s", pid), time.Since(start)
	}
	defer removeRawFile()

	cmd := memrayCommand(p.commander, job, pid, rawFileName, stagingDir)
	cmd.Stdout = &out
	cmd.Stderr = &stderr
	err = cmd.Run()
	if err != nil {
		stderrStr := stderr.String()
		// The PID may have exited between discovery and attach — skip it rather than
		// failing the entire profiling run. Restrict "No such file or directory" to
		// errors that reference the PID-specific /proc/<pid>/ path so that unrelated
		// failures (e.g. missing /app/memray binary) are not silently swallowed.
		if (strings.Contains(stderrStr, "No such file or directory") && strings.Contains(stderrStr, fmt.Sprintf("/proc/%s/", pid))) ||
			strings.Contains(stderrStr, "No such process") {
			log.WarningLogLn(fmt.Sprintf("PID %s no longer exists, skipping: %s", pid, strings.TrimSpace(stderrStr)))
			return nil, time.Since(start)
		}
		// memray returns "An unexpected error occurred" when gdb injection fails (e.g. the process
		// was already injected in a previous session and can't be re-attached). Skip rather than
		// aborting all other PIDs; verbose output above will show the real gdb reason.
		if strings.Contains(stderrStr, "An unexpected error occurred") {
			log.WarningLogLn(fmt.Sprintf("PID %s could not be attached (already injected or gdb failure), skipping: %s", pid, strings.TrimSpace(stderrStr)))
			return nil, time.Since(start)
		}
		return errors.Wrapf(err, "could not launch profiler: %s", stderrStr), time.Since(start)
	}

	// memray attach exits immediately after injecting the tracker thread into the target process.
	// The tracker runs independently inside the target for job.Interval duration and writes the
	// output file to the target's filesystem. Wait for it to finish before reading the file.
	// Emit periodic heartbeat events to keep the log stream alive through proxies/load balancers.
	log.DebugLogLn(fmt.Sprintf("tracker injected for PID %s; waiting %v for profiling to complete", pid, job.Interval))
	waitForProfilingInterval(job.Interval, job.HeartbeatInterval)

	// Verify the tracker actually produced a raw file before attempting report generation.
	// The tracker may have crashed or the target process may have exited mid-profile.
	if err := checkRawFile(pid, rawFileName); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			log.WarningLogLn(fmt.Sprintf("raw file %s not found for PID %s after profiling interval (target may have exited): %s", rawFileName, pid, err))
			return nil, time.Since(start)
		}
		return errors.Wrapf(err, "could not open raw file for PID %s", pid), time.Since(start)
	}

	// The raw file was written by the target's native memray tracker into the target's /tmp.
	// Copy it to the agent's local /tmp and run the report command locally using the agent's
	// own memray installation — no need to enter the target's mount namespace.
	resultFileName := common.GetResultFile(common.TmpDir(), job.Tool, job.OutputType, pid, job.Iteration)
	log.DebugLogLn(fmt.Sprintf("generating report for PID %s locally in agent container", pid))
	err = handleReport(p.commander, job, pid, rawFileName, resultFileName)
	if err != nil {
		log.ErrorLogLn(fmt.Sprintf("could not generate report (PID: %s): %s", pid, err.Error()))
		return err, time.Since(start)
	}

	return p.publisher.Do(job.Compressor, resultFileName, job.OutputType), time.Since(start)
}

// copyRawFileFromTarget copies the raw profiling data from the target's filesystem
// (via /proc/<pid>/root/...) to a local path in the agent container.
// Exposed as a package-level var so tests can override it.
var copyRawFileFromTarget = func(pid, src, dst string) error {
	in, err := openRegularInTarget(pid, src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	if closeErr := out.Close(); err == nil {
		err = closeErr
	}
	return err
}

// handleReport copies the raw profiling data from the target's filesystem to the agent's
// local /tmp, then runs the memray report command locally using the agent's own memray
// installation. This avoids entering the target's mount namespace for report generation.
// Exposed as a package-level var so tests can override it.
var handleReport = func(commander executil.Commander, job *job.ProfilingJob, pid string, rawFileName string, resultFileName string) error {
	// Copy raw file from target's filesystem to agent's local /tmp.
	localRawFile := rawFileName + ".local"
	if err := copyRawFileFromTarget(pid, rawFileName, localRawFile); err != nil {
		return err
	}
	defer func(f string) {
		err := file.Remove(f)
		if err != nil {
			log.WarningLogLn(fmt.Sprintf("could not remove local raw file %s: %s", f, err))
		}
	}(localRawFile)

	var out bytes.Buffer
	var stderr bytes.Buffer

	switch job.OutputType {
	case api.FlameGraph:
		localOutput := localRawFile + ".html"
		args := []string{"-m", "memray", "flamegraph", localRawFile, "-o", localOutput}
		cmd := commander.Command("python3", args...)
		cmd.Stdout = &out
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			return errors.Wrapf(err, "could not generate flamegraph: %s", stderr.String())
		}
		if _, err := file.Copy(localOutput, resultFileName); err != nil {
			return errors.Wrapf(err, "could not copy flamegraph output to %s", resultFileName)
		}
		_ = file.Remove(localOutput)
		return nil

	case api.Summary:
		args := []string{"-m", "memray", string(job.OutputType), localRawFile}
		cmd := commander.Command("python3", args...)
		cmd.Stdout = &out
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			return errors.Wrapf(err, "could not generate %s report: %s", string(job.OutputType), stderr.String())
		}
		return os.WriteFile(resultFileName, out.Bytes(), 0600)

	default:
		return fmt.Errorf("unsupported output type for memray: %s", job.OutputType)
	}
}

func (p *MemrayProfiler) CleanUp(*job.ProfilingJob) error {
	closeMemrayStages()
	file.RemoveAll(common.TmpDir(), config.ProfilingPrefix)

	return nil
}
