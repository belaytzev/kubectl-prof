package profiler

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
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
)

// memrayCommand runs memray attach --aggregate inside the target's network namespace via nsenter.
// --aggregate makes the tracker write directly to a file (no TCP back-channel), which avoids
// gevent's socket monkey-patching breaking the connection.
var memrayCommand = func(commander executil.Commander, job *job.ProfilingJob, pid string, rawFileName string) *exec.Cmd {
	interval := strconv.Itoa(int(job.Interval.Seconds()))
	netNs := fmt.Sprintf("/proc/%s/ns/net", pid)
	args := []string{"--net=" + netNs, "--", memrayLocation, "attach", "--aggregate", "--verbose", "-o", rawFileName, "--duration", interval, pid}
	return commander.Command("nsenter", args...)
}

// targetRootPath returns the path of the target's root directory. Exposed as a package-level var
// so tests can use a temporary directory as the root.
var targetRootPath = func(pid string) string {
	return fmt.Sprintf("/proc/%s/root", pid)
}

// nameInRoot turns an absolute path of the target into the relative name that os.Root expects.
func nameInRoot(path string) string {
	return strings.TrimPrefix(path, "/")
}

// openRegularInRoot opens an existing regular file under root. A symbolic link in place of the
// file is an error: os.Root follows links that stay inside the root, even with O_NOFOLLOW.
// O_NONBLOCK keeps the open from hanging if the file is swapped for a FIFO after the check.
func openRegularInRoot(root *os.Root, path string, flag int) (*os.File, error) {
	want, err := root.Lstat(nameInRoot(path))
	if err != nil {
		return nil, err
	}
	if !want.Mode().IsRegular() {
		return nil, fmt.Errorf("%s under %s is not a regular file (%s)", path, root.Name(), want.Mode())
	}
	f, err := root.OpenFile(nameInRoot(path), flag|syscall.O_NONBLOCK, 0)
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

// writeInRoot writes data to path under root: into the existing regular file, or into a new
// file that must not exist yet.
func writeInRoot(root *os.Root, path string, data []byte, exists bool) error {
	var f *os.File
	var err error
	if exists {
		f, err = openRegularInRoot(root, path, os.O_WRONLY)
	} else {
		f, err = root.OpenFile(nameInRoot(path), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0755)
	}
	if err != nil {
		return err
	}
	if err = f.Truncate(0); err == nil {
		_, err = f.Write(data)
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	return err
}

// stageInRoot writes data to path under root and returns the previous content, if there was any.
func stageInRoot(root *os.Root, path string, data []byte) (oldData []byte, hadOrig bool, err error) {
	if err := root.MkdirAll(nameInRoot(filepath.Dir(path)), 0755); err != nil {
		return nil, false, err
	}
	old, err := openRegularInRoot(root, path, os.O_RDONLY)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, writeInRoot(root, path, data, false)
	}
	if err != nil {
		return nil, false, err
	}
	defer old.Close()
	oldData, err = io.ReadAll(old)
	if err != nil {
		return nil, false, err
	}
	return oldData, true, writeInRoot(root, path, data, true)
}

// removeInTarget removes path under the target's root. A missing file is not an error, but a
// missing root is: it means that the target has exited.
func removeInTarget(pid string, path string) error {
	root, err := os.OpenRoot(targetRootPath(pid))
	if err != nil {
		return err
	}
	defer root.Close()
	if err := root.Remove(nameInRoot(path)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// locateMemrayLib returns the path of memray's inject library in the profiling container.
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

// stageMemrayLib copies memray's _inject.abi3.so from the profiling container into the target
// container's filesystem at its exact same path so that gdb's dlopen() call (which runs in the
// target's mount namespace) can find our version of the library.
// Only _inject.abi3.so is staged; the target's native _memray.cpython-*.so is intentionally
// left untouched so the tracker writes a file in the target's format (read back via nsenter).
// Returns a cleanup function that restores the original file (or removes the staged one).
//
// Multiple PIDs from the same container share a mount namespace, so libSrc under each PID's root
// is the same physical file. The staging state is ref-counted by libSrc: the first caller stages
// the file and saves the original; subsequent callers for the same libSrc increment the counter
// without re-reading. The last cleanup decrements to zero and performs the actual restore/remove
// through the root that the first caller opened, which stays valid after that PID exits.
var (
	stageMemrayLibMu        sync.Mutex
	stageMemrayLibRefs      = map[string]int{}
	stageMemrayLibOriginals = map[string][]byte{}
	stageMemrayLibHadOrig   = map[string]bool{}
	stageMemrayLibRoots     = map[string]*os.Root{}
)

var stageMemrayLib = func(pid string) (func(), error) {
	libSrc, err := locateMemrayLib()
	if err != nil {
		return nil, err
	}

	data, err := os.ReadFile(libSrc)
	if err != nil {
		return nil, fmt.Errorf("could not read %s: %w", libSrc, err)
	}

	stageMemrayLibMu.Lock()
	defer stageMemrayLibMu.Unlock()
	if stageMemrayLibRefs[libSrc] == 0 {
		// First reference: save original and stage the file.
		root, err := os.OpenRoot(targetRootPath(pid))
		if err != nil {
			return nil, fmt.Errorf("could not open target root: %w", err)
		}
		oldData, hadOrig, err := stageInRoot(root, libSrc, data)
		if err != nil {
			_ = root.Close()
			return nil, fmt.Errorf("could not stage %s under %s: %w", libSrc, root.Name(), err)
		}
		stageMemrayLibHadOrig[libSrc] = hadOrig
		stageMemrayLibOriginals[libSrc] = oldData
		stageMemrayLibRoots[libSrc] = root
	}
	stageMemrayLibRefs[libSrc]++

	return func() {
		stageMemrayLibMu.Lock()
		defer stageMemrayLibMu.Unlock()
		stageMemrayLibRefs[libSrc]--
		if stageMemrayLibRefs[libSrc] == 0 {
			root := stageMemrayLibRoots[libSrc]
			var err error
			if stageMemrayLibHadOrig[libSrc] {
				err = writeInRoot(root, libSrc, stageMemrayLibOriginals[libSrc], true)
			} else {
				err = root.Remove(nameInRoot(libSrc))
			}
			if err != nil {
				log.WarningLogLn(fmt.Sprintf("could not restore memray inject library %s (library may remain staged): %s", libSrc, err))
			}
			_ = root.Close()
			delete(stageMemrayLibRefs, libSrc)
			delete(stageMemrayLibOriginals, libSrc)
			delete(stageMemrayLibHadOrig, libSrc)
			delete(stageMemrayLibRoots, libSrc)
		}
	}, nil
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

func (p *memrayManager) invoke(job *job.ProfilingJob, pid string) (error, time.Duration) {
	start := time.Now()

	var out bytes.Buffer
	var stderr bytes.Buffer

	// Stage _inject.abi3.so into the target container's filesystem so that gdb's dlopen()
	// call (which runs in the target's mount namespace) can find the library.
	cleanup, err := stageMemrayLib(pid)
	if err != nil {
		log.WarningLogLn(fmt.Sprintf("could not stage memray inject library for PID %s: %s (profiling may fail)", pid, err))
	} else {
		defer cleanup()
	}

	// intermediate raw binary file (not a user-facing output type, so built directly)
	rawFileName := filepath.Join(common.TmpDir(), fmt.Sprintf("%smemray-raw-%s-%d.bin", config.ProfilingPrefix, pid, job.Iteration))

	// The tracker (--aggregate) writes the raw file to its own /tmp (target's mount namespace).
	// Clean both locations before running to avoid "file exists" errors from prior runs.
	_ = os.Remove(rawFileName)
	if err := removeInTarget(pid, rawFileName); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			log.WarningLogLn(fmt.Sprintf("PID %s no longer exists, skipping: %s", pid, err))
			return nil, time.Since(start)
		}
		return errors.Wrapf(err, "could not remove previous raw file for PID %s", pid), time.Since(start)
	}

	cmd := memrayCommand(p.commander, job, pid, rawFileName)
	cmd.Stdout = &out
	cmd.Stderr = &stderr
	err = cmd.Run()
	log.DebugLogLn(fmt.Sprintf("memray attach stdout (PID %s): %q", pid, out.String()))
	log.DebugLogLn(fmt.Sprintf("memray attach stderr (PID %s): %q", pid, stderr.String()))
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
	heartbeatInterval := job.HeartbeatInterval
	if heartbeatInterval <= 0 {
		heartbeatInterval = 30 * time.Second
	}
	remaining := job.Interval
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

	// Verify the tracker actually produced a raw file before attempting report generation.
	// The tracker may have crashed or the target process may have exited mid-profile.
	// Open the root again: a root kept from before the interval would hide that the target exited.
	var rawFile *os.File
	root, err := os.OpenRoot(targetRootPath(pid))
	if err == nil {
		defer root.Close()
		rawFile, err = openRegularInRoot(root, rawFileName, os.O_RDONLY)
	}
	if errors.Is(err, os.ErrNotExist) {
		log.WarningLogLn(fmt.Sprintf("raw file %s not found for PID %s after profiling interval (target may have exited): %s", rawFileName, pid, err))
		return nil, time.Since(start)
	}
	if err != nil {
		return errors.Wrapf(err, "could not open raw file for PID %s", pid), time.Since(start)
	}
	defer rawFile.Close()

	// The raw file was written by the target's native memray tracker into the target's /tmp.
	// Run the report command inside the target's mount namespace so the same memray version
	// is used for both writing and reading — avoiding format incompatibility errors.
	resultFileName := common.GetResultFile(common.TmpDir(), job.Tool, job.OutputType, pid, job.Iteration)
	log.DebugLogLn(fmt.Sprintf("generating report for PID %s via target mount namespace", pid))
	err = handleReportInMountNs(p.commander, job, pid, rawFile, resultFileName)
	_ = root.Remove(nameInRoot(rawFileName))
	if err != nil {
		log.ErrorLogLn(fmt.Sprintf("could not generate report (PID: %s): %s", pid, err.Error()))
		return err, time.Since(start)
	}

	return p.publisher.Do(job.Compressor, resultFileName, job.OutputType), time.Since(start)
}

// handleReportInMountNs runs the memray report command inside the target's mount namespace
// (via nsenter --mount) so the target's own Python/memray installation is used. This avoids
// format incompatibility when the target has a different memray version than the profiling container.
// The command gets the raw file and the flamegraph output as inherited file descriptors, so it
// resolves no path that the target controls and writes no file into the target.
// Exposed as a package-level var so tests can override it without /proc filesystem access.
var handleReportInMountNs = func(commander executil.Commander, job *job.ProfilingJob, pid string, rawFile *os.File, resultFileName string) error {
	// exec.Cmd.ExtraFiles start at descriptor 3.
	const rawFd, resultFd = "/proc/self/fd/3", "/proc/self/fd/4"

	mntNs := fmt.Sprintf("/proc/%s/ns/mnt", pid)

	var out bytes.Buffer
	var stderr bytes.Buffer

	pidNs := fmt.Sprintf("/proc/%s/ns/pid", pid)

	switch job.OutputType {
	case api.FlameGraph:
		result, err := os.OpenFile(resultFileName, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
		if err != nil {
			return err
		}
		defer result.Close()
		// Enter both mount and PID namespaces: mount so python3 uses the target's memray
		// installation, PID so /proc/self resolves correctly within the target's procfs.
		// memray needs --force because the output descriptor already exists.
		args := []string{"--mount=" + mntNs, "--pid=" + pidNs, "--", "python3", "-m", "memray", "flamegraph", "--force", rawFd, "-o", resultFd}
		cmd := commander.Command("nsenter", args...)
		cmd.ExtraFiles = []*os.File{rawFile, result}
		cmd.Stdout = &out
		cmd.Stderr = &stderr
		log.DebugLogLn("nsenter " + strings.Join(args, " "))
		if err := cmd.Run(); err != nil {
			return errors.Wrapf(err, "could not generate flamegraph in target namespace: %s", stderr.String())
		}
		return nil

	case api.Summary, api.Tree:
		args := []string{"--mount=" + mntNs, "--pid=" + pidNs, "--", "python3", "-m", "memray", string(job.OutputType), rawFd}
		cmd := commander.Command("nsenter", args...)
		cmd.ExtraFiles = []*os.File{rawFile}
		cmd.Stdout = &out
		cmd.Stderr = &stderr
		log.DebugLogLn("nsenter " + strings.Join(args, " "))
		if err := cmd.Run(); err != nil {
			return errors.Wrapf(err, "could not generate %s report in target namespace: %s", string(job.OutputType), stderr.String())
		}
		return os.WriteFile(resultFileName, out.Bytes(), 0600)

	default:
		return fmt.Errorf("unsupported output type for memray: %s", job.OutputType)
	}
}

func (p *MemrayProfiler) CleanUp(*job.ProfilingJob) error {
	file.RemoveAll(common.TmpDir(), config.ProfilingPrefix)

	return nil
}
