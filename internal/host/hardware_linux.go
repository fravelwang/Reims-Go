//go:build linux

package host

// Linux host inspection. The upstream project is Windows-first: everything in
// stubs_hardware_other.go is a placeholder that returns zero values, which is
// why the Engine page showed "0 GB free", "—" for memory and no GPUs. This file
// gives the same Report real Linux answers so the UI is truthful.

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Nwflower/reims-go/internal/i18n"
)

// Inspect reports what the host actually has.
func Inspect(dataRoot string) Report {
	displays := probeDisplays()
	primary := PrimaryDisplayOf(displays)
	presets, rec := RecommendDisplayPresets(primary)

	totalGB, availGB, usedPct, memKnown := linuxMemory()
	physical := linuxPhysicalCores()

	report := Report{
		OS:                    runtime.GOOS,
		Arch:                  runtime.GOARCH,
		LogicalCPUs:           runtime.NumCPU(),
		PhysicalCores:         physical,
		CPUTopology:           DefaultCPUTopology(runtime.NumCPU()),
		DataRoot:              dataRoot,
		Timezone:              DetectHostTimezone(),
		DeepBackingChains:     InspectVMDiskChains(dataRoot),
		WHPX:                  linuxHypervisorState(),
		Displays:              displays,
		PrimaryDisplay:        primary,
		RecommendedResolution: rec,
		DisplayPresets:        presets,
		ProcessorScheduling:   probeProcessorScheduling(),
		Audio:                 cachedAudioProbe(),
		TotalRAMGB:            totalGB,
		AvailRAMGB:            availGB,
		MemoryLoadPct:         usedPct,
		MemoryUsageKnown:      memKnown,
		CommitAvailGB:         availGB,
		CommitLimitGB:         totalGB,
	}

	if free, ok := FreeDiskBytesAt(dataRoot); ok {
		report.FreeDiskGB = float64(free) / (1 << 30)
	}

	gpus, err := cachedVulkanProbe()
	if err != nil {
		report.VulkanProbeError = err.Error()
	}
	report.GPUs = gpus
	if len(gpus) > 0 {
		best := gpus[0]
		for _, g := range gpus[1:] {
			if g.Kind == GPUDiscrete && best.Kind != GPUDiscrete {
				best = g
			}
		}
		report.RecommendedGPU = &best
	}

	inspectPlatformResources(&report)
	return report
}

// linuxHypervisorState maps KVM availability onto the enum the UI understands.
// A missing /dev/kvm means the module is not loaded (or the host cannot
// virtualize); an unreadable one is almost always the kvm group, so the two
// cases get different states instead of a blanket "unsupported".
func linuxHypervisorState() WHPXState {
	f, err := os.OpenFile("/dev/kvm", os.O_RDWR, 0)
	if err == nil {
		f.Close()
		return WHPXReady
	}
	if errors.Is(err, fs.ErrNotExist) {
		return WHPXMissing
	}
	return WHPXHypervisorOff
}

// linuxMemory reads /proc/meminfo.
func linuxMemory() (totalGB, availGB float64, loadPct int, known bool) {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0, 0, 0, false
	}
	defer f.Close()

	var totalKB, availKB float64
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 {
			continue
		}
		val, err := strconv.ParseFloat(fields[1], 64)
		if err != nil {
			continue
		}
		switch fields[0] {
		case "MemTotal:":
			totalKB = val
		case "MemAvailable:":
			availKB = val
		}
	}
	if totalKB == 0 {
		return 0, 0, 0, false
	}
	totalGB = totalKB / (1 << 20)
	availGB = availKB / (1 << 20)
	if totalKB > 0 {
		loadPct = int(((totalKB - availKB) / totalKB) * 100)
	}
	return totalGB, availGB, loadPct, true
}

// linuxPhysicalCores counts distinct (package, core) pairs in sysfs topology.
func linuxPhysicalCores() int {
	paths, err := filepath.Glob("/sys/devices/system/cpu/cpu[0-9]*/topology/core_id")
	if err != nil || len(paths) == 0 {
		return 0
	}
	seen := map[string]struct{}{}
	for _, p := range paths {
		core, err1 := os.ReadFile(p)
		pkg, err2 := os.ReadFile(filepath.Join(filepath.Dir(p), "physical_package_id"))
		if err1 != nil || err2 != nil {
			continue
		}
		seen[strings.TrimSpace(string(pkg))+"/"+strings.TrimSpace(string(core))] = struct{}{}
	}
	return len(seen)
}

// probeVulkanSummary parses `vulkaninfo --summary`, the one Vulkan enumerator
// that is already on this host; the upstream Windows path talks to
// vulkan-1.dll through syscall, which has no equivalent here without cgo.
func probeVulkanSummary() ([]GPUInfo, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	out, err := exec.CommandContext(ctx, "vulkaninfo", "--summary").Output()
	if err != nil {
		return nil, fmt.Errorf("vulkaninfo --summary: %w", err)
	}

	var gpus []GPUInfo
	var cur *GPUInfo
	flush := func() {
		if cur != nil && cur.Name != "" {
			if cur.Compat == "" {
				cur.Compat = GPUCompatSupported
			}
			gpus = append(gpus, *cur)
		}
		cur = nil
	}
	for _, line := range strings.Split(string(out), "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "GPU") && strings.HasSuffix(t, ":") {
			flush()
			cur = &GPUInfo{}
			continue
		}
		if cur == nil {
			continue
		}
		k, v, ok := strings.Cut(t, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		switch k {
		case "deviceName":
			cur.Name = v
		case "driverName", "driverID":
			if cur.VulkanICD == "" {
				cur.VulkanICD = v
			}
		case "apiVersion":
			cur.VulkanVersion = v
		case "driverVersion":
			cur.DriverVersion = v
		case "vendorID":
			cur.VendorID = v
		case "deviceID":
			cur.DeviceID = v
		case "deviceType":
			cur.Kind = linuxGPUKind(v, cur.Name)
		}
	}
	flush()
	return gpus, nil
}

func linuxGPUKind(deviceType, name string) GPUKind {
	switch {
	case strings.Contains(deviceType, "INTEGRATED"):
		return GPUIntegrated
	case strings.Contains(deviceType, "DISCRETE"):
		return GPUDiscrete
	case strings.Contains(deviceType, "VIRTUAL"):
		return GPUVirtual
	}
	return ClassifyGPU(name)
}

func ConfigureVulkanDrivers() {}

// Probe results change rarely, and Inspect runs on every state refresh and
// settings validation; cache them so the UI never spawns vulkaninfo/pactl in a
// hot path.
var (
	probeMu      sync.Mutex
	probeAt      time.Time
	cachedGPUs   []GPUInfo
	cachedProbeE error
	cachedAudio  AudioInfo
	audioAt      time.Time
)

const probeTTL = 30 * time.Second

func cachedVulkanProbe() ([]GPUInfo, error) {
	probeMu.Lock()
	defer probeMu.Unlock()
	if !probeAt.IsZero() && time.Since(probeAt) < probeTTL {
		return cachedGPUs, cachedProbeE
	}
	cachedGPUs, cachedProbeE = probeVulkanSummary()
	probeAt = time.Now()
	return cachedGPUs, cachedProbeE
}

func cachedAudioProbe() AudioInfo {
	probeMu.Lock()
	defer probeMu.Unlock()
	if !audioAt.IsZero() && time.Since(audioAt) < probeTTL {
		return cachedAudio
	}
	cachedAudio = ProbeAudio()
	audioAt = time.Now()
	return cachedAudio
}

// ProbeVulkanGPUs lists the host's Vulkan devices.
func ProbeVulkanGPUs() []GPUInfo {
	gpus, err := probeVulkanSummary()
	if err != nil {
		return nil
	}
	return gpus
}

// SetProcessAffinityMask is not wired up on Linux yet; the UI only uses it
// when hybrid cores exist, which AMD does not have.
func SetProcessAffinityMask(pid uint32, mask uint64) error {
	return fmt.Errorf("process CPU affinity is not implemented on Linux yet")
}

// GetProcessAffinityMask reports nothing until the Linux pinning lands.
func GetProcessAffinityMask(pid uint32) (uint64, uint64, error) {
	return 0, 0, fmt.Errorf("process CPU affinity is not implemented on Linux yet")
}

// DisableProcessPowerThrottling has no Linux equivalent worth doing.
func DisableProcessPowerThrottling(pid uint32) error { return nil }

// ProbeAudio describes the PipeWire/PulseAudio setup QEMU uses by default.
func ProbeAudio() AudioInfo {
	backend := "pipewire"
	if os.Getenv("PULSE_SERVER") != "" {
		backend = "pulse"
	}
	outputs, inputs := 1, 1
	// pactl talks to the sound server; a stuck PipeWire must not stall Inspect.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "pactl", "list", "short", "sinks").Output(); err == nil {
		if n := countLines(out); n > 0 {
			outputs = n
		}
	}
	if out, err := exec.CommandContext(ctx, "pactl", "list", "short", "sources").Output(); err == nil {
		if n := countLines(out); n > 0 {
			inputs = n
		}
	}
	return AudioInfo{OutputCount: outputs, InputCount: inputs, DefaultBackend: backend}
}

func countLines(b []byte) int {
	n := 0
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if strings.TrimSpace(line) != "" {
			n++
		}
	}
	return n
}

// FreeDiskBytesAt reports free bytes on the filesystem holding path.
func FreeDiskBytesAt(path string) (uint64, bool) {
	if path == "" {
		return 0, false
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, false
	}
	return st.Bavail * uint64(st.Bsize), true
}

// CommitAvailGB: Linux overcommits, so available RAM is the honest number.
func CommitAvailGB() (float64, bool) {
	_, avail, _, ok := linuxMemory()
	return avail, ok
}

func probeHostMemorySpec() *HostMemorySpec { return nil }

func CheckMissingLocaleFontsForUI(targetLocale string, uiLocale i18n.Locale) string { return "" }

// clockTicksPerSecond reports USER_HZ (sysconf(_SC_CLK_TCK)) once per process.
var clockTicksOnce sync.Once
var clockTicks int64 = 100 // the x86 default; refined by getconf when available

func clockTicksPerSecond() int64 {
	clockTicksOnce.Do(func() {
		if out, err := exec.Command("getconf", "CLK_TCK").Output(); err == nil {
			if v, err := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64); err == nil && v > 0 {
				clockTicks = v
			}
		}
	})
	return clockTicks
}

// systemUptime reads /proc/uptime.
func systemUptime() (time.Duration, bool) {
	b, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0, false
	}
	fields := strings.Fields(string(b))
	if len(fields) == 0 {
		return 0, false
	}
	secs, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return 0, false
	}
	return time.Duration(secs * float64(time.Second)), true
}

// procStatFields splits /proc/<pid>/stat without assuming the command name is
// free of spaces: field 2 is wrapped in parentheses and may itself contain
// spaces and parentheses, so everything after the LAST ')' is field-aligned.
// The returned slice starts at field 3 (state), so field N lives at fields[N-3].
func procStatFields(raw string) ([]string, error) {
	end := strings.LastIndexByte(raw, ')')
	if end < 0 {
		return nil, fmt.Errorf("malformed /proc/<pid>/stat: no command name terminator")
	}
	fields := strings.Fields(raw[end+1:])
	if len(fields) < 22 {
		return nil, fmt.Errorf("malformed /proc/<pid>/stat: only %d fields after command name", len(fields))
	}
	return fields, nil
}

// SampleProcessStats reads /proc/<pid> for a running VM's CPU and RSS.
// /proc/<pid>/stat field 22 is starttime in clock ticks since boot, so the
// system uptime has to be subtracted to recover the real creation time.
func SampleProcessStats(pid int) (ProcessSample, error) {
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return ProcessSample{}, err
	}
	// fields[0] is field 3 (state); utime=14, stime=15, starttime=22, rss=24.
	fields, err := procStatFields(string(stat))
	if err != nil {
		return ProcessSample{}, err
	}
	utime, _ := strconv.ParseUint(fields[11], 10, 64)
	stime, _ := strconv.ParseUint(fields[12], 10, 64)
	startTicks, _ := strconv.ParseUint(fields[19], 10, 64)
	rssPages, _ := strconv.ParseUint(fields[21], 10, 64)
	hz := clockTicksPerSecond()

	now := time.Now()
	created := now
	if uptime, ok := systemUptime(); ok {
		startedAgo := uptime - time.Duration(float64(startTicks)/float64(hz)*float64(time.Second))
		if startedAgo < 0 {
			startedAgo = 0
		}
		created = now.Add(-startedAgo)
	}
	return ProcessSample{
		PID:         pid,
		CPUDuration: time.Duration((utime+stime)*1000/uint64(hz)) * time.Millisecond,
		SampledAt:   now,
		WorkingSet:  rssPages * uint64(os.Getpagesize()),
		CreatedAt:   created,
	}, nil
}

func fileActualSize(path string, fallback uint64) uint64 {
	if info, err := os.Stat(path); err == nil {
		return uint64(info.Size())
	}
	return fallback
}

// ListRawPartitions: raw whole-disk passthrough is Windows-only upstream.
func ListRawPartitions(dataRoot string) ([]RawDiskCandidate, error) { return nil, nil }

// Drive is a disk a data folder could go on.
type Drive struct {
	Root       string  `json:"root"`
	FreeGB     float64 `json:"free_gb"`
	System     bool    `json:"system"`
	External   bool    `json:"external"`
	VolumeGUID string  `json:"volume_guid,omitempty"`
}

// ListDrives lists the real filesystems a data folder could live on, read from
// /proc/self/mounts rather than hardcoded mount points.
//
// btrfs exposes each subvolume as its own mount with the same backing device and
// the same free space, so entries are deduplicated per device (keeping the mount
// closest to the filesystem root) and the system drive is identified by device
// number, not by prefix matching a path.
func ListDrives() []Drive {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}

	type candidate struct {
		device, mount, fstype string
	}
	var candidates []candidate
	seen := map[string]struct{}{}

	if f, err := os.Open("/proc/self/mounts"); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			fields := strings.Fields(sc.Text())
			if len(fields) < 3 {
				continue
			}
			device, mount, fstype := fields[0], unescapeMount(fields[1]), fields[2]
			if !isRealFilesystem(fstype) || !strings.HasPrefix(device, "/dev/") {
				continue
			}
			if _, dup := seen[device]; dup {
				continue
			}
			seen[device] = struct{}{}
			candidates = append(candidates, candidate{device: device, mount: mount, fstype: fstype})
		}
		f.Close()
	}

	drives := make([]Drive, 0, len(candidates))
	devs := make([]uint64, 0, len(candidates))
	for _, c := range candidates {
		free, ok := FreeGB(c.mount)
		if !ok {
			continue
		}
		drives = append(drives, Drive{
			Root:     c.mount,
			FreeGB:   free,
			External: blockIsRemovable(c.device),
		})
		devs = append(devs, statDevice(c.mount))
	}

	if len(drives) == 0 {
		free, _ := FreeGB(home)
		return []Drive{{Root: home, FreeGB: free, System: true}}
	}

	// The drive holding the home directory is the system drive. Compare device
	// numbers so a separate /home (or a btrfs subvolume) is ranked correctly.
	homeDev := statDevice(home)
	best := -1
	for i := range drives {
		if devs[i] != homeDev || homeDev == 0 {
			continue
		}
		if best < 0 || len(drives[i].Root) > len(drives[best].Root) {
			best = i
		}
	}
	if best < 0 {
		best = 0
	}
	drives[best].System = true
	return drives
}

// statDevice returns the device number backing path, or 0 when unavailable.
func statDevice(path string) uint64 {
	var st syscall.Stat_t
	if err := syscall.Stat(path, &st); err != nil {
		return 0
	}
	return uint64(st.Dev)
}

// pathWithin reports whether path lives on the filesystem mounted at root,
// comparing whole path components instead of raw string prefixes.
func pathWithin(path, root string) bool {
	if root == "" {
		return false
	}
	if root == "/" {
		return strings.HasPrefix(path, "/")
	}
	root = strings.TrimSuffix(root, "/")
	return path == root || strings.HasPrefix(path, root+"/")
}

// isRealFilesystem skips pseudo filesystems that cannot hold a data folder.
func isRealFilesystem(fstype string) bool {
	switch fstype {
	case "ext2", "ext3", "ext4", "xfs", "btrfs", "f2fs", "vfat", "exfat",
		"ntfs", "ntfs3", "fuseblk", "zfs", "jfs", "reiserfs":
		return true
	}
	return false
}

// blockIsRemovable reports whether the block device behind a mount is hot-pluggable.
// USB hard drives usually report removable=0, so the sysfs path is checked too.
func blockIsRemovable(device string) bool {
	name := filepath.Base(device)
	dir := filepath.Join("/sys/class/block", name)
	// Partitions (they carry a "partition" attribute) do not expose removable
	// themselves; the attribute lives on the parent disk.
	if _, err := os.Stat(filepath.Join(dir, "partition")); err == nil {
		if link, err := filepath.EvalSymlinks(dir); err == nil {
			dir = filepath.Dir(link)
			name = filepath.Base(dir)
		}
	}
	if b, err := os.ReadFile(filepath.Join(dir, "removable")); err == nil {
		if strings.TrimSpace(string(b)) == "1" {
			return true
		}
	}
	if link, err := filepath.EvalSymlinks(filepath.Join("/sys/class/block", name)); err == nil {
		return strings.Contains(link, "/usb")
	}
	return false
}

// unescapeMount decodes the octal escapes /proc/self/mounts uses for spaces etc.
func unescapeMount(s string) string {
	if !strings.Contains(s, "\\") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// FreeGB is the free space on the volume holding path.
func FreeGB(path string) (float64, bool) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, false
	}
	return float64(st.Bavail) * float64(st.Bsize) / (1 << 30), true
}

func ResolveDirectoryVolume(dir string) (DirectoryVolume, error) {
	if invalidDirectoryPath(dir) {
		return DirectoryVolume{}, os.ErrInvalid
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return DirectoryVolume{}, err
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return DirectoryVolume{}, err
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return DirectoryVolume{}, err
	}
	if !info.IsDir() {
		return DirectoryVolume{}, os.ErrInvalid
	}
	return DirectoryVolume{CanonicalPath: resolved, FixedInternal: true, IsVolumeRoot: filepath.Dir(resolved) == resolved}, nil
}

// ResolveOpenDirectoryVolume verifies the path still identifies the opened directory.
func ResolveOpenDirectoryVolume(dir string, opened *os.File) (DirectoryVolume, error) {
	volume, err := ResolveDirectoryVolume(dir)
	if err != nil {
		return DirectoryVolume{}, err
	}
	info, err := os.Stat(volume.CanonicalPath)
	if err != nil {
		return DirectoryVolume{}, err
	}
	openedInfo, err := opened.Stat()
	if err != nil {
		return DirectoryVolume{}, err
	}
	if !os.SameFile(info, openedInfo) {
		return DirectoryVolume{}, os.ErrPermission
	}
	return volume, nil
}
