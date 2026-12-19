package names

import (
	"fmt"
	"strconv"
)

// The bounds of a tag's user_limits. C1, "machines/<tag>.yaml": memory is
// "at least 256M and at most 1024T", cpus "from 0.01 to 4096", in
// hundredths of a CPU here, and tasks "from 64 to 4194304". The bundle
// carries the same numbers (C2, tags[].user_limits): memory_max in bytes,
// cpu_quota in percent of one CPU, which is hundredths, and tasks_max.
const (
	MinUserMemory = 256 << 20
	MaxUserMemory = 1024 << 40
	MinUserCPU    = 1
	MaxUserCPU    = 4096 * 100
	MinUserTasks  = 64
	MaxUserTasks  = 4194304
)

// UserMemory checks a memory limit, in bytes.
func UserMemory(bytes int64) error {
	if bytes < MinUserMemory || bytes > MaxUserMemory {
		return fmt.Errorf("%s is outside 256M to 1024T", FormatSize(bytes))
	}
	return nil
}

// UserCPU checks a CPU limit, in hundredths of a CPU.
func UserCPU(hundredths int64) error {
	if hundredths < MinUserCPU || hundredths > MaxUserCPU {
		return fmt.Errorf("%s CPUs is outside 0.01 to 4096", FormatCPUs(hundredths))
	}
	return nil
}

// UserTasks checks a limit on the number of tasks.
func UserTasks(n int64) error {
	if n < MinUserTasks || n > MaxUserTasks {
		return fmt.Errorf("%d tasks is outside 64 to 4194304", n)
	}
	return nil
}

// FormatSize writes a number of bytes in the largest of the units K, M, G
// and T that divides it, as a policy file writes a size, or in bytes when
// none does.
func FormatSize(bytes int64) string {
	for _, u := range []struct {
		suffix string
		size   int64
	}{{"T", 1 << 40}, {"G", 1 << 30}, {"M", 1 << 20}, {"K", 1 << 10}} {
		if bytes > 0 && bytes%u.size == 0 {
			return strconv.FormatInt(bytes/u.size, 10) + u.suffix
		}
	}
	return strconv.FormatInt(bytes, 10) + " bytes"
}

// FormatCPUs writes hundredths of a CPU as a number of CPUs: 1600 is 16,
// 50 is 0.5 and 125 is 1.25.
func FormatCPUs(hundredths int64) string {
	s := strconv.FormatInt(hundredths/100, 10)
	switch frac := hundredths % 100; {
	case frac == 0:
	case frac%10 == 0:
		s += "." + strconv.FormatInt(frac/10, 10)
	default:
		s += fmt.Sprintf(".%02d", frac)
	}
	return s
}
