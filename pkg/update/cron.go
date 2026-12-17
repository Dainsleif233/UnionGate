package update

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Schedule is a parsed standard 5-field crontab expression
// (minute hour day-of-month month day-of-week).
//
// Day-of-month and day-of-week follow the classic cron rule: when both are
// restricted, a day matches if either does.
type Schedule struct {
	expr                          string
	minute, hour, dom, month, dow uint64
	domStar, dowStar              bool
}

// ParseSchedule parses a standard 5-field crontab expression.
// Fields accept "*", numbers, ranges "a-b", steps "/n" and comma lists.
// Day-of-week accepts 0-7, with both 0 and 7 meaning Sunday.
func ParseSchedule(expr string) (Schedule, error) {
	fields := strings.Fields(expr)
	if len(fields) != 5 {
		return Schedule{}, fmt.Errorf("%q is not a crontab expression: want 5 fields (minute hour day-of-month month day-of-week)", expr)
	}
	s := Schedule{expr: expr, domStar: fields[2] == "*", dowStar: fields[4] == "*"}
	var err error
	if s.minute, err = parseCronField(fields[0], 0, 59); err != nil {
		return Schedule{}, fmt.Errorf("%q: minute: %w", expr, err)
	}
	if s.hour, err = parseCronField(fields[1], 0, 23); err != nil {
		return Schedule{}, fmt.Errorf("%q: hour: %w", expr, err)
	}
	if s.dom, err = parseCronField(fields[2], 1, 31); err != nil {
		return Schedule{}, fmt.Errorf("%q: day-of-month: %w", expr, err)
	}
	if s.month, err = parseCronField(fields[3], 1, 12); err != nil {
		return Schedule{}, fmt.Errorf("%q: month: %w", expr, err)
	}
	if s.dow, err = parseCronField(fields[4], 0, 7); err != nil {
		return Schedule{}, fmt.Errorf("%q: day-of-week: %w", expr, err)
	}
	if s.dow&(1<<7) != 0 { // 7 is Sunday as well
		s.dow |= 1
		s.dow &^= 1 << 7
	}
	return s, nil
}

func (s Schedule) String() string { return s.expr }

// Next returns the first time after t that matches the schedule, in t's
// location, or the zero time if there is none within five years.
func (s Schedule) Next(t time.Time) time.Time {
	t = t.Truncate(time.Minute).Add(time.Minute)
	limit := t.AddDate(5, 0, 0)
	for t.Before(limit) {
		switch {
		case s.month&(1<<uint(t.Month())) == 0:
			t = time.Date(t.Year(), t.Month()+1, 1, 0, 0, 0, 0, t.Location())
		case !s.matchesDay(t):
			t = time.Date(t.Year(), t.Month(), t.Day()+1, 0, 0, 0, 0, t.Location())
		case s.hour&(1<<uint(t.Hour())) == 0:
			t = time.Date(t.Year(), t.Month(), t.Day(), t.Hour()+1, 0, 0, 0, t.Location())
		case s.minute&(1<<uint(t.Minute())) == 0:
			t = t.Add(time.Minute)
		default:
			return t
		}
	}
	return time.Time{}
}

func (s Schedule) matchesDay(t time.Time) bool {
	dom := s.dom&(1<<uint(t.Day())) != 0
	dow := s.dow&(1<<uint(t.Weekday())) != 0
	if s.domStar || s.dowStar {
		return dom && dow
	}
	return dom || dow
}

func parseCronField(field string, min, max int) (uint64, error) {
	var bits uint64
	for _, part := range strings.Split(field, ",") {
		if part == "" {
			return 0, fmt.Errorf("empty list element in %q", field)
		}
		rng, stepStr, hasStep := strings.Cut(part, "/")
		step := 1
		if hasStep {
			n, err := strconv.Atoi(stepStr)
			if err != nil || n <= 0 {
				return 0, fmt.Errorf("invalid step %q", stepStr)
			}
			step = n
		}
		lo, hi := min, max
		if rng != "*" {
			a, b, isRange := strings.Cut(rng, "-")
			n, err := strconv.Atoi(a)
			if err != nil {
				return 0, fmt.Errorf("invalid value %q", a)
			}
			lo, hi = n, n
			if isRange {
				m, err := strconv.Atoi(b)
				if err != nil {
					return 0, fmt.Errorf("invalid value %q", b)
				}
				hi = m
			} else if hasStep {
				hi = max
			}
		}
		if lo < min || hi > max || lo > hi {
			return 0, fmt.Errorf("%q is outside %d-%d", part, min, max)
		}
		for v := lo; v <= hi; v += step {
			bits |= 1 << uint(v)
		}
	}
	return bits, nil
}
