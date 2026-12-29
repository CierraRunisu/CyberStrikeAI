package project

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"cyberstrike-ai/internal/database"
)

type timeWindowClockKey struct{}

// WithTimeWindowClock injects a deterministic evaluation timestamp into ctx (used by tests).
func WithTimeWindowClock(ctx context.Context, now time.Time) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, timeWindowClockKey{}, now.UTC())
}

// TimeWindowClockFromContext returns the injected evaluation clock or time.Now().UTC().
func TimeWindowClockFromContext(ctx context.Context) time.Time {
	if ctx != nil {
		if t, ok := ctx.Value(timeWindowClockKey{}).(time.Time); ok && !t.IsZero() {
			return t.UTC()
		}
	}
	return time.Now().UTC()
}

// TimeWindowRule defines either an absolute RFC3339 interval (with mandatory explicit
// UTC offset) or a recurring weekly/daily schedule (with mandatory IANA timezone).
type TimeWindowRule struct {
	Label string `json:"label,omitempty"`
	// Mode A: Absolute interval (RFC3339 with explicit Z or ±HH:MM offset, e.g. "2027-01-15T00:00:00+08:00").
	Start string `json:"start,omitempty"`
	End   string `json:"end,omitempty"`
	// Mode B: Recurring clock schedule (e.g. Timezone: "Asia/Shanghai", Days: ["mon","tue"], StartClock: "22:00", EndClock: "06:00").
	Timezone   string   `json:"timezone,omitempty"`
	Days       []string `json:"days,omitempty"`
	StartClock string   `json:"start_clock,omitempty"`
	EndClock   string   `json:"end_clock,omitempty"`
}

// TimeWindowViolation describes why active target execution is currently disallowed
// and when the next open window starts (if any future window exists).
type TimeWindowViolation struct {
	Kind           string     `json:"kind"` // "blackout" | "outside_window" | "invalid_config"
	Label          string     `json:"label,omitempty"`
	Detail         string     `json:"detail"`
	ResumeAt       *time.Time `json:"resume_at,omitempty"`
	NoFutureWindow bool       `json:"no_future_window,omitempty"`
}

func (v *TimeWindowViolation) Error() string {
	if v == nil {
		return ""
	}
	var b strings.Builder
	switch v.Kind {
	case "invalid_config":
		b.WriteString("授权时间窗硬门禁拦截（配置无效，默认拒绝执行）：")
		b.WriteString(v.Detail)
		return b.String()
	case "blackout":
		b.WriteString("授权时间窗硬门禁拦截：当前处于禁测封网期")
	default:
		b.WriteString("授权时间窗硬门禁拦截：当前不在允许测试时间窗内")
	}
	if strings.TrimSpace(v.Label) != "" {
		fmt.Fprintf(&b, "（%s）", strings.TrimSpace(v.Label))
	}
	if v.Detail != "" {
		b.WriteString(" — " + v.Detail)
	}
	if v.ResumeAt != nil {
		fmt.Fprintf(&b, "；下次开放时间：%s", v.ResumeAt.UTC().Format(time.RFC3339))
	} else if v.NoFutureWindow {
		b.WriteString("；无后续可用授权时间窗")
	}
	return b.String()
}

type compiledWindow struct {
	label     string
	recurring bool
	// Absolute
	startUTC time.Time
	endUTC   time.Time
	// Recurring
	loc      *time.Location
	weekdays map[time.Weekday]bool // empty = all 7 days
	startMin int                   // 0..1439
	endMin   int                   // 0..1439 (may be < startMin for overnight span)
}

var weekdayAliases = map[string]time.Weekday{
	"sun": time.Sunday, "sunday": time.Sunday,
	"mon": time.Monday, "monday": time.Monday,
	"tue": time.Tuesday, "tues": time.Tuesday, "tuesday": time.Tuesday,
	"wed": time.Wednesday, "wednesday": time.Wednesday,
	"thu": time.Thursday, "thur": time.Thursday, "thurs": time.Thursday, "thursday": time.Thursday,
	"fri": time.Friday, "friday": time.Friday,
	"sat": time.Saturday, "saturday": time.Saturday,
}

func parseExplicitOffsetTime(raw string) (time.Time, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, fmt.Errorf("时间字段不能为空")
	}
	// Reject timezone-naive strings even if someone passes custom formats; RFC3339 requires Z or ±HH:MM.
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("时间 %q 必须使用带显式时区偏移的 RFC3339 格式（如 2027-01-15T00:00:00+08:00 或 Z）", raw)
	}
	return t.UTC(), nil
}

func parseClockMinutes(raw string) (int, error) {
	s := strings.TrimSpace(raw)
	parts := strings.Split(s, ":")
	if len(parts) != 2 || len(parts[0]) != 2 || len(parts[1]) != 2 {
		return 0, fmt.Errorf("时钟 %q 必须为 HH:MM 24 小时制格式（如 00:00 或 22:30）", raw)
	}
	var h, m int
	for _, ch := range parts[0] {
		if ch < '0' || ch > '9' {
			return 0, fmt.Errorf("时钟 %q 小时无效", raw)
		}
		h = h*10 + int(ch-'0')
	}
	for _, ch := range parts[1] {
		if ch < '0' || ch > '9' {
			return 0, fmt.Errorf("时钟 %q 分钟无效", raw)
		}
		m = m*10 + int(ch-'0')
	}
	if h == 24 && m == 0 {
		return 1440, nil
	}
	if h < 0 || h > 23 || m < 0 || m > 59 {
		return 0, fmt.Errorf("时钟 %q 超出 00:00..24:00 范围", raw)
	}
	return h*60 + m, nil
}

func compileTimeWindowRule(r TimeWindowRule) (compiledWindow, error) {
	hasAbs := strings.TrimSpace(r.Start) != "" || strings.TrimSpace(r.End) != ""
	hasRec := strings.TrimSpace(r.Timezone) != "" || len(r.Days) > 0 ||
		strings.TrimSpace(r.StartClock) != "" || strings.TrimSpace(r.EndClock) != ""
	if hasAbs && hasRec {
		return compiledWindow{}, fmt.Errorf("时间窗规则不能同时混用绝对区间（start/end）与周期时段（timezone/start_clock/end_clock）")
	}
	if !hasAbs && !hasRec {
		return compiledWindow{}, fmt.Errorf("时间窗规则为空，须配置 start+end 或 timezone+start_clock+end_clock")
	}
	label := strings.TrimSpace(r.Label)
	if hasAbs {
		st, err := parseExplicitOffsetTime(r.Start)
		if err != nil {
			return compiledWindow{}, err
		}
		en, err := parseExplicitOffsetTime(r.End)
		if err != nil {
			return compiledWindow{}, err
		}
		if !en.After(st) {
			return compiledWindow{}, fmt.Errorf("时间窗结束时间 (%s) 必须晚于开始时间 (%s)", r.End, r.Start)
		}
		return compiledWindow{
			label:    label,
			startUTC: st,
			endUTC:   en,
		}, nil
	}

	tz := strings.TrimSpace(r.Timezone)
	if tz == "" {
		return compiledWindow{}, fmt.Errorf("周期时间窗必须显式指定 IANA 时区 timezone（如 Asia/Shanghai 或 UTC）")
	}
	loc, err := time.LoadLocation(tz)
	if err != nil {
		return compiledWindow{}, fmt.Errorf("未知的时区 %q: %w", tz, err)
	}
	startMin, err := parseClockMinutes(r.StartClock)
	if err != nil {
		return compiledWindow{}, err
	}
	endMin, err := parseClockMinutes(r.EndClock)
	if err != nil {
		return compiledWindow{}, err
	}
	if startMin == 1440 {
		return compiledWindow{}, fmt.Errorf("start_clock 不能为 24:00，请使用 00:00")
	}
	if startMin == endMin {
		return compiledWindow{}, fmt.Errorf("周期时间窗 start_clock 与 end_clock 不能相同")
	}
	var days map[time.Weekday]bool
	if len(r.Days) > 0 {
		days = make(map[time.Weekday]bool, len(r.Days))
		for _, rawDay := range r.Days {
			wd, ok := weekdayAliases[strings.ToLower(strings.TrimSpace(rawDay))]
			if !ok {
				return compiledWindow{}, fmt.Errorf("无效的星期标识 %q（支持 mon..sun）", rawDay)
			}
			days[wd] = true
		}
	}
	return compiledWindow{
		label:     label,
		recurring: true,
		loc:       loc,
		weekdays:  days,
		startMin:  startMin,
		endMin:    endMin,
	}, nil
}

func compileWindowSlice(rules []TimeWindowRule) ([]compiledWindow, error) {
	if len(rules) == 0 {
		return nil, nil
	}
	out := make([]compiledWindow, 0, len(rules))
	for i, r := range rules {
		cw, err := compileTimeWindowRule(r)
		if err != nil {
			return nil, fmt.Errorf("第 %d 条时间窗无效: %w", i+1, err)
		}
		out = append(out, cw)
	}
	return out, nil
}

// ValidateTimeWindowRules validates authorized and blackout window slices (Fail-Closed).
func ValidateTimeWindowRules(authorized, blackout []TimeWindowRule) error {
	if _, err := compileWindowSlice(authorized); err != nil {
		return fmt.Errorf("authorized_windows 校验失败: %w", err)
	}
	if _, err := compileWindowSlice(blackout); err != nil {
		return fmt.Errorf("blackout_windows 校验失败: %w", err)
	}
	return nil
}

// rawScopeTimeWindowEnvelope strictly validates time-window arrays when present in scope_json
// so malformed types (strings, numbers, bad objects) fail closed instead of being ignored.
type rawScopeTimeWindowEnvelope struct {
	AuthorizedWindows *json.RawMessage `json:"authorized_windows"`
	BlackoutWindows   *json.RawMessage `json:"blackout_windows"`
	DefaultModelProf  *json.RawMessage `json:"default_model_profile"`
}

func decodeWindowRaw(raw *json.RawMessage, field string) ([]TimeWindowRule, bool, error) {
	if raw == nil {
		return nil, false, nil
	}
	trimmed := bytes.TrimSpace(*raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, false, nil
	}
	var rules []TimeWindowRule
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rules); err != nil {
		return nil, true, fmt.Errorf("%s 格式无效: %w", field, err)
	}
	return rules, true, nil
}

// ParseAndValidateScopeTimeWindows extracts and strictly validates time windows from scope_json.
// Non-JSON legacy notes without time-window fields return nil slices and nil error.
func ParseAndValidateScopeTimeWindows(scopeJSON string) (authorized, blackout []TimeWindowRule, err error) {
	trimmed := strings.TrimSpace(scopeJSON)
	if trimmed == "" || trimmed[0] != '{' {
		return nil, nil, nil
	}
	var env rawScopeTimeWindowEnvelope
	if uErr := json.Unmarshal([]byte(trimmed), &env); uErr != nil {
		if strings.Contains(trimmed, "authorized_windows") || strings.Contains(trimmed, "blackout_windows") {
			return nil, nil, fmt.Errorf("scope_json 包含时间窗配置但 JSON 语法无效: %w", uErr)
		}
		return nil, nil, nil
	}
	authRules, _, err := decodeWindowRaw(env.AuthorizedWindows, "authorized_windows")
	if err != nil {
		return nil, nil, err
	}
	blackRules, _, err := decodeWindowRaw(env.BlackoutWindows, "blackout_windows")
	if err != nil {
		return nil, nil, err
	}
	if err := ValidateTimeWindowRules(authRules, blackRules); err != nil {
		return nil, nil, err
	}
	if env.DefaultModelProf != nil {
		var mp string
		if err := json.Unmarshal(*env.DefaultModelProf, &mp); err != nil {
			return nil, nil, fmt.Errorf("default_model_profile 必须为字符串")
		}
		switch strings.ToLower(strings.TrimSpace(mp)) {
		case "", "inherit", "eco", "max", "test":
		default:
			return nil, nil, fmt.Errorf("default_model_profile 无效（仅支持 inherit、eco、max 或 test）")
		}
	}
	return authRules, blackRules, nil
}

// ValidateProjectScopeJSON checks operator-submitted scope_json before saving a project.
func ValidateProjectScopeJSON(scopeJSON string) error {
	_, _, err := ParseAndValidateScopeTimeWindows(scopeJSON)
	return err
}

// contains reports whether t falls within [start, end), and if so returns the exact end instant of this active interval.
func (w compiledWindow) contains(t time.Time) (bool, time.Time) {
	if !w.recurring {
		utc := t.UTC()
		if !utc.Before(w.startUTC) && utc.Before(w.endUTC) {
			return true, w.endUTC
		}
		return false, time.Time{}
	}

	local := t.In(w.loc)
	y, m, d := local.Date()
	dayStart := time.Date(y, m, d, 0, 0, 0, 0, w.loc)
	minOfDay := local.Hour()*60 + local.Minute()
	secNano := time.Duration(local.Second())*time.Second + time.Duration(local.Nanosecond())

	weekdayAllowed := func(wd time.Weekday) bool {
		return len(w.weekdays) == 0 || w.weekdays[wd]
	}

	if w.startMin < w.endMin {
		// Same-day window: [startMin, endMin) on local.Weekday()
		curOffset := time.Duration(minOfDay)*time.Minute + secNano
		startDur := time.Duration(w.startMin) * time.Minute
		endDur := time.Duration(w.endMin) * time.Minute
		if weekdayAllowed(local.Weekday()) && curOffset >= startDur && curOffset < endDur {
			endLocal := time.Date(y, m, d, w.endMin/60, w.endMin%60, 0, 0, w.loc)
			return true, endLocal.UTC()
		}
		return false, time.Time{}
	}

	// Overnight window: [startMin, 24:00) on day D OR [00:00, endMin) spilled over from day D-1.
	curOffset := time.Duration(minOfDay)*time.Minute + secNano
	startDur := time.Duration(w.startMin) * time.Minute
	endDur := time.Duration(w.endMin) * time.Minute
	if curOffset >= startDur && weekdayAllowed(local.Weekday()) {
		nextDay := dayStart.AddDate(0, 0, 1)
		ny, nm, nd := nextDay.Date()
		endLocal := time.Date(ny, nm, nd, w.endMin/60, w.endMin%60, 0, 0, w.loc)
		return true, endLocal.UTC()
	}
	if curOffset < endDur {
		prevDay := dayStart.AddDate(0, 0, -1)
		if weekdayAllowed(prevDay.Weekday()) {
			endLocal := time.Date(y, m, d, w.endMin/60, w.endMin%60, 0, 0, w.loc)
			return true, endLocal.UTC()
		}
	}
	return false, time.Time{}
}

// nextStartAfter returns the earliest start instant > t for this window (within 370 days), or zero if none.
func (w compiledWindow) nextStartAfter(t time.Time) time.Time {
	if !w.recurring {
		if w.startUTC.After(t.UTC()) {
			return w.startUTC
		}
		return time.Time{}
	}
	local := t.In(w.loc)
	y, m, d := local.Date()
	for offset := 0; offset <= 370; offset++ {
		candDate := time.Date(y, m, d, 0, 0, 0, 0, w.loc).AddDate(0, 0, offset)
		if len(w.weekdays) > 0 && !w.weekdays[candDate.Weekday()] {
			continue
		}
		cy, cm, cd := candDate.Date()
		candStart := time.Date(cy, cm, cd, w.startMin/60, w.startMin%60, 0, 0, w.loc).UTC()
		if candStart.After(t.UTC()) {
			return candStart
		}
	}
	return time.Time{}
}

func isAllowedAt(t time.Time, auth, black []compiledWindow) (allowed bool, blackoutHit *compiledWindow, blackoutEnd time.Time) {
	var latestBlackEnd time.Time
	var hit *compiledWindow
	for i := range black {
		if ok, end := black[i].contains(t); ok {
			if hit == nil {
				hit = &black[i]
			}
			if end.After(latestBlackEnd) {
				latestBlackEnd = end
			}
		}
	}
	if hit != nil {
		return false, hit, latestBlackEnd
	}
	if len(auth) == 0 {
		return true, nil, time.Time{}
	}
	for i := range auth {
		if ok, _ := auth[i].contains(t); ok {
			return true, nil, time.Time{}
		}
	}
	return false, nil, time.Time{}
}

// findNextAllowedInstant computes the exact earliest instant > now (within 370 days)
// where no blackout window applies and (if authorized windows exist) at least one authorized window is open.
func findNextAllowedInstant(now time.Time, auth, black []compiledWindow) (*time.Time, bool) {
	cursor := now.UTC()
	horizon := cursor.Add(370 * 24 * time.Hour)
	for iter := 0; iter < 1024 && cursor.Before(horizon); iter++ {
		allowed, blackHit, blackEnd := isAllowedAt(cursor, auth, black)
		if allowed && cursor.After(now.UTC()) {
			res := cursor
			return &res, false
		}
		if blackHit != nil {
			if !blackEnd.After(cursor) {
				cursor = cursor.Add(time.Minute)
			} else {
				cursor = blackEnd
			}
			continue
		}
		// Not in blackout, so we must be outside authorized windows (len(auth) > 0).
		var earliest time.Time
		for i := range auth {
			ns := auth[i].nextStartAfter(cursor)
			if !ns.IsZero() && (earliest.IsZero() || ns.Before(earliest)) {
				earliest = ns
			}
		}
		if earliest.IsZero() || earliest.After(horizon) {
			return nil, true
		}
		cursor = earliest
	}
	return nil, true
}

// EvaluateTimeWindows evaluates authorized and blackout windows at now.
// Returns nil when execution is permitted. Malformed rules fail closed with Kind="invalid_config".
func EvaluateTimeWindows(now time.Time, authorized, blackout []TimeWindowRule) *TimeWindowViolation {
	if len(authorized) == 0 && len(blackout) == 0 {
		return nil
	}
	authComp, err := compileWindowSlice(authorized)
	if err != nil {
		return &TimeWindowViolation{
			Kind:           "invalid_config",
			Detail:         "authorized_windows 配置非法: " + err.Error(),
			NoFutureWindow: true,
		}
	}
	blackComp, err := compileWindowSlice(blackout)
	if err != nil {
		return &TimeWindowViolation{
			Kind:           "invalid_config",
			Detail:         "blackout_windows 配置非法: " + err.Error(),
			NoFutureWindow: true,
		}
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	allowed, blackHit, _ := isAllowedAt(now, authComp, blackComp)
	if allowed {
		return nil
	}
	resumeAt, noFuture := findNextAllowedInstant(now, authComp, blackComp)
	if blackHit != nil {
		return &TimeWindowViolation{
			Kind:           "blackout",
			Label:          blackHit.label,
			Detail:         fmt.Sprintf("当前 UTC 时间 %s 命中禁测窗口", now.Format(time.RFC3339)),
			ResumeAt:       resumeAt,
			NoFutureWindow: noFuture,
		}
	}
	return &TimeWindowViolation{
		Kind:           "outside_window",
		Detail:         fmt.Sprintf("当前 UTC 时间 %s 不在已配置的 %d 条允许测试时间窗内", now.Format(time.RFC3339), len(authComp)),
		ResumeAt:       resumeAt,
		NoFutureWindow: noFuture,
	}
}

// TimeWindowToolPolicy reports whether a tool performs active target probing/execution
// and must be paused/blocked outside authorized testing windows.
// Offline analysis, reporting, knowledge lookup, and public web_search remain allowed off-hours.
func TimeWindowToolPolicy(toolName string) bool {
	return ScopeToolPolicy(toolName) == ScopeCheckFull
}

// EvaluateScopeJSONTimeWindow evaluates a project's raw scope_json time windows at now (Fail-Closed).
func EvaluateScopeJSONTimeWindow(scopeJSON string, now time.Time) *TimeWindowViolation {
	auth, black, err := ParseAndValidateScopeTimeWindows(scopeJSON)
	if err != nil {
		return &TimeWindowViolation{
			Kind:           "invalid_config",
			Detail:         err.Error(),
			NoFutureWindow: true,
		}
	}
	return EvaluateTimeWindows(now, auth, black)
}

// EvaluateProjectTimeWindow evaluates a loaded project's time windows at now (Fail-Closed).
func EvaluateProjectTimeWindow(proj *database.Project, now time.Time) *TimeWindowViolation {
	if proj == nil {
		return nil
	}
	return EvaluateScopeJSONTimeWindow(proj.ScopeJSON, now)
}

// FormatTimeWindowSummary produces a human-readable line for one TimeWindowRule.
func FormatTimeWindowSummary(r TimeWindowRule) string {
	var b strings.Builder
	if strings.TrimSpace(r.Label) != "" {
		b.WriteString("[" + strings.TrimSpace(r.Label) + "] ")
	}
	if strings.TrimSpace(r.Start) != "" || strings.TrimSpace(r.End) != "" {
		fmt.Fprintf(&b, "%s -> %s", strings.TrimSpace(r.Start), strings.TrimSpace(r.End))
		return b.String()
	}
	days := "daily"
	if len(r.Days) > 0 {
		days = strings.Join(r.Days, ",")
	}
	fmt.Fprintf(&b, "%s (%s) %s-%s", days, strings.TrimSpace(r.Timezone), strings.TrimSpace(r.StartClock), strings.TrimSpace(r.EndClock))
	return b.String()
}
