// Package termsession manages persistent, sandboxed or host-backed interactive PTY
// sessions for AI agents with ANSI noise stripping, REPL prompt stall detection,
// live read-only WebSocket mirroring, and seamless operator pause-takeover-handback.
package termsession

import (
	"regexp"
	"strings"
)

var (
	// OSC: ESC ] ... BEL or ESC \
	reOSC = regexp.MustCompile(`\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)`)
	// CSI: ESC [ params intermediates final-byte (covers SGR colors, cursor moves, ?2004h/l bracketed paste)
	reCSI = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]`)
	// Other 2-byte ESC sequences (save/restore cursor, keypad modes, RIS), excluding '[' and ']'
	reESC = regexp.MustCompile(`\x1b[@-Z\\-_]`)
	// Remaining C0 control characters except TAB (0x09) and LF (0x0a)
	reC0 = regexp.MustCompile(`[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]`)

	// Common interactive REPL, debugger, C2, database, and credential/confirmation prompts.
	interactivePromptPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\bmsf\d*[^\r\n]{0,60}>\s*$`),
		regexp.MustCompile(`(?i)\bmeterpreter\s*>\s*$`),
		regexp.MustCompile(`(?i)\bsliver[^\r\n]{0,40}>\s*$`),
		regexp.MustCompile(`(?i)\*Evil-WinRM\*\s+PS[^\r\n]{0,60}>\s*$`),
		regexp.MustCompile(`(?i)(?:^|\s)\((?:gdb|lldb|pdb|ipdb)\)\s*$`),
		regexp.MustCompile(`\[0x[0-9a-fA-F]+\]>\s*$`),
		regexp.MustCompile(`(?:^|\s)(?:r2|radare2)>\s*$`),
		regexp.MustCompile(`(?i)(?:mysql|mariadb|sqlite3?|postgres|psql|redis[^\r\n]{0,30})[=#>]\s*$`),
		regexp.MustCompile(`(?:^|\n)(?:>>>|\.\.\.)\s*$`),
		regexp.MustCompile(`(?i)(?:password|passphrase|pin|verification code|username|login)(?:\s+for\s+[^\r\n:]{1,80})?\s*:\s*$`),
		regexp.MustCompile(`(?i)(?:\[y/n\]|\[yes/no\]|\(y/n\)|\(yes/no(?:/[a-z]+)?\))\s*\??\s*:?\s*$`),
		regexp.MustCompile(`(?i)are you sure you want to continue connecting[^\r\n]*\?\s*$`),
		regexp.MustCompile(`(?:^|\n)[A-Za-z0-9._-]+@[A-Za-z0-9._-]+:[^$#\r\n]{0,80}[$#]\s*$`),
		regexp.MustCompile(`(?:^|\n)(?:sh|bash|zsh)(?:-[0-9.]+)?[$#]\s*$`),
	}
)

// StripTerminalNoise removes ANSI/OSC/CSI terminal control sequences and folds
// carriage-return (\r) progress-bar overwrites so LLM context stays clean and cache-friendly.
func StripTerminalNoise(raw string) string {
	if raw == "" {
		return ""
	}
	// Strip escape sequences first so cursor/color codes around \r don't break CR folding.
	text := reOSC.ReplaceAllString(raw, "")
	text = reCSI.ReplaceAllString(text, "")
	text = reESC.ReplaceAllString(text, "")
	// Normalize CRLF -> LF, then fold intra-line bare CR overwrites ("10%\r20%\r100%" -> "100%").
	text = strings.ReplaceAll(text, "\r\n", "\n")
	if strings.ContainsRune(text, '\r') {
		lines := strings.Split(text, "\n")
		for i, line := range lines {
			if !strings.ContainsRune(line, '\r') {
				continue
			}
			segments := strings.Split(line, "\r")
			best := ""
			for _, seg := range segments {
				if seg == "" {
					continue
				}
				rSeg := []rune(seg)
				rBest := []rune(best)
				if len(rSeg) >= len(rBest) {
					best = seg
				} else {
					best = seg + string(rBest[len(rSeg):])
				}
			}
			lines[i] = best
		}
		text = strings.Join(lines, "\n")
	}
	// Expand backspace overwrites ("abc\x08d" -> "abd") before stripping remaining C0 chars.
	if strings.ContainsRune(text, '\x08') {
		var out []rune
		for _, r := range text {
			if r == '\x08' {
				if n := len(out); n > 0 && out[n-1] != '\n' {
					out = out[:n-1]
				}
				continue
			}
			out = append(out, r)
		}
		text = string(out)
	}
	return reC0.ReplaceAllString(text, "")
}

// DetectInteractivePrompt checks whether the trailing line of clean output matches
// an interactive REPL, debugger, shell, or password/confirmation prompt waiting for input.
func DetectInteractivePrompt(cleanText string) (string, bool) {
	if strings.TrimSpace(cleanText) == "" {
		return "", false
	}
	tail := cleanText
	if len(tail) > 512 {
		tail = tail[len(tail)-512:]
	}
	// Examine the last non-empty line (preserving trailing spaces).
	trimmedRightNewlines := strings.TrimRight(tail, "\n")
	lastNL := strings.LastIndexByte(trimmedRightNewlines, '\n')
	lastLine := trimmedRightNewlines
	if lastNL >= 0 {
		lastLine = trimmedRightNewlines[lastNL+1:]
	}
	if len([]rune(lastLine)) > 160 || strings.TrimSpace(lastLine) == "" {
		return "", false
	}
	for _, pat := range interactivePromptPatterns {
		if pat.MatchString(lastLine) {
			return strings.TrimSpace(lastLine), true
		}
	}
	return "", false
}
