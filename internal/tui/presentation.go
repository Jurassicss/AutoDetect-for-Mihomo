package tui

import (
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
)

const (
	defaultConsoleWidth  = 100
	defaultConsoleHeight = 30
	consoleChromeLines   = 6
)

var (
	consoleHeadingStyle = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#54E6B5"))
	consoleMutedStyle   = lipgloss.NewStyle().Foreground(lipgloss.Color("#A7B0BE"))
	consoleAccentStyle  = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#7CC7FF"))
	consoleRuleStyle    = lipgloss.NewStyle().Foreground(lipgloss.Color("#45505F"))
)

// renderConsole lays out a compact, terminal-sized console view. Scroll is a
// zero-based offset into the wrapped body lines. The footer stays in the last
// two rows and gains a paging hint whenever the body does not fit.
func renderConsole(title, subtitle, body, footer string, width, height, scroll int) string {
	if width <= 0 {
		width = defaultConsoleWidth
	}
	if height <= 0 {
		height = defaultConsoleHeight
	}
	if width < 1 {
		width = 1
	}
	if height < 1 {
		height = 1
	}

	if height == 1 {
		return fitConsoleLine(consoleMuted(footer), width)
	}

	bodyLines := consoleBodyLines(body, width)
	pageHeight := height - consoleChromeLines
	if pageHeight < 0 {
		pageHeight = 0
	}
	maxScroll := len(bodyLines) - pageHeight
	if maxScroll < 0 {
		maxScroll = 0
	}
	if scroll < 0 {
		scroll = 0
	} else if scroll > maxScroll {
		scroll = maxScroll
	}
	canScroll := len(bodyLines) > pageHeight

	lines := make([]string, 0, height)
	lines = append(lines, fitConsoleLine(consoleHeading(title), width))
	lines = append(lines, fitConsoleLine(consoleMuted(subtitle), width))
	if height >= 5 {
		lines = append(lines, consoleRuleStyle.Render(strings.Repeat("─", width)))
	}

	bodyHeight := height - len(lines) - 3 // footer divider and two footer rows
	if bodyHeight < 0 {
		bodyHeight = 0
	}
	if bodyHeight > 0 {
		end := scroll + bodyHeight
		if end > len(bodyLines) {
			end = len(bodyLines)
		}
		for i := scroll; i < end; i++ {
			lines = append(lines, fitConsoleLine(bodyLines[i], width))
		}
	}

	if height >= 4 {
		lines = append(lines, consoleRuleStyle.Render(strings.Repeat("─", width)))
	}
	footerText := footer
	if canScroll {
		if footerText != "" {
			footerText += "  ·  "
		}
		footerText += "PgUp/PgDn прокрутка"
	}
	footerLines := consoleBodyLines(footerText, width)
	if len(footerLines) > 2 {
		footerLines = footerLines[:2]
	}
	for len(footerLines) < 2 {
		footerLines = append(footerLines, "")
	}
	for _, line := range footerLines {
		lines = append(lines, fitConsoleLine(consoleMuted(line), width))
	}

	// Very short terminals prioritize the footer while dropping excess chrome
	// and body rows. Typical terminal sizes retain the full six-row frame.
	if len(lines) > height {
		lines = lines[len(lines)-height:]
	}
	return strings.Join(lines, "\n")
}

// consolePageHeight returns the body viewport for the standard six-row frame.
func consolePageHeight(height int) int {
	if height <= 0 {
		height = defaultConsoleHeight
	}
	page := height - consoleChromeLines
	if page < 1 {
		return 1
	}
	return page
}

// consoleBodyLines wraps each logical body line to terminal cell width.
func consoleBodyLines(body string, width int) []string {
	if width <= 0 {
		width = defaultConsoleWidth
	}
	var lines []string
	for _, paragraph := range strings.Split(strings.ReplaceAll(body, "\r\n", "\n"), "\n") {
		wrapped := ansi.Wrap(paragraph, width, " \t,.;:/\\")
		lines = append(lines, strings.Split(wrapped, "\n")...)
	}
	if len(lines) == 1 && lines[0] == "" {
		return nil
	}
	return lines
}

// consoleHeading styles a primary console heading.
func consoleHeading(text string) string { return consoleHeadingStyle.Render(text) }

// consoleMuted styles secondary or instructional console text.
func consoleMuted(text string) string { return consoleMutedStyle.Render(text) }

// consoleHighlight styles a value that should stand out in console output.
func consoleHighlight(text string) string { return consoleAccentStyle.Render(text) }

// consoleChoice indents only the selected row; neighbouring rows stay fixed.
func consoleChoice(text string, selected bool) string {
	if selected {
		return consoleHighlight("  › " + text)
	}
	return "  " + text
}

func fitConsoleLine(line string, width int) string {
	if width < 1 {
		width = 1
	}
	return ansi.Truncate(line, width, "")
}
