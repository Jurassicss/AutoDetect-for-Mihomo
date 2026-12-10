package tui

import (
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
)

func TestRenderConsoleFitsStandardTerminalAndKeepsFooter(t *testing.T) {
	body := strings.Repeat("Длинная строка для проверки переноса по ширине терминала. ", 80)
	got := renderConsole("AutoDetect", "Управление", body, "Esc — назад", 80, 24, 10_000)
	plain := ansi.Strip(got)
	lines := strings.Split(plain, "\n")

	if len(lines) > 24 {
		t.Fatalf("rendered %d lines for 24-row terminal", len(lines))
	}
	for i, line := range lines {
		if width := ansi.StringWidth(line); width > 80 {
			t.Errorf("line %d is %d cells wide (maximum 80): %q", i+1, width, line)
		}
	}
	if !strings.Contains(plain, "Esc — назад") {
		t.Fatalf("footer was not kept visible: %q", plain)
	}
	if !strings.Contains(plain, "PgUp/PgDn прокрутка") {
		t.Fatalf("long content should show a paging hint: %q", plain)
	}
	if gotPage, wantPage := consolePageHeight(24), 18; gotPage != wantPage {
		t.Fatalf("consolePageHeight(24) = %d, want %d", gotPage, wantPage)
	}
}

func TestRenderConsoleNarrowTerminal(t *testing.T) {
	body := strings.Repeat("youtube.com instagram.com rutracker.org ", 30)
	got := renderConsole("Проверка", "Состояние списка", body, "Q — выход", 50, 16, 0)
	plain := ansi.Strip(got)
	lines := strings.Split(plain, "\n")

	if len(lines) > 16 {
		t.Fatalf("rendered %d lines for 16-row terminal", len(lines))
	}
	for i, line := range lines {
		if width := ansi.StringWidth(line); width > 50 {
			t.Errorf("line %d is %d cells wide (maximum 50): %q", i+1, width, line)
		}
	}
	if !strings.Contains(plain, "Q — выход") {
		t.Fatalf("footer was not kept visible: %q", plain)
	}
	if !strings.Contains(plain, "PgUp/PgDn прокрутка") {
		t.Fatalf("long content should show a paging hint: %q", plain)
	}
}

func TestConsoleBodyLinesWrapsUnicodeAndANSI(t *testing.T) {
	lines := consoleBodyLines(consoleHighlight("Рутрекер — доступен?"), 10)
	if len(lines) < 2 {
		t.Fatalf("expected wrapped lines, got %q", lines)
	}
	for i, line := range lines {
		if width := ansi.StringWidth(line); width > 10 {
			t.Errorf("line %d is %d cells wide (maximum 10): %q", i+1, width, line)
		}
	}
}

func TestMenuSelectionDoesNotMoveFollowingRows(t *testing.T) {
	m := New("http://unused", "token")
	m.width = 80
	m.height = 24
	positions := func(view string) map[string]int {
		found := map[string]int{}
		for i, line := range strings.Split(ansi.Strip(view), "\n") {
			label := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "› "))
			for _, item := range menu {
				if label == item {
					found[item] = i
				}
			}
		}
		return found
	}
	before := positions(m.View())
	m.selected = 1
	after := positions(m.View())
	for _, item := range menu {
		a, okA := before[item]
		b, okB := after[item]
		if !okA || !okB || a != b {
			t.Fatalf("selection moved row %q: %d -> %d", item, a, b)
		}
	}
	if !strings.Contains(ansi.Strip(m.View()), "  › Домены\n") {
		t.Fatal("selected row itself must be indented")
	}
	if !strings.Contains(ansi.Strip(m.View()), "О разделе: Домены") || !strings.Contains(ansi.Strip(m.View()), menuDescriptions[1]) {
		t.Fatal("selection description must remain in a visible, labeled section")
	}
}
