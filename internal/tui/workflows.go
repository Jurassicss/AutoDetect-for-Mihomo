package tui

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"

	"autodetect/internal/filters"
	"autodetect/internal/verification"
	tea "github.com/charmbracelet/bubbletea"
	"gopkg.in/yaml.v3"
)

type DomainDiagnostics struct {
	Observed       bool                    `json:"observed"`
	Name           string                  `json:"name"`
	Status         string                  `json:"status"`
	Reason         string                  `json:"reason"`
	Requests       int64                   `json:"requests"`
	Confidence     float64                 `json:"confidence"`
	ManualOverride *string                 `json:"manual_override"`
	LastSeen       *time.Time              `json:"last_seen"`
	LastChecked    *time.Time              `json:"last_checked"`
	VerifiedAt     *time.Time              `json:"verified_at"`
	Verdict        string                  `json:"verdict"`
	Streak         int                     `json:"streak"`
	NextCheck      *time.Time              `json:"next_check"`
	LastError      string                  `json:"last_error"`
	ProxyRule      bool                    `json:"proxy_rule"`
	Evidence       []verification.Evidence `json:"evidence"`
}
type filterSavedMsg struct{ err error }

func (m Model) perform(cmd tea.Cmd) (tea.Model, tea.Cmd) { m.busy = true; m.err = ""; return m, cmd }
func (m Model) confirmDomain(key, name string) (tea.Model, tea.Cmd) {
	route := "PROXY"
	state := "manual_proxy"
	if key == "d" {
		route = "DIRECT"
		state = "manual_direct"
	}
	m.confirmText = fmt.Sprintf("Принудительно направить %s через %s?\nЭто ручное решение: автоматические проверки не смогут его изменить.\nY подтвердить • любая другая клавиша отменить", name, route)
	m.confirmPath = "/api/v1/domains/" + url.PathEscape(name)
	m.confirmBody = map[string]string{"status": state}
	return m, nil
}
func editRunes(current string, v tea.KeyMsg, maxLen int) string {
	if v.Type == tea.KeyBackspace {
		r := []rune(current)
		if len(r) > 0 {
			return string(r[:len(r)-1])
		}
		return current
	}
	if v.String() == "ctrl+u" {
		return ""
	}
	if v.Type == tea.KeyRunes {
		for _, r := range v.Runes {
			if !unicode.IsControl(r) && len(current) < maxLen {
				current += string(r)
			}
		}
	}
	if v.Type == tea.KeySpace && len(current) < maxLen {
		current += " "
	}
	return current
}
func (m Model) updateInput(v tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch v.String() {
	case "esc":
		m.inputMode = ""
		m.err = "Ввод отменён"
	case "enter":
		mode := m.inputMode
		value := strings.TrimSpace(m.inputText)
		if mode == "search" {
			m.search = value
			m.offset = 0
			m.domainSelected = 0
			m.domains = nil
			m.inputMode = ""
			m.scroll = 0
			return m, m.refresh()
		}
		if mode == "candidate" {
			names := strings.Fields(value)
			if len(names) == 0 || len(names) > 20 {
				m.err = "Укажите от 1 до 20 доменов через пробел"
				return m, nil
			}
			for i, name := range names {
				var err error
				names[i], err = verification.ValidateDomain(name)
				if err != nil {
					m.err = "Нужно имя домена без https:// и пути: " + name
					return m, nil
				}
			}
			m.inputMode = ""
			return m.perform(m.action(http.MethodPost, "/api/v1/domains/candidates", map[string]any{"domains": names}))
		}
	default:
		m.inputText = editRunes(m.inputText, v, 2048)
	}
	return m, nil
}

var filterLabels = []string{"Исключить: доменные зоны", "Исключить: страны IP", "Исключить: суффиксы доменов", "Исключить: точные домены", "Исключить: IP / CIDR", "Включить: точные домены", "Включить: суффиксы доменов", "Включить: IP / CIDR"}
var filterFields = []string{"exclude.tld", "exclude.countries", "exclude.domain_suffixes", "exclude.domains", "exclude.cidr", "include.domains", "include.domain_suffixes", "include.cidr"}

func (m Model) filterValues(index int) []string { return filterFieldValues(m.filterConfig, index) }
func filterFieldValues(c filters.Config, index int) []string {
	switch index {
	case 0:
		return c.Exclude.TLDs
	case 1:
		return c.Exclude.Countries
	case 2:
		return c.Exclude.DomainSuffixes
	case 3:
		return c.Exclude.Domains
	case 4:
		return c.Exclude.CIDRs
	case 5:
		return c.Include.Domains
	case 6:
		return c.Include.DomainSuffixes
	case 7:
		return c.Include.CIDRs
	}
	return nil
}
func setFilterValues(c *filters.Config, index int, v []string) {
	switch index {
	case 0:
		c.Exclude.TLDs = v
	case 1:
		c.Exclude.Countries = v
	case 2:
		c.Exclude.DomainSuffixes = v
	case 3:
		c.Exclude.Domains = v
	case 4:
		c.Exclude.CIDRs = v
	case 5:
		c.Include.Domains = v
	case 6:
		c.Include.DomainSuffixes = v
	case 7:
		c.Include.CIDRs = v
	}
}
func (m Model) updateFilterInput(v tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch v.String() {
	case "esc":
		m.editing = false
		m.err = "Изменение отменено"
	case "enter":
		draft := m.filterConfig
		setFilterValues(&draft, m.filterSelected, strings.Fields(m.filterText))
		if _, err := filters.New(draft, nil); err != nil {
			m.err = "Ошибка: " + err.Error()
			return m, nil
		}
		cmd := func() tea.Msg {
			return filterSavedMsg{m.action(http.MethodPatch, "/api/v1/filters", map[string]any{"field": filterFields[m.filterSelected], "before": m.filterValues(m.filterSelected), "values": strings.Fields(m.filterText)})().(actionMsg).err}
		}
		return m.perform(cmd)
	default:
		m.filterText = editRunes(m.filterText, v, 16384)
	}
	return m, nil
}
func statusName(s string) string {
	switch s {
	case "pending":
		return "Ожидает подтверждения"
	case "available":
		return "Узел доступен из России"
	case "blocked":
		return "Заблокирован"
	case "geo_restricted":
		return "Региональное ограничение"
	case "excluded":
		return "Исключён из проверки"
	case "uncertain":
		return "Причина уточняется"
	case "manual_direct":
		return "Ручной DIRECT"
	case "manual_proxy":
		return "Ручной PROXY"
	case "unavailable":
		return "Недоступен"
	case "reachable":
		return "Доступен"
	}
	return s
}
func localTime(t *time.Time) string {
	if t == nil {
		return "ещё нет"
	}
	return t.In(time.FixedZone("MSK", 3*3600)).Format("02.01 15:04:05") + " МСК"
}
func shortValues(v []string) string {
	if len(v) == 0 {
		return "—"
	}
	return strings.Join(v, ", ")
}
func ruleList(raw string) string {
	var doc struct {
		Payload []string `yaml:"payload"`
	}
	if yaml.Unmarshal([]byte(raw), &doc) != nil {
		return "Не удалось прочитать список"
	}
	if len(doc.Payload) == 0 {
		return "Список пуст"
	}
	return strings.Join(doc.Payload, "\n")
}

func (m Model) reload() (tea.Model, tea.Cmd) { m.loading = true; return m, m.refresh() }

func defaultReason(status string) string {
	switch status {
	case "uncertain":
		return "Проверка не дала однозначного результата."
	case "pending":
		return "Ожидает двух согласованных проверок."
	case "available":
		return "Узел отвечает из России."
	case "blocked":
		return "Доступ из России ограничен по результатам повторных проверок."
	case "geo_restricted":
		return "Узел сообщает об ограничении по региону."
	case "excluded":
		return "Домен пропускается из-за настроенных исключений."
	case "manual_proxy":
		return "Маршрут PROXY задан вручную."
	case "manual_direct":
		return "Маршрут DIRECT задан вручную."
	}
	return ""
}
func domainStatusText(status, reason string) string {
	label := statusName(status)
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = defaultReason(status)
	}
	if reason == "" {
		return label
	}
	if status == "uncertain" && strings.TrimSpace(reason) != "" {
		// A concrete verification cause is more useful in the list than the
		// generic state label; the detail card still shows both status and reason.
		label = ""
	}
	// Keep a long explanation from swallowing the whole selectable row; the
	// detail card retains the complete reason and wraps it to terminal width.
	runes := []rune(reason)
	if len(runes) > 100 {
		reason = string(runes[:97]) + "…"
	}
	if label == "" {
		return reason
	}
	return label + " · " + reason
}

func evidenceNodeState(e verification.Evidence) string {
	if e.NodeReachable || e.HTTPStatus > 0 {
		return "HTTP-ответ получен"
	}
	if e.FailureSource != "" {
		return "HTTP-ответ не получен"
	}
	return "HTTP-доступность не установлена"
}
func pageStateName(state string) string {
	switch state {
	case "ok":
		return "ответ без ошибки страницы"
	case "page_error":
		return "ошибка страницы"
	case "access_denied":
		return "отказ в доступе"
	case "rate_limited":
		return "ограничение частоты запросов"
	case "service_error":
		return "ошибка сервиса"
	case "challenge":
		return "проверка бота/CAPTCHA"
	case "redirect":
		return "редирект не завершён"
	case "incomplete":
		return "ответ не завершён"
	case "unknown":
		return "не определено"
	default:
		return state
	}
}
