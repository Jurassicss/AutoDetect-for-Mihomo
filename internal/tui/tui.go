// Package tui provides the local interactive console for AutoDetect.
package tui

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"

	"autodetect/internal/filters"
	tea "github.com/charmbracelet/bubbletea"
)

type Status struct {
	State          string     `json:"status"`
	Queue          int        `json:"queue"`
	Version        string     `json:"rules_version"`
	Database       bool       `json:"database"`
	DNSRequests    uint64     `json:"dns_requests"`
	LastDNSRequest *time.Time `json:"last_dns_request"`
	DNSDrops       uint64     `json:"dns_observation_drops"`
}
type Stats struct {
	Domains         int64      `json:"domains"`
	Pending         int64      `json:"pending"`
	Blocked         int64      `json:"blocked"`
	GeoRestricted   int64      `json:"geo_restricted"`
	IPs             int64      `json:"ips"`
	Checks          int64      `json:"checks"`
	VerificationDue int64      `json:"verification_due"`
	Measurements24h int64      `json:"measurements_24h"`
	LastMeasurement *time.Time `json:"last_measurement"`
}
type RuleProviders struct {
	Version       string `json:"version"`
	ProxyDomains  string `json:"proxy_domains"`
	DirectDomains string `json:"direct_domains"`
	ProxyIPs      string `json:"proxy_ips"`
}
type Domain struct {
	Name       string  `json:"Name"`
	Reason     string  `json:"Reason"`
	Status     string  `json:"Status"`
	Confidence float64 `json:"Confidence"`
	Requests   int64   `json:"Requests"`
}
type domainPage struct {
	Items  []Domain `json:"items"`
	Limit  int      `json:"limit"`
	Offset int      `json:"offset"`
	Total  int64    `json:"total"`
}
type SSHServer struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	Enabled        bool   `json:"enabled"`
	Host           string `json:"host"`
	Port           int    `json:"port"`
	User           string `json:"user"`
	KeyPath        string `json:"key_path"`
	KnownHostsPath string `json:"known_hosts_path"`
	TimeoutSeconds int    `json:"timeout_seconds"`
}
type SSHCheck struct {
	OK         bool      `json:"ok"`
	HTTPStatus int       `json:"http_status"`
	Error      string    `json:"error"`
	CheckedAt  time.Time `json:"checked_at"`
}
type sshResponse struct {
	Revision    int                 `json:"revision"`
	Items       []SSHServer         `json:"items"`
	Checks      map[string]SSHCheck `json:"checks"`
	MaxParallel int                 `json:"max_parallel"`
}

type Model struct {
	BaseURL, Token           string
	Client                   *http.Client
	selected                 int
	page                     string
	status                   Status
	stats                    Stats
	rules                    RuleProviders
	rows                     []string
	domains                  []Domain
	offset                   int
	search                   string
	domainSelected           int
	editing                  bool
	filterText               string
	sshServers               []SSHServer
	sshChecks                map[string]SSHCheck
	sshRevision              int
	sshMaxParallel           int
	sshSelected              int
	sshForm                  bool
	sshLimitEditing          bool
	sshLimitText             string
	sshConfirmDelete         bool
	sshFormValues            []string
	sshFormField             int
	err                      string
	width, height, scroll    int
	total                    int64
	filterConfig             filters.Config
	filterSelected           int
	inputMode, inputText     string
	confirmText, confirmPath string
	confirmBody              any
	detailName               string
	detail                   DomainDiagnostics
	busy                     bool
	loading                  bool
}

var menu = []string{"Обзор", "Домены", "Правила PROXY/DIRECT", "Исключения проверки", "SSH серверы", "Интеграция с 3x-ui", "Справка", "Выход"}
var menuPages = []string{"status", "domains", "rules", "filters", "ssh", "xui", "help", "exit"}

const domainPageSize = 10

var menuDescriptions = []string{"Здоровье сервиса, DNS запросы и ход проверок", "Поиск по всей базе, сведения и повторная проверка", "Опубликованные списки маршрутизации", "Что пропускает автоматическая проверка", "Подключения по ключам и общий лимит", "Состояние и тест подписки", "Обозначения, журнал и резервные копии", "Закрыть консоль; сервис продолжит работу"}

type refreshMsg struct {
	page       string
	detailName string
	query      string
	off        int
	total      int64
	filters    filters.Config
	detail     DomainDiagnostics
	status     Status
	stats      Stats
	rules      RuleProviders
	rows       []string
	domains    []Domain
	ssh        sshResponse
	err        error
}
type actionMsg struct{ err error }
type sshSavedMsg struct {
	err         error
	revision    int
	maxParallel int
}
type sshTestMsg struct {
	id    string
	check SSHCheck
	err   error
}

func New(baseURL, token string) Model {
	return Model{BaseURL: strings.TrimRight(baseURL, "/"), Token: token, Client: &http.Client{Timeout: 6 * time.Second}, page: "menu", sshMaxParallel: 4, loading: true}
}

type pollMsg struct{}

func pollConsole() tea.Cmd {
	return tea.Tick(5*time.Second, func(time.Time) tea.Msg { return pollMsg{} })
}
func (m Model) Init() tea.Cmd { return tea.Batch(m.refresh(), pollConsole()) }
func (m Model) refresh() tea.Cmd {
	page, off, query, detailName := m.page, m.offset, m.search, m.detailName
	return func() tea.Msg {
		var s Status
		var st Stats
		var rp RuleProviders
		var rows []string
		var ds []Domain
		var total int64
		var filterDoc filters.Config
		var detail DomainDiagnostics
		e := m.get("/api/v1/status", &s)
		if e == nil {
			e = m.get("/api/v1/stats", &st)
		}
		if e == nil && page == "domains" {
			var p domainPage
			path := fmt.Sprintf("/api/v1/domains?limit=%d&offset=%d&search=%s", domainPageSize, off, url.QueryEscape(query))
			e = m.get(path, &p)
			ds = p.Items
			total = p.Total
		}
		if e == nil && page == "domain" {
			e = m.get("/api/v1/domain-diagnostics/"+url.PathEscape(detailName), &detail)
		}
		if e == nil && page == "filters" {
			e = m.get("/api/v1/filters", &filterDoc)
		}
		if e == nil && page == "rules" {
			e = m.get("/api/v1/rules", &rp)
		}
		if e == nil && page == "xui" {
			var v struct {
				Mode       string `json:"mode"`
				Configured bool   `json:"configured"`
			}
			e = m.get("/api/v1/integrations/xui/status", &v)
			if v.Configured {
				rows = []string{"Подписка настроена.", "T — проверить загрузку и совместимость исходной подписки."}
			} else {
				rows = []string{"Подписка не настроена.", "Параметры находятся в /etc/autodetect/config.yaml, раздел subscription."}
			}
		}
		var ssh sshResponse
		if e == nil && page == "ssh" {
			e = m.get("/api/v1/ssh-servers", &ssh)
		}
		if ssh.MaxParallel == 0 {
			ssh.MaxParallel = 4 // Older API responses predate the configurable limit.
		}
		return refreshMsg{page: page, detailName: detailName, query: query, off: off, total: total, filters: filterDoc, detail: detail, status: s, stats: st, rules: rp, rows: rows, domains: ds, ssh: ssh, err: e}
	}
}
func (m Model) get(path string, out any) error {
	req, e := http.NewRequest("GET", m.BaseURL+path, nil)
	if e != nil {
		return e
	}
	req.Header.Set("Authorization", "Bearer "+m.Token)
	res, e := m.Client.Do(req)
	if e != nil {
		return e
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return fmt.Errorf("API: %s", res.Status)
	}
	return json.NewDecoder(res.Body).Decode(out)
}
func (m Model) action(method, path string, body any) tea.Cmd {
	return func() tea.Msg {
		var data []byte
		if body != nil {
			data, _ = json.Marshal(body)
		}
		req, err := http.NewRequest(method, m.BaseURL+path, bytes.NewReader(data))
		if err != nil {
			return actionMsg{err}
		}
		req.Header.Set("Authorization", "Bearer "+m.Token)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		res, err := m.Client.Do(req)
		if err != nil {
			return actionMsg{err}
		}
		defer res.Body.Close()
		if res.StatusCode < 200 || res.StatusCode >= 300 {
			body, _ := io.ReadAll(io.LimitReader(res.Body, 1024))
			return actionMsg{fmt.Errorf("API: %s: %s", res.Status, strings.TrimSpace(string(body)))}
		}
		return actionMsg{}
	}
}
func (m Model) sshSave() tea.Cmd {
	values := m.sshFormValues
	port, ep := strconv.Atoi(values[4])
	timeout, et := strconv.Atoi(values[8])
	if ep != nil || et != nil || port < 1 || port > 65535 || timeout < 1 || timeout > 10 {
		return func() tea.Msg {
			return sshSavedMsg{err: fmt.Errorf("Порт: 1–65535; таймаут: 1–10 секунд")}
		}
	}
	item := SSHServer{ID: values[0], Name: values[1], Enabled: values[2] == "да", Host: values[3], Port: port, User: values[5], KeyPath: values[6], KnownHostsPath: values[7], TimeoutSeconds: timeout}
	items := append([]SSHServer(nil), m.sshServers...)
	if m.sshSelected < len(items) && items[m.sshSelected].ID == item.ID {
		items[m.sshSelected] = item
	} else {
		items = append(items, item)
	}
	return m.sshWrite(items)
}
func (m Model) sshWrite(items []SSHServer) tea.Cmd {
	parallel := m.sshMaxParallel
	if parallel <= 0 {
		parallel = 4
	}
	return m.sshWriteWithParallel(items, parallel)
}
func (m Model) sshWriteWithParallel(items []SSHServer, parallel int) tea.Cmd {
	cmd := m.action(http.MethodPut, "/api/v1/ssh-servers", map[string]any{"revision": m.sshRevision, "items": items, "max_parallel": parallel})
	return func() tea.Msg {
		return sshSavedMsg{err: cmd().(actionMsg).err, revision: m.sshRevision + 1, maxParallel: parallel}
	}
}
func (m Model) sshSaveLimit() tea.Cmd {
	parallel, err := strconv.Atoi(m.sshLimitText)
	if err != nil || parallel < 1 {
		return func() tea.Msg {
			return sshSavedMsg{err: fmt.Errorf("Число одновременных SSH-подключений должно быть положительным целым")}
		}
	}
	return m.sshWriteWithParallel(append([]SSHServer(nil), m.sshServers...), parallel)
}
func sshValues(s SSHServer) []string {
	enabled := "нет"
	if s.Enabled {
		enabled = "да"
	}
	return []string{s.ID, s.Name, enabled, s.Host, strconv.Itoa(s.Port), s.User, s.KeyPath, s.KnownHostsPath, strconv.Itoa(s.TimeoutSeconds)}
}
func (m Model) sshTest(id string) tea.Cmd {
	base, token := m.BaseURL, m.Token
	return func() tea.Msg {
		client := &http.Client{Timeout: 15 * time.Second}
		body := bytes.NewBufferString(`{"domain":"example.com"}`)
		req, e := http.NewRequest(http.MethodPost, base+"/api/v1/ssh-servers/"+url.PathEscape(id)+"/test", body)
		if e != nil {
			return sshTestMsg{id: id, err: e}
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		res, e := client.Do(req)
		if e != nil {
			return sshTestMsg{id: id, err: e}
		}
		defer res.Body.Close()
		if res.StatusCode != 200 {
			return sshTestMsg{id: id, err: fmt.Errorf("API: %s", res.Status)}
		}
		var v SSHCheck
		if e = json.NewDecoder(res.Body).Decode(&v); e != nil {
			return sshTestMsg{id: id, err: e}
		}
		return sshTestMsg{id: id, check: v}
	}
}
func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch v := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = v.Width, v.Height
		return m, nil
	case pollMsg:
		if !m.busy && !m.sshForm && !m.sshLimitEditing && !m.editing && !m.sshConfirmDelete && m.inputMode == "" && m.confirmText == "" && (m.page == "status" || m.page == "menu" || m.page == "ssh") {
			return m, tea.Batch(pollConsole(), m.refresh())
		}
		return m, pollConsole()
	case filterSavedMsg:
		m.busy = false
		if v.err != nil {
			m.err = v.err.Error()
			return m, nil
		}
		m.editing = false
		m.err = "Фильтры сохранены"
		return m.reload()
	case sshSavedMsg:
		m.busy = false
		if v.err != nil {
			m.err = v.err.Error()
			return m, nil
		}
		m.sshRevision = max(m.sshRevision, v.revision)
		if v.maxParallel > 0 {
			m.sshMaxParallel = v.maxParallel
		}
		m.sshForm = false
		m.sshLimitEditing = false
		m.err = "Сохранено"
		return m.reload()
	case sshTestMsg:
		m.busy = false
		if v.err != nil {
			m.err = v.err.Error()
			return m, nil
		}
		if m.sshChecks == nil {
			m.sshChecks = map[string]SSHCheck{}
		}
		m.sshChecks[v.id] = v.check
		if v.check.OK {
			m.err = "SSH проверка успешна"
		} else {
			m.err = "SSH проверка: " + v.check.Error
			if v.check.Error == "" {
				m.err = fmt.Sprintf("SSH доступен, сайт вернул HTTP %d", v.check.HTTPStatus)
			}
		}
	case refreshMsg:
		if v.page == "domain" && v.detailName != m.detailName {
			return m, nil
		}
		if v.page == "domains" && (v.query != m.search || v.off != m.offset) {
			return m, nil
		}
		if v.page != m.page {
			return m, nil
		}
		m.loading = false
		if v.status.State != "" {
			m.status = v.status
		}
		if v.err == nil {
			m.status, m.stats, m.rules, m.rows, m.domains = v.status, v.stats, v.rules, v.rows, v.domains
			m.total = v.total
			if m.domainSelected >= len(m.domains) {
				m.domainSelected = max(0, len(m.domains)-1)
			}
			if m.page == "filters" {
				m.filterConfig = v.filters
			}
			if m.page == "domain" {
				m.detail = v.detail
			}
		}
		if m.page == "ssh" && v.err == nil && v.ssh.Revision >= m.sshRevision {
			m.sshServers, m.sshChecks, m.sshRevision = v.ssh.Items, v.ssh.Checks, v.ssh.Revision
			m.sshMaxParallel = v.ssh.MaxParallel
		}
		if m.sshSelected >= len(m.sshServers) {
			m.sshSelected = max(0, len(m.sshServers)-1)
		}
		if v.err != nil {
			m.err = v.err.Error()
		} else {
			m.err = ""
		}
	case actionMsg:
		m.busy = false
		if v.err != nil {
			m.err = v.err.Error()
		} else {
			m.err = "Готово"
			if m.page == "domains" || m.page == "ssh" || m.page == "filters" || m.page == "domain" {
				return m.reload()
			}
		}
	case tea.KeyMsg:
		if v.String() == "ctrl+c" {
			return m, tea.Quit
		}
		if m.busy {
			return m, nil
		}
		if m.confirmText != "" {
			if v.String() == "y" {
				m.confirmText = ""
				return m.perform(m.action(http.MethodPatch, m.confirmPath, m.confirmBody))
			}
			m.confirmText = ""
			m.err = "Действие отменено"
			return m, nil
		}
		if m.inputMode != "" {
			return m.updateInput(v)
		}
		if v.String() == "pgdown" {
			_, _, body, _ := m.pageContent()
			m.scroll = min(m.scroll+consolePageHeight(m.height), max(0, len(consoleBodyLines(body, m.width))-consolePageHeight(m.height)))
			return m, nil
		}
		if v.String() == "pgup" {
			m.scroll = max(0, m.scroll-consolePageHeight(m.height))
			return m, nil
		}
		if m.sshConfirmDelete {
			m.sshConfirmDelete = false
			if v.String() == "y" && m.sshSelected < len(m.sshServers) {
				items := append([]SSHServer(nil), m.sshServers[:m.sshSelected]...)
				items = append(items, m.sshServers[m.sshSelected+1:]...)
				return m.perform(m.sshWrite(items))
			}
			m.err = "Удаление отменено"
			return m, nil
		}
		if m.sshLimitEditing {
			switch v.String() {
			case "ctrl+c":
				return m, tea.Quit
			case "esc":
				m.sshLimitEditing = false
				m.err = "Изменение лимита отменено"
			case "enter":
				return m.perform(m.sshSaveLimit())
			case "backspace":
				if len(m.sshLimitText) > 0 {
					m.sshLimitText = m.sshLimitText[:len(m.sshLimitText)-1]
				}
			default:
				if v.Type == tea.KeyRunes {
					for _, r := range v.Runes {
						if r >= '0' && r <= '9' {
							m.sshLimitText += string(r)
						}
					}
				}
			}
			return m, nil
		}
		if m.sshForm {
			switch v.String() {
			case "ctrl+c":
				return m, tea.Quit
			case "esc":
				m.sshForm = false
				m.err = "Редактирование отменено"
			case "tab", "shift+tab":
				if v.String() == "tab" {
					m.sshFormField = 1 + (m.sshFormField % (len(m.sshFormValues) - 1))
				} else {
					m.sshFormField--
					if m.sshFormField < 1 {
						m.sshFormField = len(m.sshFormValues) - 1
					}
				}
			case "enter":
				if m.sshFormField < len(m.sshFormValues)-1 {
					m.sshFormField++
				} else {
					return m.perform(m.sshSave())
				}
			case "backspace":
				if m.sshFormField > 0 && m.sshFormField != 2 && len(m.sshFormValues[m.sshFormField]) > 0 {
					runes := []rune(m.sshFormValues[m.sshFormField])
					m.sshFormValues[m.sshFormField] = string(runes[:len(runes)-1])
				}
			case "ctrl+u":
				if m.sshFormField > 0 && m.sshFormField != 2 {
					m.sshFormValues[m.sshFormField] = ""
				}
			case " ":
				if m.sshFormField == 2 {
					if m.sshFormValues[2] == "да" {
						m.sshFormValues[2] = "нет"
					} else {
						m.sshFormValues[2] = "да"
					}
				} else {
					m.sshFormValues[m.sshFormField] += " "
				}
			default:
				if v.Type == tea.KeyRunes && m.sshFormField > 0 && m.sshFormField != 2 {
					for _, r := range v.Runes {
						if !unicode.IsControl(r) && len(m.sshFormValues[m.sshFormField]) < 1024 {
							m.sshFormValues[m.sshFormField] += string(r)
						}
					}
				}
			}
			return m, nil
		}
		if m.editing {
			return m.updateFilterInput(v)
		}

		switch v.String() {
		case "ctrl+c", "q":
			if m.page == "menu" {
				return m, tea.Quit
			}
			m.page = "menu"
		case "up", "k":
			if m.page == "menu" && m.selected > 0 {
				m.selected--
			} else if m.page == "domains" && m.domainSelected > 0 {
				m.domainSelected--
			} else if m.page == "filters" && m.filterSelected > 0 {
				m.filterSelected--
			} else if m.page == "ssh" && m.sshSelected > 0 {
				m.sshSelected--
			}
		case "down", "j":
			if m.page == "menu" && m.selected < len(menu)-1 {
				m.selected++
			} else if m.page == "domains" && m.domainSelected < len(m.domains)-1 {
				m.domainSelected++
			} else if m.page == "filters" && m.filterSelected < 7 {
				m.filterSelected++
			} else if m.page == "ssh" && m.sshSelected < len(m.sshServers)-1 {
				m.sshSelected++
			}
		case "tab":
			if m.page == "menu" {
				m.selected = (m.selected + 1) % len(menu)
			} else if m.page == "domains" && int64(m.offset+domainPageSize) < m.total {
				m.offset += domainPageSize
				m.domains = nil
				m.domainSelected = 0
				m.scroll = 0
				return m.reload()
			}
		case "enter":
			if m.page == "menu" {
				m.page = menuPages[m.selected]
				m.scroll = 0
				m.err = ""
				if m.page == "exit" {
					return m, tea.Quit
				}
				m.offset = 0
				if m.page == "domains" {
					m.domains = nil
					m.domainSelected = 0
				}
				return m.reload()
			}
			if m.page == "domains" && len(m.domains) > 0 {
				m.detailName = m.domains[m.domainSelected].Name
				m.detail = DomainDiagnostics{Name: m.detailName}
				m.page = "domain"
				m.scroll = 0
				return m.reload()
			}

			if m.page == "ssh" {
				if len(m.sshServers) > 0 {
					m.sshFormValues = sshValues(m.sshServers[m.sshSelected])
					m.sshForm = true
					m.scroll = 0
					m.sshFormField = 1
				}
				return m, nil
			}
		case "p", "d":
			if m.page == "domains" && len(m.domains) > 0 {
				return m.confirmDomain(v.String(), m.domains[m.domainSelected].Name)
			}
			if m.page == "domain" && m.detail.Observed {
				return m.confirmDomain(v.String(), m.detail.Name)
			}
			if v.String() == "d" && m.page == "ssh" && len(m.sshServers) > 0 {
				m.sshConfirmDelete = true
				m.err = "Удалить сервер? Y подтвердить • любая другая клавиша отменить"
				return m, nil
			}
		case "e":
			if m.page == "filters" {
				m.editing = true
				m.scroll = 0
				m.filterText = strings.Join(m.filterValues(m.filterSelected), " ")
				m.err = "Изменяется только выбранное поле. Значения через пробел. Enter сохранить • Esc отмена • Ctrl+U очистить"
			}
			if m.page == "ssh" && len(m.sshServers) > 0 {
				m.sshFormValues = sshValues(m.sshServers[m.sshSelected])
				m.sshForm = true
				m.scroll = 0
				m.sshFormField = 1
				return m, nil
			}
		case "a":
			if m.page == "domains" {
				m.inputMode = "candidate"
				m.inputText = ""
				m.err = ""
				return m, nil
			}
			if m.page == "ssh" {
				idBytes := make([]byte, 8)
				_, _ = rand.Read(idBytes)
				m.sshFormValues = []string{hex.EncodeToString(idBytes), "", "да", "", "22", "root", "/etc/autodetect/foreign_ssh_key", "/etc/autodetect/foreign_known_hosts", "3"}
				m.sshForm = true
				m.scroll = 0
				m.sshFormField = 1
				return m, nil
			}
		case "c", "C":
			if m.page == "ssh" {
				parallel := m.sshMaxParallel
				if parallel <= 0 {
					parallel = 4
				}
				m.sshLimitText = strconv.Itoa(parallel)
				m.sshLimitEditing = true
				m.scroll = 0
				m.err = ""
				return m, nil
			}
		case " ":
			if m.page == "ssh" && len(m.sshServers) > 0 {
				items := append([]SSHServer(nil), m.sshServers...)
				items[m.sshSelected].Enabled = !items[m.sshSelected].Enabled
				return m.perform(m.sshWrite(items))
			}
		case "t":
			if m.page == "domain" {
				if m.detail.ManualOverride != nil {
					m.err = "Для домена действует ручное решение; автоматическая проверка его не изменит"
					return m, nil
				}
				return m.perform(m.action(http.MethodPost, "/api/v1/domains/candidates", map[string]any{"domains": []string{m.detailName}}))
			}
			if m.page == "ssh" && len(m.sshServers) > 0 {
				return m.perform(m.sshTest(m.sshServers[m.sshSelected].ID))
			}
			if m.page == "xui" {
				return m.perform(m.action(http.MethodPost, "/api/v1/integrations/xui/test", map[string]bool{}))
			}
		case "esc":
			if m.page == "domain" {
				m.page = "domains"
				m.scroll = 0
				return m.reload()
			}
			m.page = "menu"
			m.scroll = 0
			m.err = ""
		case "r":
			return m.reload()
		case "left":
			if m.page == "domains" && m.offset > 0 {
				m.offset = max(0, m.offset-domainPageSize)
				m.domains = nil
				m.domainSelected = 0
				m.scroll = 0
				return m.reload()
			}
		case "right":
			if m.page == "domains" && int64(m.offset+domainPageSize) < m.total {
				m.offset += domainPageSize
				m.domains = nil
				m.domainSelected = 0
				m.scroll = 0
				return m.reload()
			}
		case "/":
			if m.page == "domains" {
				m.inputMode = "search"
				m.inputText = m.search
				return m, nil
			}

		}
	}
	return m, nil
}
func (m Model) View() string {
	title, subtitle, body, footer := m.pageContent()
	return renderConsole(title, subtitle, body, footer, m.width, m.height, m.scroll)
}
func (m Model) pageContent() (string, string, string, string) {
	var b strings.Builder
	title := "AutoDetect / Главное меню"
	subtitle := "Управление сервером"
	footer := "↑/↓ выбор · Enter открыть · R обновить · Q выход"
	if m.err != "" {
		b.WriteString(consoleHighlight(m.err) + "\n\n")
	}
	if m.busy {
		b.WriteString(consoleHighlight("Выполняется… дождитесь результата") + "\n\n")
	}
	switch m.page {
	case "menu":
		fmt.Fprintf(&b, "Сервис: %s   База: %s   Домены: %d   Проверок за сутки: %d\n\n", m.status.State, availability(m.status.Database), m.stats.Domains, m.stats.Measurements24h)
		fmt.Fprintf(&b, "DNS запросов с запуска: %d\n\n", m.status.DNSRequests)
		subtitle = "Выберите раздел • Enter открыть"
		for i, item := range menu {
			fmt.Fprintln(&b, consoleChoice(item, i == m.selected))
		}
		fmt.Fprintf(&b, "\n%s\n%s\n", consoleHeading("О разделе: "+menu[m.selected]), menuDescriptions[m.selected])

	case "status", "stats":
		title = "AutoDetect / Обзор"
		subtitle = "Автообновление раз в 5 секунд • счётчики DNS с запуска сервиса"
		fmt.Fprintf(&b, "Сервис: %s\nPostgreSQL: %s\nВерсия правил: %s\n\n", m.status.State, availability(m.status.Database), m.status.Version)
		fmt.Fprintf(&b, "Известных доменов: %d\nОжидают подтверждения: %d\nЗаблокировано: %d\nРегионально ограничено: %d\nСейчас готовы к проверке: %d\nПроверок доступности за сутки: %d\nПоследняя проверка: %s\n\n", m.stats.Domains, m.stats.Pending, m.stats.Blocked, m.stats.GeoRestricted, m.stats.VerificationDue, m.stats.Measurements24h, localTime(m.stats.LastMeasurement))
		fmt.Fprintf(&b, "DNS запросов с запуска: %d\nПоследний DNS запрос: %s\nБуфер DNS наблюдений: %d\nПотеряно наблюдений DNS: %d\n", m.status.DNSRequests, localTime(m.status.LastDNSRequest), m.status.Queue, m.status.DNSDrops)
		if m.status.DNSRequests == 0 {
			b.WriteString("\nНовых DNS запросов пока нет. Для обнаружения сайтов\nклиенты должны использовать DoH AutoDetect. Один rule-provider\nпередаёт правила, но не сообщает о посещённых доменах.\n")
		}
	case "domains":
		title = "AutoDetect / Домены"
		subtitle = "Поиск по всей базе • Enter открывает сведения"
		fmt.Fprintf(&b, "Поиск: %s   Найдено: %d   Страница: %d\n\n", m.search, m.total, m.offset/domainPageSize+1)
		for i, d := range m.domains {
			fmt.Fprintln(&b, consoleChoice(d.Name+"  —  "+domainStatusText(d.Status, d.Reason), i == m.domainSelected))
		}
		if m.loading {
			b.WriteString("Загружаю список доменов…\n")
		} else if len(m.domains) == 0 {
			b.WriteString("Домены не найдены. / изменить поиск • A добавить на проверку\n")
		}
		footer = "↑/↓ выбор · Enter сведения · / поиск · ←/→ страницы · A добавить · P/D маршрут · Esc меню"
	case "domain":
		title = "AutoDetect / " + m.detailName
		subtitle = "Результат автоматической проверки и опубликованное правило"
		d := m.detail
		if m.loading {
			b.WriteString("Получаю результаты проверки…\n")
		} else if !d.Observed {
			b.WriteString("Домен ещё не поступал на сервер.\nМожно добавить его на проверку клавишей T.\n")
		} else {
			fmt.Fprintf(&b, "Статус: %s\nЕсть в PROXY списке: %s\nНаблюдений: %d\nПоследнее наблюдение: %s\nПоследняя смена статуса: %s\nСледующая проверка: %s\nПодтверждений подряд: %d\n", statusName(d.Status), yesNo(d.ProxyRule), d.Requests, localTime(d.LastSeen), localTime(d.LastChecked), localTime(d.NextCheck), d.Streak)
			reason := strings.TrimSpace(d.Reason)
			if reason == "" {
				reason = defaultReason(d.Status)
			}
			if reason != "" {
				fmt.Fprintf(&b, "Причина: %s\n", reason)
			}
			if d.ManualOverride != nil {
				fmt.Fprintf(&b, "Ручное решение: %s\n", *d.ManualOverride)
			}
			fmt.Fprintf(&b, "Последний раунд проверки: %s\n", localTime(d.VerifiedAt))
			if d.LastError != "" {
				fmt.Fprintf(&b, "Ошибка проверки: %s\n", d.LastError)
			}
			if len(d.Evidence) > 0 {
				b.WriteString("\nПоследние сетевые результаты:\n")
				for _, e := range d.Evidence {
					fmt.Fprintf(&b, "  %s / %s: %s", e.Source, e.Country, evidenceNodeState(e))
					if e.PageState != "" {
						fmt.Fprintf(&b, "; страница: %s", pageStateName(e.PageState))
					}
					if e.HTTPStatus > 0 {
						fmt.Fprintf(&b, " (HTTP %d)", e.HTTPStatus)
					}
					if e.FailureSource != "" {
						fmt.Fprintf(&b, " (%s)", e.FailureSource)
					}
					b.WriteByte('\n')
					if e.Reason != "" {
						fmt.Fprintf(&b, "    Причина: %s\n", e.Reason)
					}
					if len(e.RedirectChain) > 1 {
						fmt.Fprintf(&b, "    Редиректы: %s\n", strings.Join(e.RedirectChain, " → "))
					} else if e.FinalDomain != "" {
						fmt.Fprintf(&b, "    Конечный узел: %s\n", e.FinalDomain)
					}
					if e.BotChallenge {
						b.WriteString("    CAPTCHA / проверка бота: результат неопределён\n")
					}
				}
			}
			if d.Status == "uncertain" {
				if d.ProxyRule {
					b.WriteString("\nПравило PROXY сохранено: неоднозначный результат сам по себе его не снимает.\n")
				}
				b.WriteString("HTTP 403 и CAPTCHA сами по себе не доказывают блокировку.\n")
				b.WriteString("Для снятия автоматического PROXY нужны два успешных ответа конечного HTTPS узла из России; ошибка страницы при доступном узле не считается недоступностью узла.\n")
				if d.ManualOverride != nil && (*d.ManualOverride == "manual_proxy" || *d.ManualOverride == "proxy") {
					b.WriteString("Ручной PROXY не меняется автоматической проверкой.\n")
				} else {
					b.WriteString("Автоматический PROXY снимается после двух последовательных успешных проверок из России.\n")
				}
			}
		}
		footer = "T поставить на повторную проверку · P PROXY · D DIRECT · R обновить · Esc к списку"
	case "rules":
		title = "AutoDetect / Правила"
		subtitle = "Эти списки загружает Clash; его остальные правила продолжают действовать"
		fmt.Fprintf(&b, "Версия: %s\n\nPROXY — домены:\n%s\n\nDIRECT — домены:\n%s", m.rules.Version, ruleList(m.rules.ProxyDomains), ruleList(m.rules.DirectDomains))
	case "filters":
		title = "AutoDetect / Исключения проверки"
		subtitle = "Эти настройки пропускают проверки; они не являются списком сайтов для PROXY"
		for i, label := range filterLabels {

			values := shortValues(m.filterValues(i))
			if i == 0 && len(m.filterValues(i)) == 0 {
				values = "ru, рф, su (по умолчанию)"
			}
			fmt.Fprintf(&b, "%s\n    %s\n", consoleChoice(label, i == m.filterSelected), values)
		}
		b.WriteString("\nСписки «Включить» отменяют пользовательские исключения.\nИзменение одного поля сохраняет остальные фильтры.\n")
		if m.editing {
			b.Reset()
			b.WriteString("Изменяется только выбранное поле; остальные фильтры сохраняются.\n\n")
			if m.filterSelected == 0 {
				b.WriteString("Пустой список зон включает значения по умолчанию: ru, рф, su.\n")
			}
			if m.err != "" {
				b.WriteString(m.err + "\n")
			}
			fmt.Fprintf(&b, "\n%s: %s_\n", filterLabels[m.filterSelected], m.filterText)
			footer = "Значения через пробел · Ctrl+U очистить · Enter сохранить · Esc отмена"
		} else {
			footer = "↑/↓ поле · E изменить · R обновить · Esc меню"
		}
	case "ssh":
		title = "AutoDetect / SSH серверы"
		subtitle = "Настройки применяются сразу • ключи хранятся в файлах на этом сервере"
		fmt.Fprintf(&b, "Одновременных SSH подключений: %d\n\n", m.sshMaxParallel)
		if m.sshForm {
			labels := []string{"ID", "Название", "Включён (пробел переключает)", "Адрес", "Порт", "Пользователь", "Путь к приватному ключу", "Путь known_hosts", "Таймаут, сек"}
			for i := 1; i < len(labels); i++ {
				fmt.Fprintln(&b, consoleChoice(labels[i]+": "+m.sshFormValues[i], i == m.sshFormField))
			}
			footer = "Tab/Shift+Tab поле · Ctrl+U очистить · Enter далее/сохранить в последнем поле · Esc отмена"
		} else {
			perPage := max(1, (consolePageHeight(m.height)-6)/3)
			start := m.sshSelected / perPage * perPage
			end := min(len(m.sshServers), start+perPage)
			if len(m.sshServers) > perPage {
				fmt.Fprintf(&b, "Серверы %d–%d из %d\n", start+1, end, len(m.sshServers))
			}
			for i := start; i < end; i++ {
				s := m.sshServers[i]

				c := m.sshChecks[s.ID]
				fmt.Fprintf(&b, "%s\n    %s@%s:%d", consoleChoice(s.Name+" — "+onOff(s.Enabled), i == m.sshSelected), s.User, s.Host, s.Port)
				if c.CheckedAt.IsZero() {
					b.WriteString(" · ещё не проверен\n")
				} else {
					fmt.Fprintf(&b, " · HTTP %d · %s\n", c.HTTPStatus, localTime(&c.CheckedAt))
					if c.Error != "" {
						fmt.Fprintf(&b, "    %s\n", c.Error)
					}
				}
			}
			if len(m.sshServers) == 0 {
				b.WriteString("Серверов нет. A — добавить SSH сервер.\n")
			}
			footer = "↑/↓ узел · A добавить · E/Enter изменить · Space вкл/выкл · T тест · D удалить · C лимит · Esc меню"
			if m.sshLimitEditing {
				fmt.Fprintf(&b, "\nНовый лимит параллельных SSH-подключений: %s_\n", m.sshLimitText)
				footer = "Enter сохранить · Backspace удалить цифру · Esc отменить"
			}
		}
	case "xui":
		title = "AutoDetect / Интеграция с 3x-ui"
		subtitle = "Проверка подписки не изменяет настройки 3x-ui"
		b.WriteString(strings.Join(m.rows, "\n"))
		b.WriteString("\n\nЧтобы домены поступали автоматически, в активной подписке\nдолжен использоваться DoH AutoDetect. Подключение только\nсписка правил не передаёт серверу DNS запросы.\n")
		footer = "T проверить подписку · R обновить · Esc меню"
	case "help":
		title = "AutoDetect / Справка"
		subtitle = "Действующие функции и команды обслуживания"
		b.WriteString("Enter открывает сведения. Изменения маршрута требуют подтверждения.\nЗаблокированные сайты находятся в «Правила PROXY/DIRECT».\n«Исключения проверки» — ресурсы, которые анализировать не нужно.\n\nПоиск доменов: /, введите имя, Enter. A ставит домен на проверку.\nПроверка не означает принудительное добавление в PROXY.\n\nЖурнал службы:\n  sudo journalctl -u autodetect -n 50 --no-pager\n\nРезервная копия (новый каталог):\n  sudo autodetectctl backup /var/backups/autodetect/backup-NEW\n\nКонфигурация DNS и интервалов:\n  sudoedit /etc/autodetect/config.yaml\n  sudo systemctl restart autodetect\n\nИнструкция: deploy/OPERATIONS.md\nЗакрытие консоли не останавливает сервер.\n")
	default:
		b.WriteString("Выберите раздел меню.")
	}
	if m.page != "menu" && footer == "↑/↓ выбор · Enter открыть · R обновить · Q выход" {
		footer = "R обновить · PgUp/PgDn прокрутка · Esc меню · Q меню"
	}
	if m.inputMode != "" {
		label := "Поиск домена"
		if m.inputMode == "candidate" {
			label = "Домены для проверки (через пробел)"
		}
		b.WriteString("\n\n" + label + ": " + m.inputText + "_")
		footer = "Enter применить · Ctrl+U очистить · Esc отмена"
	}
	if m.confirmText != "" {
		b.Reset()
		b.WriteString(m.confirmText)
		footer = "Y подтвердить · любая другая клавиша отменить"
	}
	if m.sshConfirmDelete {
		b.Reset()
		b.WriteString("Удалить выбранный SSH сервер из списка?\nЭто действие не удаляет файлы ключей.\n")
		footer = "Y подтвердить · любая другая клавиша отменить"
	}
	return title, subtitle, b.String(), footer
}
func yesNo(v bool) string {
	if v {
		return "да"
	}
	return "нет"
}
func availability(v bool) string {
	if v {
		return "доступна"
	}
	return "нет данных"
}
func onOff(v bool) string {
	if v {
		return "включён"
	}
	return "выключен"
}
func Run(baseURL, token string) error {
	_, e := tea.NewProgram(New(baseURL, token), tea.WithAltScreen()).Run()
	return e
}
