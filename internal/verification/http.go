package verification

import (
	"fmt"
	"strings"
)

// PageState describes the HTTP application response independently of routing.
func PageState(status int) string {
	switch {
	case status >= 200 && status < 300:
		return "ok"
	case status >= 300 && status < 400:
		return "redirect"
	case status == 403 || status == 451:
		return "access_denied"
	case status == 429:
		return "rate_limited"
	case status >= 400 && status < 500:
		return "page_error"
	case status >= 500 && status < 600:
		return "service_error"
	default:
		return "unknown"
	}
}

// RouteUsableHTTP includes ordinary API/page errors: a 404 for / is not a
// network failure. Access denials, rate limiting, redirects and 5xx need context.
func RouteUsableHTTP(status int) bool { s := PageState(status); return s == "ok" || s == "page_error" }

func FailureReason(err string) string {
	switch {
	case err == "":
		return "Ответ ещё не получен"
	case strings.Contains(err, "DNS NXDOMAIN"):
		return "DNS: домен не существует (NXDOMAIN)"
	case strings.Contains(err, "DNS SERVFAIL"):
		return "DNS: ошибка сервера (SERVFAIL)"
	case strings.Contains(err, "DNS"):
		return "DNS: не удалось получить актуальные адреса"
	case strings.Contains(err, "certificate"):
		return "TLS: сертификат не прошёл проверку"
	case strings.Contains(err, "redirect loop"):
		return "Редиректы: обнаружен цикл"
	case strings.Contains(err, "redirect limit"):
		return "Редиректы: превышен предел переходов"
	case strings.Contains(err, "redirect"):
		return "Редиректы: небезопасный или некорректный переход"
	case strings.Contains(err, "non-public"):
		return "DNS указал непубличный адрес; запрос остановлен"
	case strings.Contains(err, "HTTP response incomplete"):
		return "HTTP: ответ страницы получен не полностью"
	case strings.Contains(err, "HTTP request"):
		return "TLS установлен, но HTTP-ответ не получен"
	case strings.Contains(err, "TLS") && strings.Contains(err, "timeout"):
		return "TLS: истёк срок установления защищённого соединения"
	case strings.Contains(err, "TCP") && strings.Contains(err, "timeout"):
		return "TCP: истёк срок подключения к порту 443"
	case strings.Contains(err, "reset"):
		return "Соединение сброшено до получения HTTP-ответа"
	case strings.Contains(err, "refused"):
		return "TCP: сервер отклонил подключение"
	case strings.Contains(err, "TLS"):
		return "TLS: защищённое соединение не установлено"
	default:
		return "Сетевая проверка завершилась ошибкой: " + err
	}
}

// DomainReason explains current evidence without mutating routing decisions.
// This also gives older evidence (before structured reasons) a useful label.
func DomainReason(status, verdict string, streak int, lastError string, evidence []Evidence) string {
	switch status {
	case "manual_proxy":
		return "PROXY задан вручную; автоматические проверки его не снимают"
	case "manual_direct":
		return "DIRECT задан вручную"
	case "excluded":
		return "Домен или его IP исключён фильтрами проверки"
	}
	if lastError != "" {
		return FailureReason(lastError)
	}
	var local, remote Evidence
	for _, e := range evidence {
		switch e.Source {
		case "controller-local":
			local = e
		case "foreign-ssh":
			remote = e
		}
	}
	reason := local.Reason
	if reason == "" {
		switch {
		case local.FailureSource != "":
			reason = FailureReason(local.FailureSource)
		case local.BotChallenge:
			reason = "Ответ содержит проверку бота / CAPTCHA"
		case local.RegionalBlock:
			reason = fmt.Sprintf("HTTP %d: явное региональное ограничение", local.HTTPStatus)
		case local.HTTPStatus == 403 && RouteUsableHTTP(remote.HTTPStatus):
			reason = fmt.Sprintf("Из России HTTP 403, зарубежный HTTP %d: результаты отличаются", remote.HTTPStatus)
		case local.HTTPStatus == 403 && remote.HTTPStatus == 403:
			reason = "HTTP 403 в обеих сетях: отказ приложения, российская блокировка не подтверждена"
		case local.HTTPStatus == 403:
			reason = "HTTP 403: отказ доступа; требуется сравнение с зарубежной сетью"
		case local.HTTPStatus == 429:
			reason = "HTTP 429: сервер ограничил частоту запросов"
		case local.HTTPStatus >= 500:
			reason = fmt.Sprintf("Узел отвечает HTTP %d: ошибка сервиса", local.HTTPStatus)
		case local.HTTPStatus >= 400:
			reason = fmt.Sprintf("Узел отвечает; HTTP %d относится к странице /", local.HTTPStatus)
		case local.HTTPStatus >= 300:
			reason = fmt.Sprintf("HTTP %d: конечная страница после редиректа не подтверждена", local.HTTPStatus)
		case local.HTTPStatus >= 200:
			reason = fmt.Sprintf("Узел отвечает из России: HTTP %d", local.HTTPStatus)
		default:
			reason = "Ожидает первой сетевой проверки"
		}
		if remote.HTTPStatus > 0 && local.FailureSource != "" {
			reason += fmt.Sprintf("; зарубежный HTTP %d", remote.HTTPStatus)
		}
	}
	if streak == 1 && verdict != "" {
		reason += " · подтверждение 1/2"
	}
	return reason
}

func ForeignFailureReason(code string) string {
	switch code {
	case "dns":
		return "Зарубежный DNS не вернул адреса"
	case "nonpublic_dns":
		return "Зарубежный DNS вернул непубличный адрес; запрос остановлен"
	case "tls_certificate":
		return "Зарубежный TLS-сертификат не прошёл проверку"
	case "tls_timeout":
		return "Таймаут TLS на зарубежном узле"
	case "tcp_timeout":
		return "Таймаут TCP на зарубежном узле"
	case "connect_failed":
		return "Зарубежный узел не установил TCP-соединение"
	case "tls_error", "tls_failed":
		return "Ошибка установления TLS с зарубежного узла"
	case "http_timeout":
		return "Зарубежный узел не дождался HTTP-ответа"
	case "http_incomplete":
		return "Зарубежный узел получил неполный HTTP-ответ"
	case "http_failed", "request_failed":
		return "Зарубежный TLS/HTTP-запрос не завершён"
	case "timeout":
		return "Истёк общий срок зарубежной проверки"
	case "redirect_loop":
		return "Зарубежная проверка: цикл редиректов"
	case "too_many_redirects":
		return "Зарубежная проверка: превышен предел редиректов"
	case "invalid_redirect", "redirect_too_long":
		return "Зарубежная проверка: небезопасный или слишком длинный редирект"
	default:
		return "Зарубежная проверка не завершена"
	}
}
