package detector

import (
	"bytes"
	"golang.org/x/net/html"
	"io"
	"strings"
)

// A script, stylesheet, asset link or documentation mention of CAPTCHA is not
// itself a challenge. Inspect rendered text and dedicated challenge markup.
func pageSignals(body []byte) (visible, headings string, challenge bool) {
	z := html.NewTokenizer(bytes.NewReader(body))
	hidden := 0
	heading := 0
	var text, heads strings.Builder
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			if z.Err() == io.EOF {
				break
			}
			break
		}
		switch tt {
		case html.StartTagToken, html.SelfClosingTagToken:
			tok := z.Token()
			tag := strings.ToLower(tok.Data)
			if tag == "script" || tag == "style" || tag == "noscript" || tag == "template" {
				if tt == html.StartTagToken {
					hidden++
				}
				continue
			}
			if hidden > 0 {
				continue
			}
			if tag == "title" || tag == "h1" || tag == "h2" {
				heading++
			}
			for _, a := range tok.Attr {
				if a.Key == "id" || a.Key == "class" {
					v := strings.ToLower(a.Val)
					if strings.Contains(v, "cf-chl") || strings.Contains(v, "challenge-form") || strings.Contains(v, "challenge-container") {
						challenge = true
					}
				}
			}
		case html.EndTagToken:
			tok := z.Token()
			tag := strings.ToLower(tok.Data)
			if tag == "script" || tag == "style" || tag == "noscript" || tag == "template" {
				if hidden > 0 {
					hidden--
				}
				continue
			}
			if tag == "title" || tag == "h1" || tag == "h2" {
				if heading > 0 {
					heading--
				}
			}
		case html.TextToken:
			if hidden > 0 {
				continue
			}
			v := strings.ToLower(string(z.Text()))
			text.WriteString(v)
			text.WriteByte(' ')
			if heading > 0 {
				heads.WriteString(v)
				heads.WriteByte(' ')
			}
		}
	}
	return strings.Join(strings.Fields(text.String()), " "), strings.Join(strings.Fields(heads.String()), " "), challenge
}
func containsMarker(text string, markers []string) bool {
	for _, m := range markers {
		if strings.Contains(text, m) {
			return true
		}
	}
	return false
}
func looksLikeBotChallenge(body []byte) bool {
	visible, head, markup := pageSignals(body)
	if markup {
		return true
	}
	strong := []string{"verify you are human", "just a moment", "checking your browser", "подтвердите, что вы человек", "проверка браузера"}
	if containsMarker(head, strong) || strings.Trim(head, " .!…") == "captcha" || containsMarker(head, []string{"captcha required", "captcha verification"}) {
		return true
	}
	return len(visible) < 1200 && containsMarker(visible, strong)
}
func denialText(body []byte) string {
	visible, head, _ := pageSignals(body)
	if len(visible) <= 12000 {
		return visible
	}
	return head
}
func looksLikeBlockPage(body []byte) bool {
	return looksLikeBotChallenge(body) || containsMarker(denialText(body), []string{"роскомнадзор", "доступ к ресурсу ограничен", "доступ к сайту ограничен", "сайт заблокирован", "access to this website has been blocked", "this site has been blocked", "access denied"})
}
func looksLikeRegionalBlock(body []byte) bool {
	return containsMarker(denialText(body), []string{"not available in your country", "not available in your region", "unavailable in your country", "unavailable in your region", "due to your location", "due to sanctions", "сервис недоступен в вашей стране", "недоступен в вашем регионе", "недоступен из вашей страны", "доступ к ресурсу ограничен", "роскомнадзор"})
}
