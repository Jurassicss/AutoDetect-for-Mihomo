package foreignssh

import "testing"

func TestParseOutput(t *testing.T) {
	tests := []struct {
		name      string
		output    string
		status    int
		available bool
		wantErr   bool
	}{
		{"available final response", `{"http_status":200,"node_reachable":true,"page_state":"ok","available":true,"block_page":false,"regional_block":false,"bot_challenge":false,"final_domain":"example.com","redirect_chain":[]}`, 200, true, false},
		{"matching fingerprint is accepted", `{"http_status":403,"node_reachable":true,"page_state":"access_denied","available":false,"response_fingerprint":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","final_domain":"example.com"}`, 403, false, false},
		{"ordinary page error still proves node reachable", `{"http_status":404,"node_reachable":true,"page_state":"page_error","available":true,"block_page":false,"regional_block":false,"bot_challenge":false,"final_domain":"example.com","redirect_chain":[]}`, 404, true, false},
		{"other ordinary four hundred still proves route", `{"http_status":418,"node_reachable":true,"page_state":"page_error","available":true,"block_page":false,"regional_block":false,"bot_challenge":false,"final_domain":"example.com","redirect_chain":[]}`, 418, true, false},
		{"redirect is not final availability", `{"http_status":301,"node_reachable":true,"page_state":"redirect","available":false,"block_page":false,"regional_block":false,"bot_challenge":false,"final_domain":"example.com","redirect_chain":[]}`, 301, false, false},
		{"blocked page", `{"http_status":200,"node_reachable":true,"page_state":"access_denied","available":false,"block_page":true,"regional_block":true,"bot_challenge":false,"final_domain":"example.com","redirect_chain":[]}`, 200, false, false},
		{"regional response is not available", `{"http_status":403,"node_reachable":true,"page_state":"access_denied","available":false,"block_page":false,"regional_block":true,"bot_challenge":false,"final_domain":"example.com","redirect_chain":[]}`, 403, false, false},
		{"bot challenge", `{"http_status":200,"node_reachable":true,"page_state":"challenge","available":false,"block_page":false,"regional_block":false,"bot_challenge":true,"final_domain":"example.com","redirect_chain":[]}`, 200, false, false},
		{"error evidence", `{"http_status":0,"node_reachable":false,"page_state":"unknown","available":false,"block_page":false,"regional_block":false,"bot_challenge":false,"final_domain":"example.com","redirect_chain":[],"error":"dns"}`, 0, false, false},
		{"available redirect rejected", `{"http_status":301,"node_reachable":true,"page_state":"redirect","available":true,"final_domain":"example.com"}`, 0, false, true},
		{"available access denied rejected", `{"http_status":403,"node_reachable":true,"page_state":"access_denied","available":true,"final_domain":"example.com"}`, 0, false, true},
		{"rate limited cannot count as available", `{"http_status":429,"node_reachable":true,"page_state":"rate_limited","available":true,"final_domain":"example.com"}`, 0, false, true},
		{"server error cannot count as available", `{"http_status":502,"node_reachable":true,"page_state":"service_error","available":true,"final_domain":"example.com"}`, 0, false, true},
		{"incomplete body cannot count as available", `{"http_status":200,"node_reachable":true,"page_state":"incomplete","available":true,"error":"http_incomplete","final_domain":"example.com"}`, 0, false, true},
		{"unbounded error message rejected", `{"http_status":0,"node_reachable":false,"page_state":"unknown","available":false,"error":"TLS cert for private.host failed"}`, 0, false, true},
		{"mismatched page state rejected", `{"http_status":404,"node_reachable":true,"page_state":"ok","available":true,"final_domain":"example.com"}`, 0, false, true},
		{"malformed fingerprint rejected", `{"http_status":403,"node_reachable":true,"page_state":"access_denied","available":false,"response_fingerprint":"not-a-sha256","final_domain":"example.com"}`, 0, false, true},
		{"wrong fingerprint length rejected", `{"http_status":403,"node_reachable":true,"page_state":"access_denied","available":false,"response_fingerprint":"0123456789abcdef","final_domain":"example.com"}`, 0, false, true},
		{"available regional response rejected", `{"http_status":200,"node_reachable":true,"page_state":"ok","available":true,"regional_block":true,"final_domain":"example.com"}`, 0, false, true},
		{"contradictory HTTP result rejected", `{"http_status":404,"node_reachable":false,"page_state":"page_error","available":false}`, 0, false, true},
		{"contradictory reachable result rejected", `{"http_status":0,"node_reachable":true,"page_state":"unknown","available":false}`, 0, false, true},
		{"bad status rejected", `{"http_status":700,"available":false}`, 0, false, true},
		{"invalid domain rejected", `{"http_status":200,"node_reachable":true,"page_state":"ok","available":true,"final_domain":"example.com;id"}`, 0, false, true},
		{"userinfo redirect rejected", `{"http_status":200,"available":false,"redirect_chain":["https://user@example.com/path"]}`, 0, false, true},
		{"trailing output rejected", `{"http_status":200,"available":true,"final_domain":"example.com"}
extra`, 0, false, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseOutput(tc.output)
			if (err != nil) != tc.wantErr {
				t.Fatalf("parseOutput error = %v, wantErr %v", err, tc.wantErr)
			}
			if err == nil && (got.HTTPStatus != tc.status || got.Available != tc.available) {
				t.Fatalf("got status=%d available=%v", got.HTTPStatus, got.Available)
			}
		})
	}
}
