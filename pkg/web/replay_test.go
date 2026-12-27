package web

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestReplayPreflightAndOperatorPaths(t *testing.T) {
	s, _ := setupTestServer(t)
	post := func(endpoint, body string) (int, map[string]any) {
		t.Helper()
		resp, err := http.Post(s.URL()+endpoint, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var obj map[string]any
		if err = json.NewDecoder(resp.Body).Decode(&obj); err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, obj
	}
	code, result := post("/api/preflight", `{"type":"mock","address":"loopback","target_eps":100,"duration_seconds":1,"attack_data":{"enabled":true,"mode":"baseline"},"normal_traffic":{"mode":"synthetic"},"replay":{"mode":"detection","timestamp_mode":"preserve_deltas"}}`)
	if code != 200 || result["success"] != true || result["replay_preview"] == "" || result["replay_preview"] == nil {
		t.Fatal(code, result)
	}
	code, result = post("/api/run/start", `{"attack_data":{"enabled":true,"mode":"baseline"},"destination":{"transport":"hec","host":"example.invalid","port":443}}`)
	if code != 400 || !strings.Contains(result["error"].(string), "matching server profile") {
		t.Fatal(code, result)
	}
	code, result = post("/api/run/start", `{"normal_traffic":{"mode":"imported","import_path":"."},"attack_data":{"enabled":true,"mode":"baseline"}}`)
	if code != 400 || !strings.Contains(result["error"].(string), "import_path") {
		t.Fatal(code, result)
	}
}
