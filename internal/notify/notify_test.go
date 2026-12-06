package notify

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestSend(t *testing.T) {
	var gotText, gotChat, gotPath string
	var hook Message
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/bot") {
			gotPath = r.URL.Path
			r.ParseForm()
			gotText, gotChat = r.Form.Get("text"), r.Form.Get("chat_id")
			if strings.Contains(r.URL.Path, "bad") {
				w.Write([]byte(`{"ok":false,"description":"Unauthorized"}`))
				return
			}
			w.Write([]byte(`{"ok":true}`))
			return
		}
		json.NewDecoder(r.Body).Decode(&hook)
	}))
	defer srv.Close()
	telegramAPI = srv.URL

	c := Channels{TelegramToken: "123:abc", TelegramChat: "-1001", Webhook: srv.URL + "/hook"}
	if err := c.Check(); err != nil {
		t.Fatal(err)
	}
	m := Message{Title: "web-01 is unreachable", Body: "connection refused", Level: "problem", Host: "web-01", Time: time.Now()}
	if err := c.Send(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	if gotPath != "/bot123:abc/sendMessage" || gotChat != "-1001" || !strings.HasPrefix(gotText, "🔴 web-01 is unreachable\nconnection refused") {
		t.Errorf("telegram: %q %q %q", gotPath, gotChat, gotText)
	}
	if hook.Title != m.Title || hook.Level != "problem" || hook.Host != "web-01" {
		t.Errorf("webhook: %+v", hook)
	}

	bad := Channels{TelegramToken: "1:bad", TelegramChat: "1"}
	if err := bad.Send(context.Background(), m); err == nil || !strings.Contains(err.Error(), "Unauthorized") {
		t.Errorf("telegram error: %v", err)
	}
	for _, c := range []Channels{{TelegramToken: "1:a"}, {TelegramToken: "nocolon", TelegramChat: "1"}, {Webhook: "ftp://x"}, {Webhook: "https://"}} {
		if c.Check() == nil {
			t.Errorf("accepted %+v", c)
		}
	}
	// A network error never shows the token.
	telegramAPI = "http://127.0.0.1:1"
	if err := (Channels{TelegramToken: "999:secret", TelegramChat: "1"}).Send(context.Background(), m); err == nil || strings.Contains(err.Error(), "secret") {
		t.Errorf("token leaked: %v", err)
	}
}
