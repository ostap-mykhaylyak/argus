// Package notify sends the console's notifications beyond the PC: to a
// Telegram chat through a bot, and to a webhook as JSON.
package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Message is one notification.
type Message struct {
	Title string    `json:"title"`
	Body  string    `json:"body"`
	Level string    `json:"level"` // "problem", "recovery" or "info"
	Host  string    `json:"host,omitempty"`
	Time  time.Time `json:"time"`
}

// Channels are the destinations; empty fields are skipped.
type Channels struct {
	TelegramToken string
	TelegramChat  string
	Webhook       string
}

// telegramAPI is swapped in tests.
var telegramAPI = "https://api.telegram.org"

var client = &http.Client{Timeout: 15 * time.Second}

// Check validates the settings without sending anything.
func (c Channels) Check() error {
	if (c.TelegramToken == "") != (c.TelegramChat == "") {
		return errors.New("Telegram needs both the bot token and the chat ID")
	}
	if c.TelegramToken != "" && (!strings.Contains(c.TelegramToken, ":") || strings.ContainsAny(c.TelegramToken, " /?#")) {
		return errors.New("the bot token looks like 123456:ABC…, as @BotFather gives it")
	}
	if c.Webhook != "" {
		u, err := url.Parse(c.Webhook)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return errors.New("the webhook must be an http:// or https:// address")
		}
	}
	return nil
}

// Send delivers m to every channel and returns the errors joined.
func (c Channels) Send(ctx context.Context, m Message) error {
	var errs []error
	if c.TelegramToken != "" && c.TelegramChat != "" {
		if err := c.telegram(ctx, m); err != nil {
			errs = append(errs, fmt.Errorf("Telegram: %w", err))
		}
	}
	if c.Webhook != "" {
		if err := c.webhook(ctx, m); err != nil {
			errs = append(errs, fmt.Errorf("webhook: %w", err))
		}
	}
	return errors.Join(errs...)
}

func (c Channels) telegram(ctx context.Context, m Message) error {
	icon := map[string]string{"problem": "🔴", "recovery": "🟢"}[m.Level]
	if icon == "" {
		icon = "ℹ️"
	}
	text := icon + " " + m.Title
	if m.Body != "" {
		text += "\n" + m.Body
	}
	form := url.Values{"chat_id": {c.TelegramChat}, "text": {text}, "disable_web_page_preview": {"true"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, telegramAPI+"/bot"+c.TelegramToken+"/sendMessage", strings.NewReader(form.Encode()))
	if err != nil {
		return errors.New("bad bot token")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)
	if err != nil {
		return scrub(err, c.TelegramToken)
	}
	defer resp.Body.Close()
	var out struct {
		OK          bool   `json:"ok"`
		Description string `json:"description"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&out)
	if !out.OK {
		if out.Description == "" {
			out.Description = resp.Status
		}
		return errors.New(out.Description)
	}
	return nil
}

func (c Channels) webhook(ctx context.Context, m Message) error {
	b, _ := json.Marshal(m)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Webhook, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "argus-monitor")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode >= 300 {
		return errors.New(resp.Status)
	}
	return nil
}

// scrub keeps the bot token out of error messages, which end up in the log.
func scrub(err error, secret string) error {
	if secret == "" {
		return err
	}
	return errors.New(strings.ReplaceAll(err.Error(), secret, "<token>"))
}
