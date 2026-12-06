package probe

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
)

// upgrade speaks the plain-text start of a mail protocol up to the point
// where the server switches to TLS. Only what STARTTLS needs is sent: no
// login, no message.
func upgrade(c net.Conn, k Kind) error {
	r := bufio.NewReaderSize(io.LimitReader(c, 64<<10), 4096)
	send := func(line string) error {
		_, err := io.WriteString(c, line+"\r\n")
		return err
	}
	switch k {
	case SMTP:
		if code, _, err := smtpReply(r); err != nil {
			return err
		} else if code != 220 {
			return fmt.Errorf("server greeting %d: not accepting connections", code)
		}
		if err := send("EHLO argus-monitor"); err != nil {
			return err
		}
		code, lines, err := smtpReply(r)
		if err != nil {
			return err
		}
		if code != 250 {
			return fmt.Errorf("EHLO refused (%d)", code)
		}
		offered := false
		for _, l := range lines {
			if strings.EqualFold(strings.TrimSpace(l), "STARTTLS") {
				offered = true
			}
		}
		if !offered {
			return errors.New("STARTTLS not offered: mail to this server travels unencrypted")
		}
		if err := send("STARTTLS"); err != nil {
			return err
		}
		if code, lines, err := smtpReply(r); err != nil {
			return err
		} else if code != 220 {
			return fmt.Errorf("STARTTLS refused: %d %s", code, strings.Join(lines, " "))
		}
	case IMAP:
		if l, err := line(r); err != nil {
			return err
		} else if !strings.HasPrefix(l, "* OK") {
			return fmt.Errorf("unexpected greeting %q", short(l))
		}
		if err := send("a1 STARTTLS"); err != nil {
			return err
		}
		for {
			l, err := line(r)
			if err != nil {
				return err
			}
			if strings.HasPrefix(l, "a1 ") {
				if !strings.HasPrefix(l, "a1 OK") {
					return fmt.Errorf("STARTTLS refused: %s", short(l[3:]))
				}
				break
			}
		}
	case POP3:
		if l, err := line(r); err != nil {
			return err
		} else if !strings.HasPrefix(l, "+OK") {
			return fmt.Errorf("unexpected greeting %q", short(l))
		}
		if err := send("STLS"); err != nil {
			return err
		}
		if l, err := line(r); err != nil {
			return err
		} else if !strings.HasPrefix(l, "+OK") {
			return fmt.Errorf("STLS refused: %s", short(l))
		}
	}
	if r.Buffered() > 0 {
		return errors.New("server sent data before TLS (possible STARTTLS injection)")
	}
	return nil
}

func line(r *bufio.Reader) (string, error) {
	l, err := r.ReadString('\n')
	if err != nil {
		return "", fmt.Errorf("connection closed during STARTTLS: %s", friendly(err))
	}
	return strings.TrimRight(l, "\r\n"), nil
}

// smtpReply reads a possibly multi-line SMTP reply: "250-..." lines then
// "250 ...". It returns the code and the text of each line.
func smtpReply(r *bufio.Reader) (int, []string, error) {
	var texts []string
	for range 100 {
		l, err := line(r)
		if err != nil {
			return 0, nil, err
		}
		var code int
		if len(l) < 3 {
			return 0, nil, fmt.Errorf("not an SMTP reply: %q", short(l))
		}
		if _, err := fmt.Sscanf(l[:3], "%d", &code); err != nil {
			return 0, nil, fmt.Errorf("not an SMTP reply: %q", short(l))
		}
		texts = append(texts, strings.TrimSpace(l[min(4, len(l)):]))
		if len(l) == 3 || l[3] == ' ' {
			return code, texts, nil
		}
	}
	return 0, nil, errors.New("SMTP reply too long")
}

func short(s string) string {
	if len(s) > 60 {
		return s[:60] + "…"
	}
	return s
}
