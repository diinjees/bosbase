package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	_ "time/tzdata"

	"github.com/bosbase/bosbase-enterprise/core"
)

const (
	esuuqDefaultProjectID = "esuuq-4bd47"
	esuuqFcmChannelID     = "support_command_alerts"
	esuuqFcmScope         = "https://www.googleapis.com/auth/firebase.messaging"
	esuuqTokenURL         = "https://oauth2.googleapis.com/token"
	esuuqDefaultShiftTZ   = "Africa/Addis_Ababa"
	esuuqShiftCronID      = "esuuq_shift_reminder"
)

var (
	esuuqShiftSplitRe = regexp.MustCompile(`(?i)\s*[-–—]\s*|\s+to\s+`)
	esuuqShiftTimeRe  = regexp.MustCompile(`(?i)^(\d{1,2})(?::(\d{2}))?\s*(am|pm)?$`)
)

type esuuqServiceAccount struct {
	ProjectID   string `json:"project_id"`
	ClientEmail string `json:"client_email"`
	PrivateKey  string `json:"private_key"`
}

type esuuqFcmSender struct {
	mu          sync.Mutex
	httpClient  *http.Client
	sa          *esuuqServiceAccount
	privateKey  *rsa.PrivateKey
	projectID   string
	accessToken string
	tokenExpiry time.Time
}

type esuuqPushNotification struct {
	EventType    string
	Title        string
	Body         string
	Collection   string
	TicketID     string
	TicketNumber string
}

type esuuqShiftReminderCache struct {
	mu   sync.Mutex
	sent map[string]string // key -> YYYY-MM-DD
}

func newEsuuqShiftReminderCache() *esuuqShiftReminderCache {
	return &esuuqShiftReminderCache{sent: make(map[string]string)}
}

func (c *esuuqShiftReminderCache) shouldSend(key, today string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, day := range c.sent {
		if day != today {
			delete(c.sent, k)
		}
	}
	if _, already := c.sent[key]; already {
		return false
	}
	c.sent[key] = today
	return true
}

func newEsuuqFcmSenderFromEnv() (*esuuqFcmSender, error) {
	raw := strings.TrimSpace(os.Getenv("FIREBASE_SERVICE_ACCOUNT_JSON"))
	if raw == "" {
		return nil, errors.New("FIREBASE_SERVICE_ACCOUNT_JSON is not set")
	}

	// Support either raw JSON or base64-encoded JSON.
	if !strings.HasPrefix(raw, "{") {
		decoded, err := base64.StdEncoding.DecodeString(raw)
		if err == nil && strings.HasPrefix(strings.TrimSpace(string(decoded)), "{") {
			raw = string(decoded)
		}
	}

	var sa esuuqServiceAccount
	if err := json.Unmarshal([]byte(raw), &sa); err != nil {
		return nil, fmt.Errorf("invalid FIREBASE_SERVICE_ACCOUNT_JSON: %w", err)
	}
	if sa.ClientEmail == "" || sa.PrivateKey == "" {
		return nil, errors.New("service account JSON missing client_email or private_key")
	}

	pkPEM := strings.ReplaceAll(sa.PrivateKey, "\\n", "\n")
	block, _ := pem.Decode([]byte(pkPEM))
	if block == nil {
		return nil, errors.New("failed to decode service account private_key PEM")
	}

	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse PKCS8 private_key: %w", err)
	}
	rsaKey, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("service account private_key is not RSA")
	}

	projectID := strings.TrimSpace(os.Getenv("FCM_PROJECT_ID"))
	if projectID == "" {
		projectID = strings.TrimSpace(sa.ProjectID)
	}
	if projectID == "" {
		projectID = esuuqDefaultProjectID
	}

	return &esuuqFcmSender{
		httpClient: &http.Client{Timeout: 10 * time.Second},
		sa:         &sa,
		privateKey: rsaKey,
		projectID:  projectID,
	}, nil
}

func (s *esuuqFcmSender) getAccessToken(ctx context.Context) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.accessToken != "" && time.Now().Before(s.tokenExpiry.Add(-60*time.Second)) {
		return s.accessToken, nil
	}

	now := time.Now().Unix()
	headerJSON, _ := json.Marshal(map[string]string{
		"alg": "RS256",
		"typ": "JWT",
	})
	claimJSON, _ := json.Marshal(map[string]any{
		"iss":   s.sa.ClientEmail,
		"scope": esuuqFcmScope,
		"aud":   esuuqTokenURL,
		"iat":   now,
		"exp":   now + 3600,
	})

	enc := base64.RawURLEncoding
	signingInput := enc.EncodeToString(headerJSON) + "." + enc.EncodeToString(claimJSON)
	sum := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, s.privateKey, crypto.SHA256, sum[:])
	if err != nil {
		return "", fmt.Errorf("jwt sign failed: %w", err)
	}
	jwt := signingInput + "." + enc.EncodeToString(sig)

	form := url.Values{
		"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"},
		"assertion":  {jwt},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, esuuqTokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("oauth token request failed: %w", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("oauth token error %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var parsed struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil || parsed.AccessToken == "" {
		return "", errors.New("oauth token response missing access_token")
	}

	expiresIn := parsed.ExpiresIn
	if expiresIn <= 0 {
		expiresIn = 3600
	}
	s.accessToken = parsed.AccessToken
	s.tokenExpiry = time.Now().Add(time.Duration(expiresIn) * time.Second)
	return s.accessToken, nil
}

func (s *esuuqFcmSender) sendBatch(ctx context.Context, tokens []string, n esuuqPushNotification) (sent int, failed int, errs []string) {
	if len(tokens) == 0 {
		return 0, 0, nil
	}

	accessToken, err := s.getAccessToken(ctx)
	if err != nil {
		return 0, len(tokens), []string{err.Error()}
	}

	endpoint := fmt.Sprintf("https://fcm.googleapis.com/v1/projects/%s/messages:send", s.projectID)
	for _, tok := range tokens {
		payload := map[string]any{
			"message": map[string]any{
				"token": tok,
				"notification": map[string]string{
					"title": n.Title,
					"body":  n.Body,
				},
				"data": map[string]string{
					"event_type":    n.EventType,
					"collection":    n.Collection,
					"ticket_id":     n.TicketID,
					"ticket_number": n.TicketNumber,
				},
				"android": map[string]any{
					"priority": "HIGH",
					"notification": map[string]any{
						"channel_id":              esuuqFcmChannelID,
						"default_sound":           true,
						"default_vibrate_timings": true,
						"sound":                   "default",
						"notification_priority":   "PRIORITY_MAX",
					},
				},
			},
		}

		buf, _ := json.Marshal(payload)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(buf))
		if err != nil {
			failed++
			errs = append(errs, err.Error())
			continue
		}
		req.Header.Set("Authorization", "Bearer "+accessToken)
		req.Header.Set("Content-Type", "application/json")

		resp, err := s.httpClient.Do(req)
		if err != nil {
			failed++
			errs = append(errs, err.Error())
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		resp.Body.Close()

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			sent++
		} else {
			failed++
			errs = append(errs, fmt.Sprintf("status %d: %s", resp.StatusCode, strings.TrimSpace(string(body))))
		}
	}
	return sent, failed, errs
}

func esuuqLoadStaffTokenByID(app core.App, staffID string) string {
	staffID = strings.TrimSpace(staffID)
	if staffID == "" {
		return ""
	}
	rec, err := app.FindRecordById("staff_users", staffID)
	if err != nil || rec == nil {
		log.Printf("[FCM] assigned staff_users id=%s not found: %v", staffID, err)
		return ""
	}
	return esuuqFirstNonEmpty(rec.GetString("fcmToken"), rec.GetString("fcm_token"))
}

func esuuqLoadAllStaffTokens(app core.App) []string {
	records, err := app.FindAllRecords("staff_users")
	if err != nil {
		log.Printf("[FCM] failed to read staff_users: %v", err)
		return nil
	}

	seen := make(map[string]struct{}, len(records))
	tokens := make([]string, 0, len(records))
	for _, r := range records {
		tok := esuuqFirstNonEmpty(r.GetString("fcmToken"), r.GetString("fcm_token"))
		if tok == "" {
			continue
		}
		if _, exists := seen[tok]; exists {
			continue
		}
		seen[tok] = struct{}{}
		tokens = append(tokens, tok)
	}
	return tokens
}

func esuuqFindTicketRecord(app core.App, ticketID, ticketNumber string) *core.Record {
	if id := strings.TrimSpace(ticketID); id != "" {
		if rec, err := app.FindRecordById("support_tickets", id); err == nil && rec != nil {
			return rec
		}
	}
	if num := strings.TrimSpace(ticketNumber); num != "" {
		if rec, err := app.FindFirstRecordByData("support_tickets", "ticketNumber", num); err == nil && rec != nil {
			return rec
		}
	}
	return nil
}

func esuuqAssignedStaffID(ticket *core.Record) string {
	if ticket == nil {
		return ""
	}
	return esuuqFirstNonEmpty(
		ticket.GetString("assignedSupport"),
		ticket.GetString("assigned_support"),
		ticket.GetString("assignedStaffId"),
	)
}

func esuuqLoadShiftLocation() *time.Location {
	tzName := esuuqFirstNonEmpty(os.Getenv("SHIFT_TIMEZONE"), esuuqDefaultShiftTZ)
	loc, err := time.LoadLocation(tzName)
	if err != nil {
		log.Printf("[FCM] invalid SHIFT_TIMEZONE=%q, falling back to UTC: %v", tzName, err)
		return time.UTC
	}
	return loc
}

func esuuqParseTimeToMinutes(raw string) (int, bool) {
	s := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(raw)), ".", "")
	m := esuuqShiftTimeRe.FindStringSubmatch(s)
	if m == nil {
		return 0, false
	}
	hour, err := strconv.Atoi(m[1])
	if err != nil {
		return 0, false
	}
	minute := 0
	if m[2] != "" {
		minute, err = strconv.Atoi(m[2])
		if err != nil {
			return 0, false
		}
	}
	if minute < 0 || minute > 59 {
		return 0, false
	}
	period := m[3]
	if period != "" {
		if hour < 1 || hour > 12 {
			return 0, false
		}
		if period == "am" && hour == 12 {
			hour = 0
		} else if period == "pm" && hour != 12 {
			hour += 12
		}
	} else if hour < 0 || hour > 23 {
		return 0, false
	}
	return hour*60 + minute, true
}

// Supports either fast numeric minutes fields (shiftStartMinutes / shiftStart, e.g. 480 = 08:00)
// OR the existing text field shift (e.g. "08:00-16:00", "8:00 AM - 4:00 PM", "08:00 to 16:00").
func esuuqParseStaffShiftStartMinutes(staff *core.Record) (int, bool) {
	for _, field := range []string{"shiftStartMinutes", "shiftStart", "shift_start"} {
		raw := strings.TrimSpace(staff.GetString(field))
		if raw == "" {
			continue
		}
		if n, err := strconv.Atoi(raw); err == nil && n >= 0 && n < 1440 {
			return n, true
		}
		if mins, ok := esuuqParseTimeToMinutes(raw); ok {
			return mins, true
		}
	}

	shiftText := strings.TrimSpace(staff.GetString("shift"))
	if shiftText == "" {
		return 0, false
	}
	parts := esuuqShiftSplitRe.Split(shiftText, -1)
	if len(parts) != 2 {
		return 0, false
	}
	return esuuqParseTimeToMinutes(parts[0])
}

func esuuqFirstNonEmpty(values ...string) string {
	for _, v := range values {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func esuuqSecretMatches(provided, expected string) bool {
	p := strings.TrimSpace(provided)
	e := strings.TrimSpace(expected)
	if e == "" || len(p) != len(e) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(p), []byte(e)) == 1
}

// Call registerEsuuqFcmHooks(app) immediately after app := bosbase.New() in examples/base/main.go.
func registerEsuuqFcmHooks(app core.App) {
	sender, senderErr := newEsuuqFcmSenderFromEnv()
	if senderErr != nil {
		log.Printf("[FCM] push notifications disabled: %v", senderErr)
	} else {
		log.Printf("[FCM] initialized for project=%s channel=%s", sender.projectID, esuuqFcmChannelID)
	}

	shiftCache := newEsuuqShiftReminderCache()
	shiftLoc := esuuqLoadShiftLocation()

	dispatchToToken := func(token string, n esuuqPushNotification, onDelivered func()) {
		if sender == nil || strings.TrimSpace(token) == "" {
			return
		}
		go func(tok string, notif esuuqPushNotification) {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			sent, failed, errs := sender.sendBatch(ctx, []string{tok}, notif)
			if failed > 0 {
				log.Printf("[FCM] %s ticket=%s sent=%d failed=%d errors=%v", notif.EventType, notif.TicketNumber, sent, failed, errs)
				return
			}
			log.Printf("[FCM] %s ticket=%s sent=%d", notif.EventType, notif.TicketNumber, sent)
			if sent > 0 && onDelivered != nil {
				onDelivered()
			}
		}(token, n)
	}

	// Notify assigned staff member on a new WAITING_AGENT ticket.
	// If unassigned, broadcast to all staff_users with an fcmToken.
	app.OnRecordAfterCreateSuccess("support_tickets").BindFunc(func(e *core.RecordEvent) error {
		status := strings.ToUpper(strings.TrimSpace(e.Record.GetString("status")))
		if status != "WAITING_AGENT" {
			return e.Next()
		}
		assignedID := esuuqAssignedStaffID(e.Record)
		var tokens []string
		if assignedID != "" {
			if tok := esuuqLoadStaffTokenByID(app, assignedID); tok != "" {
				tokens = []string{tok}
			} else {
				log.Printf("[FCM] skipped NEW_TICKET id=%s staff=%s (no fcmToken)", e.Record.Id, assignedID)
				return e.Next()
			}
		} else {
			tokens = esuuqLoadAllStaffTokens(app)
			if len(tokens) == 0 {
				log.Printf("[FCM] skipped NEW_TICKET id=%s (unassigned and no staff_users fcmToken found)", e.Record.Id)
				return e.Next()
			}
		}

		ticketNum := esuuqFirstNonEmpty(e.Record.GetString("ticketNumber"), e.Record.GetString("ticket_number"))
		requester := esuuqFirstNonEmpty(e.Record.GetString("requesterName"), "Customer")
		body := fmt.Sprintf("New request from %s", requester)
		if ticketNum != "" {
			body = fmt.Sprintf("#%s from %s", ticketNum, requester)
		}
		notif := esuuqPushNotification{
			EventType:    "NEW_TICKET",
			Title:        "New Support Ticket",
			Body:         body,
			Collection:   "support_tickets",
			TicketID:     e.Record.Id,
			TicketNumber: ticketNum,
		}
		if sender != nil {
			go func(toks []string, n esuuqPushNotification) {
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer cancel()
				sent, failed, errs := sender.sendBatch(ctx, toks, n)
				if failed > 0 {
					log.Printf("[FCM] %s ticket=%s sent=%d failed=%d errors=%v", n.EventType, n.TicketNumber, sent, failed, errs)
				} else {
					log.Printf("[FCM] %s ticket=%s sent=%d", n.EventType, n.TicketNumber, sent)
				}
			}(tokens, notif)
		}
		return e.Next()
	})

	// Strict support_chats rule:
	// 1. Only customer messages (ignore SUPPORT / SYSTEM).
	// 2. Only when status == "SENT" (never send for DELIVERED or READ).
	// 3. Only send to the staff user assigned on the parent ticket (if unassigned, skip).
	// 4. After FCM delivery succeeds, update status from "SENT" -> "DELIVERED".
	app.OnRecordAfterCreateSuccess("support_chats").BindFunc(func(e *core.RecordEvent) error {
		role := strings.ToUpper(strings.TrimSpace(e.Record.GetString("senderRole")))
		if role == "SUPPORT" || role == "SYSTEM" {
			return e.Next()
		}
		status := strings.ToUpper(strings.TrimSpace(e.Record.GetString("status")))
		if status != "SENT" {
			return e.Next()
		}

		chatID := e.Record.Id
		ticketID := esuuqFirstNonEmpty(
			e.Record.GetString("ticket"),
			e.Record.GetString("ticketId"),
			e.Record.GetString("ticket_id"),
		)
		ticketNum := esuuqFirstNonEmpty(
			e.Record.GetString("ticketNumber"),
			e.Record.GetString("ticket_number"),
		)

		ticket := esuuqFindTicketRecord(app, ticketID, ticketNum)
		if ticket == nil {
			log.Printf("[FCM] skipped CHAT_MESSAGE chat=%s (parent ticket not found)", chatID)
			return e.Next()
		}
		if ticketID == "" {
			ticketID = ticket.Id
		}
		if ticketNum == "" {
			ticketNum = esuuqFirstNonEmpty(ticket.GetString("ticketNumber"), ticket.GetString("ticket_number"))
		}

		assignedID := esuuqAssignedStaffID(ticket)
		if assignedID == "" {
			log.Printf("[FCM] skipped CHAT_MESSAGE chat=%s ticket=%s (no staff assigned)", chatID, ticketID)
			return e.Next()
		}
		token := esuuqLoadStaffTokenByID(app, assignedID)
		if token == "" {
			log.Printf("[FCM] skipped CHAT_MESSAGE chat=%s staff=%s (no fcmToken)", chatID, assignedID)
			return e.Next()
		}

		senderName := esuuqFirstNonEmpty(e.Record.GetString("senderName"), "Customer")
		msg := esuuqFirstNonEmpty(
			e.Record.GetString("messageText"),
			e.Record.GetString("message"),
			e.Record.GetString("body"),
			e.Record.GetString("text"),
			"New customer message",
		)
		title := "New Support Message"
		if ticketNum != "" {
			title = fmt.Sprintf("New Message • #%s", ticketNum)
		}

		dispatchToToken(token, esuuqPushNotification{
			EventType:    "CHAT_MESSAGE",
			Title:        title,
			Body:         fmt.Sprintf("%s: %s", senderName, msg),
			Collection:   "support_chats",
			TicketID:     ticketID,
			TicketNumber: ticketNum,
		}, func() {
			fresh, err := app.FindRecordById("support_chats", chatID)
			if err != nil || fresh == nil {
				return
			}
			// Guard against downgrading READ back to DELIVERED if agent opened it concurrently.
			if strings.ToUpper(strings.TrimSpace(fresh.GetString("status"))) != "SENT" {
				return
			}
			fresh.Set("status", "DELIVERED")
			if saveErr := app.Save(fresh); saveErr != nil {
				log.Printf("[FCM] failed to mark chat=%s DELIVERED: %v", chatID, saveErr)
			}
		})
		return e.Next()
	})

	// Shift reminder cron (every minute) + optional protected test endpoint.
	app.OnServe().BindFunc(func(se *core.ServeEvent) error {
		se.App.Cron().MustAdd(esuuqShiftCronID, "* * * * *", func() {
			if sender == nil {
				return
			}
			now := time.Now().In(shiftLoc)
			nowMin := now.Hour()*60 + now.Minute()
			today := now.Format("2006-01-02")

			staffList, err := se.App.FindAllRecords("staff_users")
			if err != nil {
				log.Printf("[FCM] shift reminder failed to load staff_users: %v", err)
				return
			}
			for _, staff := range staffList {
				if !staff.GetBool("shiftReminder") {
					continue
				}
				startMin, ok := esuuqParseStaffShiftStartMinutes(staff)
				if !ok {
					continue
				}
				// Minutes remaining until shift start (handles midnight wrap cleanly).
				diff := (startMin - nowMin + 1440) % 1440
				if diff < 1 || diff > 5 {
					continue
				}
				token := esuuqFirstNonEmpty(staff.GetString("fcmToken"), staff.GetString("fcm_token"))
				if token == "" {
					continue
				}
				key := fmt.Sprintf("%s:%s:%d", staff.Id, today, startMin)
				if !shiftCache.shouldSend(key, today) {
					continue
				}
				startLabel := fmt.Sprintf("%02d:%02d", startMin/60, startMin%60)
				dispatchToToken(token, esuuqPushNotification{
					EventType:  "SHIFT_REMINDER",
					Title:      "Shift Starting Soon",
					Body:       fmt.Sprintf("Your shift starts in %d min (%s). Please get ready to go online.", diff, startLabel),
					Collection: "staff_users",
				}, nil)
			}
		})

		se.Router.POST("/api/esuuq/test-push", func(e *core.RequestEvent) error {
			expected := os.Getenv("FCM_TEST_SECRET")
			if !esuuqSecretMatches(e.Request.Header.Get("x-webhook-secret"), expected) {
				return e.JSON(http.StatusUnauthorized, map[string]any{"ok": false, "error": "Unauthorized"})
			}
			if sender == nil {
				return e.JSON(http.StatusInternalServerError, map[string]any{"ok": false, "error": "FIREBASE_SERVICE_ACCOUNT_JSON not configured"})
			}
			staffID := strings.TrimSpace(e.Request.URL.Query().Get("staff_id"))
			var tokens []string
			if staffID != "" {
				if tok := esuuqLoadStaffTokenByID(app, staffID); tok != "" {
					tokens = []string{tok}
				}
			} else {
				tokens = esuuqLoadAllStaffTokens(app)
			}
			if len(tokens) == 0 {
				return e.JSON(http.StatusBadRequest, map[string]any{"ok": false, "staff_tokens": 0, "error": "No matching staff_users fcmToken found"})
			}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			sent, failed, errs := sender.sendBatch(ctx, tokens, esuuqPushNotification{
				EventType:  "TEST_PUSH",
				Title:      "eSuuq Support Test",
				Body:       "Instant Go FCM push notifications are working!",
				Collection: "support_tickets",
			})
			return e.JSON(http.StatusOK, map[string]any{
				"ok":           failed == 0 && sent > 0,
				"staff_tokens": len(tokens),
				"sent":         sent,
				"failed":       failed,
				"errors":       errs,
			})
		})
		return se.Next()
	})
}
