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

func esuuqLoadStaffTokens(app core.App) []string {
	records, err := app.FindAllRecords("staff_users")
	if err != nil {
		log.Printf("[FCM] failed to read staff_users: %v", err)
		return nil
	}

	seen := make(map[string]struct{}, len(records))
	tokens := make([]string, 0, len(records))
	for _, r := range records {
		tok := strings.TrimSpace(r.GetString("fcmToken"))
		if tok == "" {
			tok = strings.TrimSpace(r.GetString("fcm_token"))
		}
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

// Call registerEsuuqFcmHooks(app) right before app.Start() in your forked BosBase main.go.
func registerEsuuqFcmHooks(app core.App) {
	sender, senderErr := newEsuuqFcmSenderFromEnv()
	if senderErr != nil {
		log.Printf("[FCM] push notifications disabled: %v", senderErr)
	} else {
		log.Printf("[FCM] initialized for project=%s channel=%s", sender.projectID, esuuqFcmChannelID)
	}

	dispatch := func(n esuuqPushNotification) {
		if sender == nil {
			return
		}
		tokens := esuuqLoadStaffTokens(app)
		if len(tokens) == 0 {
			log.Printf("[FCM] skipped %s (no staff_users fcmToken found)", n.EventType)
			return
		}
		go func(toks []string, notif esuuqPushNotification) {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			sent, failed, errs := sender.sendBatch(ctx, toks, notif)
			if failed > 0 {
				log.Printf("[FCM] %s ticket=%s sent=%d failed=%d errors=%v", notif.EventType, notif.TicketNumber, sent, failed, errs)
			} else {
				log.Printf("[FCM] %s ticket=%s sent=%d", notif.EventType, notif.TicketNumber, sent)
			}
		}(tokens, n)
	}

	app.OnRecordAfterCreateSuccess("support_tickets").BindFunc(func(e *core.RecordEvent) error {
		status := strings.ToUpper(strings.TrimSpace(e.Record.GetString("status")))
		if status == "WAITING_AGENT" {
			ticketNum := esuuqFirstNonEmpty(e.Record.GetString("ticketNumber"), e.Record.GetString("ticket_number"))
			requester := esuuqFirstNonEmpty(e.Record.GetString("requesterName"), "Customer")
			body := fmt.Sprintf("New request from %s", requester)
			if ticketNum != "" {
				body = fmt.Sprintf("#%s from %s", ticketNum, requester)
			}
			dispatch(esuuqPushNotification{
				EventType:    "NEW_TICKET",
				Title:        "New Support Ticket",
				Body:         body,
				Collection:   "support_tickets",
				TicketID:     e.Record.Id,
				TicketNumber: ticketNum,
			})
		}
		return e.Next()
	})

	app.OnRecordAfterCreateSuccess("support_chats").BindFunc(func(e *core.RecordEvent) error {
		role := strings.ToUpper(strings.TrimSpace(e.Record.GetString("senderRole")))
		if role != "SUPPORT" && role != "SYSTEM" {
			ticketID := esuuqFirstNonEmpty(
				e.Record.GetString("ticket"),
				e.Record.GetString("ticketId"),
				e.Record.GetString("ticket_id"),
			)
			ticketNum := esuuqFirstNonEmpty(
				e.Record.GetString("ticketNumber"),
				e.Record.GetString("ticket_number"),
			)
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
			dispatch(esuuqPushNotification{
				EventType:    "CHAT_MESSAGE",
				Title:        title,
				Body:         fmt.Sprintf("%s: %s", senderName, msg),
				Collection:   "support_chats",
				TicketID:     ticketID,
				TicketNumber: ticketNum,
			})
		}
		return e.Next()
	})

	// Optional protected test endpoint: POST /api/esuuq/test-push with header x-webhook-secret
	app.OnServe().BindFunc(func(se *core.ServeEvent) error {
		se.Router.POST("/api/esuuq/test-push", func(e *core.RequestEvent) error {
			expected := os.Getenv("FCM_TEST_SECRET")
			if !esuuqSecretMatches(e.Request.Header.Get("x-webhook-secret"), expected) {
				return e.JSON(http.StatusUnauthorized, map[string]any{"ok": false, "error": "Unauthorized"})
			}
			if sender == nil {
				return e.JSON(http.StatusInternalServerError, map[string]any{"ok": false, "error": "FIREBASE_SERVICE_ACCOUNT_JSON not configured"})
			}
			tokens := esuuqLoadStaffTokens(app)
			if len(tokens) == 0 {
				return e.JSON(http.StatusBadRequest, map[string]any{"ok": false, "staff_tokens": 0, "error": "No staff_users fcmToken found"})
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
