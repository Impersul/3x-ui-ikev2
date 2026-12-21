package xdrive

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Base URLs are vars so tests can point them at a fake server.
var (
	GoogleTokenURL     = "https://oauth2.googleapis.com/token"
	GoogleDriveBaseURL = "https://www.googleapis.com/drive/v3"
)

const folderMimeType = "application/vnd.google-apps.folder"

// Only short machine codes (invalid_grant, PERMISSION_DENIED, ...)
// may ride into error strings; never secrets, tokens or bodies.
var googleCodeRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,63}$`)

func safeGoogleCode(code string) string {
	if googleCodeRe.MatchString(code) {
		return code
	}
	return ""
}

// TestCredentials exchanges the refresh token, then reads the folder
// metadata and verifies it is a folder. Returns the folder name.
// Errors are redacted: no secret, token or response body is included
// beyond a Google error code string such as invalid_grant.
func TestCredentials(ctx context.Context, clientID, clientSecret, refreshToken, folderID string) (string, error) {
	clientID = strings.TrimSpace(clientID)
	clientSecret = strings.TrimSpace(clientSecret)
	refreshToken = strings.TrimSpace(refreshToken)
	folderID = strings.TrimSpace(folderID)
	if clientID == "" || clientSecret == "" || refreshToken == "" {
		return "", fmt.Errorf("google credentials required: clientId, clientSecret and refreshToken")
	}
	if folderID == "" {
		return "", fmt.Errorf("folderId (shared Google Drive folder id) is required")
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	client := &http.Client{Timeout: 15 * time.Second}

	form := url.Values{
		"client_id":     {clientID},
		"client_secret": {clientSecret},
		"refresh_token": {refreshToken},
		"grant_type":    {"refresh_token"},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, GoogleTokenURL,
		strings.NewReader(form.Encode()))
	if err != nil {
		return "", fmt.Errorf("google token request could not be built")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("google token request failed (network or timeout)")
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(body, &e)
		if code := safeGoogleCode(e.Error); code != "" {
			return "", fmt.Errorf("google token exchange failed: %s (check clientId/clientSecret/refreshToken)", code)
		}
		return "", fmt.Errorf("google token exchange failed: HTTP %d (check clientId/clientSecret/refreshToken)", resp.StatusCode)
	}
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	if json.Unmarshal(body, &tok) != nil || tok.AccessToken == "" {
		return "", fmt.Errorf("google token exchange returned no access token")
	}

	driveURL := strings.TrimSuffix(GoogleDriveBaseURL, "/") + "/files/" +
		url.PathEscape(folderID) + "?fields=id,name,mimeType"
	dreq, err := http.NewRequestWithContext(ctx, http.MethodGet, driveURL, nil)
	if err != nil {
		return "", fmt.Errorf("google drive request could not be built")
	}
	dreq.Header.Set("Authorization", "Bearer "+tok.AccessToken)
	dresp, err := client.Do(dreq)
	if err != nil {
		return "", fmt.Errorf("google drive request failed (network or timeout)")
	}
	defer dresp.Body.Close()
	dbody, _ := io.ReadAll(io.LimitReader(dresp.Body, 64<<10))
	if dresp.StatusCode != http.StatusOK {
		var e struct {
			Error struct {
				Status string `json:"status"`
			} `json:"error"`
		}
		_ = json.Unmarshal(dbody, &e)
		if code := safeGoogleCode(e.Error.Status); code != "" {
			return "", fmt.Errorf("google drive folder check failed: %s (check folderId and sharing)", code)
		}
		return "", fmt.Errorf("google drive folder check failed: HTTP %d (check folderId and sharing)", dresp.StatusCode)
	}
	var file struct {
		ID       string `json:"id"`
		Name     string `json:"name"`
		MimeType string `json:"mimeType"`
	}
	if json.Unmarshal(dbody, &file) != nil {
		return "", fmt.Errorf("google drive folder check returned an unreadable response")
	}
	if file.MimeType != folderMimeType {
		return "", fmt.Errorf("folderId is not a Google Drive folder")
	}
	return file.Name, nil
}
