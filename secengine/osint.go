package secengine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var validOSINTUsername = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,39}$`)

// OSINTProfile represents one real public profile match returned by Sherlock or Maigret.
type OSINTProfile struct {
	Platform string `json:"platform"`
	URL      string `json:"url"`
	Status   string `json:"status"`
	Tool     string `json:"tool"`
}

// ValidateOSINTUsername ensures no shell metacharacters, flags, or path traversal can reach Sherlock/Maigret.
func ValidateOSINTUsername(u string) (string, error) {
	u = strings.TrimSpace(u)
	if !validOSINTUsername.MatchString(u) {
		return "", errors.New("nome de usuário inválido: use apenas letras, números, ponto, hífen ou underscore (1 a 40 caracteres)")
	}
	return u, nil
}

func resolveOSINTBinary(name string) (string, error) {
	candidates := []string{
		filepath.Join("/opt/osint-venv/bin", name),
		filepath.Join("/usr/local/bin", name),
		filepath.Join("/usr/bin", name),
	}
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c, nil
		}
	}
	if p, err := exec.LookPath(name); err == nil {
		return p, nil
	}
	return "", fmt.Errorf("ferramenta oficial %q não está instalada neste ambiente", name)
}

// ParseSherlockOutput parses real Sherlock stdout lines (`[+] Site: https://...`) into structured profiles.
func ParseSherlockOutput(raw string) []OSINTProfile {
	var out []OSINTProfile
	seen := map[string]bool{}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "[+]") {
			continue
		}
		body := strings.TrimSpace(strings.TrimPrefix(line, "[+]"))
		idx := strings.Index(body, ":")
		if idx <= 0 {
			continue
		}
		site := strings.TrimSpace(body[:idx])
		urlStr := strings.TrimSpace(body[idx+1:])
		if !strings.HasPrefix(urlStr, "http://") && !strings.HasPrefix(urlStr, "https://") {
			continue
		}
		if seen[urlStr] {
			continue
		}
		seen[urlStr] = true
		out = append(out, OSINTProfile{
			Platform: site,
			URL:      urlStr,
			Status:   "found",
			Tool:     "sherlock",
		})
	}
	return out
}

// RunOSINTSearch executes official Sherlock or Maigret CLI with strict validation and bounded timeout.
func RunOSINTSearch(ctx context.Context, tool string, username string) ([]OSINTProfile, string, error) {
	safeUser, err := ValidateOSINTUsername(username)
	if err != nil {
		return nil, "", err
	}
	tool = strings.ToLower(strings.TrimSpace(tool))
	if tool != "sherlock" && tool != "maigret" {
		return nil, "", fmt.Errorf("ferramenta OSINT não suportada: %s (use sherlock ou maigret)", tool)
	}
	binPath, err := resolveOSINTBinary(tool)
	if err != nil {
		return nil, "", err
	}

	runCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()

	tmpDir, err := os.MkdirTemp("", "oz-osint-*")
	if err != nil {
		return nil, "", err
	}
	defer os.RemoveAll(tmpDir)

	var cmd *exec.Cmd
	if tool == "sherlock" {
		// Official Sherlock CLI flags: print-found, no-color, bounded timeout per site, no local file clutter
		cmd = exec.CommandContext(runCtx, binPath, "--print-found", "--no-color", "--timeout", "8", "--folderoutput", tmpDir, safeUser)
	} else {
		// Official Maigret CLI flags
		cmd = exec.CommandContext(runCtx, binPath, "--no-color", "--timeout", "8", "--json", "simple", "--folderoutput", tmpDir, safeUser)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	runErr := cmd.Run()

	if tool == "sherlock" {
		profiles := ParseSherlockOutput(stdout.String())
		if runErr != nil && len(profiles) == 0 {
			errMsg := strings.TrimSpace(stderr.String())
			if errMsg == "" {
				errMsg = runErr.Error()
			}
			return nil, stdout.String(), fmt.Errorf("sherlock falhou: %s", errMsg)
		}
		return profiles, stdout.String(), nil
	}

	// Maigret JSON output parsing
	var profiles []OSINTProfile
	jsonFiles, _ := filepath.Glob(filepath.Join(tmpDir, "*.json"))
	for _, jf := range jsonFiles {
		if b, err := os.ReadFile(jf); err == nil {
			var parsed map[string]struct {
				URLUser string `json:"url_user"`
				Status  struct {
					Status string `json:"status"`
				} `json:"status"`
			}
			if json.Unmarshal(b, &parsed) == nil {
				for site, info := range parsed {
					if strings.EqualFold(info.Status.Status, "Claimed") && info.URLUser != "" {
						profiles = append(profiles, OSINTProfile{
							Platform: site,
							URL:      info.URLUser,
							Status:   "found",
							Tool:     "maigret",
						})
					}
				}
			}
		}
	}
	if len(profiles) == 0 {
		profiles = ParseSherlockOutput(stdout.String())
		for i := range profiles {
			profiles[i].Tool = "maigret"
		}
	}
	if runErr != nil && len(profiles) == 0 {
		errMsg := strings.TrimSpace(stderr.String())
		if errMsg == "" {
			errMsg = runErr.Error()
		}
		return nil, stdout.String(), fmt.Errorf("maigret falhou: %s", errMsg)
	}
	return profiles, stdout.String(), nil
}
