package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"flag"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type FetchTask struct {
	ID           int    `json:"id"`
	URL          string `json:"url"`
	PinnedIP     string `json:"pinned_ip"`
	SNIHost      string `json:"sni_host"`
	TimeoutMS    int    `json:"timeout_ms"`
	MaxBytes     int64  `json:"max_bytes"`
	MaxRedirects int    `json:"max_redirects"`
	UserAgent    string `json:"user_agent"`
	IncludeBody  bool   `json:"include_body"`
}

type FetchResult struct {
	ID               int               `json:"id"`
	URL              string            `json:"url"`
	FinalURL         string            `json:"final_url,omitempty"`
	RedirectLocation string            `json:"redirect_location,omitempty"`
	StatusCode       int               `json:"status_code,omitempty"`
	ContentType      string            `json:"content_type,omitempty"`
	Headers          map[string]string `json:"headers,omitempty"`
	ContentHash      string            `json:"content_hash,omitempty"`
	Bytes            int64             `json:"bytes,omitempty"`
	BodyLen          int64             `json:"body_len,omitempty"`
	OK               bool              `json:"ok"`
	BudgetRejected   bool              `json:"budget_rejected,omitempty"`
	Error            string            `json:"error,omitempty"`
	rawBody          []byte
}

type ctxKey int

const pinnedIPKey ctxKey = 1

func newSharedClient() (*http.Client, *http.Transport) {
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	tr := &http.Transport{
		DialContext: func(c context.Context, network, addr string) (net.Conn, error) {
			_, port, err := net.SplitHostPort(addr)
			if err != nil {
				port = "80"
			}
			if pinned, ok := c.Value(pinnedIPKey).(string); ok && pinned != "" {
				return dialer.DialContext(c, network, net.JoinHostPort(pinned, port))
			}
			return dialer.DialContext(c, network, addr)
		},
		MaxIdleConns:        128,
		MaxIdleConnsPerHost: 64,
		IdleConnTimeout:     20 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
	}
	client := &http.Client{
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return client, tr
}

func runTask(ctx context.Context, client *http.Client, t FetchTask, maxReqs int64, usedReqs *atomic.Int64) FetchResult {
	if ctx.Err() != nil {
		return FetchResult{ID: t.ID, URL: t.URL, OK: false, Error: ctx.Err().Error()}
	}
	if maxReqs >= 0 {
		for {
			cur := usedReqs.Load()
			if cur >= maxReqs {
				return FetchResult{ID: t.ID, URL: t.URL, OK: false, BudgetRejected: true, Error: "BudgetExhaustedError: Go native physical request limit exceeded"}
			}
			if usedReqs.CompareAndSwap(cur, cur+1) {
				break
			}
		}
	}
	timeout := time.Duration(t.TimeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	reqCtx, cancel := context.WithTimeout(context.WithValue(ctx, pinnedIPKey, t.PinnedIP), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, t.URL, nil)
	if err != nil {
		return FetchResult{ID: t.ID, URL: t.URL, OK: false, Error: err.Error()}
	}
	if t.UserAgent != "" {
		req.Header.Set("User-Agent", t.UserAgent)
	}
	resp, err := client.Do(req)
	if err != nil {
		return FetchResult{ID: t.ID, URL: t.URL, OK: false, Error: err.Error()}
	}
	defer resp.Body.Close()

	limited := io.LimitReader(resp.Body, t.MaxBytes+1)
	body, err := io.ReadAll(limited)
	if err != nil {
		return FetchResult{ID: t.ID, URL: t.URL, OK: false, Error: err.Error()}
	}
	if int64(len(body)) > t.MaxBytes {
		return FetchResult{ID: t.ID, URL: t.URL, StatusCode: resp.StatusCode, OK: false, Error: "ResponseLimitError"}
	}
	sum := sha256.Sum256(body)
	redirLoc := ""
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		redirLoc = resp.Header.Get("Location")
	}
	hdrs := make(map[string]string)
	for _, k := range []string{"content-type", "content-encoding", "cache-control", "etag", "last-modified"} {
		if v := resp.Header.Get(k); v != "" {
			hdrs[k] = v
		}
	}
	ctype := strings.TrimSpace(resp.Header.Get("Content-Type"))
	var bodyLen int64
	var outBody []byte
	if t.IncludeBody && len(body) > 0 && redirLoc == "" {
		bodyLen = int64(len(body))
		outBody = body
	}
	return FetchResult{
		ID:               t.ID,
		URL:              t.URL,
		FinalURL:         resp.Request.URL.String(),
		RedirectLocation: redirLoc,
		StatusCode:       resp.StatusCode,
		ContentType:      ctype,
		Headers:          hdrs,
		ContentHash:      hex.EncodeToString(sum[:]),
		Bytes:            int64(len(body)),
		BodyLen:          bodyLen,
		OK:               resp.StatusCode >= 200 && resp.StatusCode < 300,
		rawBody:          outBody,
	}
}

func main() {
	maxRequests := flag.Int64("max-requests", -1, "Optional atomic physical request cap (-1 = unlimited)")
	deadlineMS := flag.Int64("deadline-ms", 0, "Optional batch deadline in milliseconds (0 = none)")
	flag.Parse()

	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	var tasks []FetchTask
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var t FetchTask
		if err := json.Unmarshal(line, &t); err == nil {
			tasks = append(tasks, t)
		}
	}
	rootCtx := context.Background()
	var cancel context.CancelFunc = func() {}
	if *deadlineMS > 0 {
		rootCtx, cancel = context.WithTimeout(rootCtx, time.Duration(*deadlineMS)*time.Millisecond)
	}
	defer cancel()

	client, tr := newSharedClient()
	defer tr.CloseIdleConnections()
	sem := make(chan struct{}, 32)
	var usedReqs atomic.Int64
	var wg sync.WaitGroup
	var mu sync.Mutex
	enc := json.NewEncoder(os.Stdout)

	for _, t := range tasks {
		wg.Add(1)
		go func(task FetchTask) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			res := runTask(rootCtx, client, task, *maxRequests, &usedReqs)
			mu.Lock()
			_ = enc.Encode(res)
			if res.BodyLen > 0 && len(res.rawBody) > 0 {
				_, _ = os.Stdout.Write(res.rawBody)
			}
			mu.Unlock()
		}(t)
	}
	wg.Wait()
}
