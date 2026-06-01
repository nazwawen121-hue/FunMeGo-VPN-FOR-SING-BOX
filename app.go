package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/getlantern/systray"
	geoip2 "github.com/oschwald/geoip2-golang"
	wailsruntime "github.com/wailsapp/wails/v2/pkg/runtime"
	"golang.org/x/net/publicsuffix"
)

//go:embed build/windows/icon.ico
var embeddedTrayIcon []byte

type App struct {
	ctx             context.Context
	mu              sync.Mutex
	trayMu          sync.Mutex
	ruleLearnMu     sync.Mutex
	ruleRefreshMu   sync.Mutex
	webClient       *http.Client
	traySwitchRoot  *systray.MenuItem
	trayItems       []*systray.MenuItem
	ruleLearnStop   chan struct{}
	ruleLearnWG     sync.WaitGroup
	ruleLearnSeen   map[string]time.Time
	ruleRefreshBusy bool
	exitRequested   bool
	trayInitialized bool
}

type Entry struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Source string `json:"source"`
	Type   string `json:"type"` // subscription|node
}

type Node struct {
	ID   string `json:"id"`
	Tag  string `json:"tag"`
	Link string `json:"link"`
}

type RuleEntry struct {
	ID          string `json:"id"`
	Target      string `json:"target"`
	MatchType   string `json:"match_type"`
	Proxy       bool   `json:"proxy"`
	CountryCode string `json:"country_code"`
	CountryName string `json:"country_name"`
	Source      string `json:"source"`
	Remark      string `json:"remark"`
	CreatedAt   string `json:"created_at"`
	UpdatedAt   string `json:"updated_at"`
}

type AppState struct {
	Entries            []Entry     `json:"entries"`
	SelectedEntryID    string      `json:"selected_entry_id"`
	SelectedNodeID     string      `json:"selected_node_id"`
	Mode               string      `json:"mode"` // rule_v4|global
	ProxyDomains       string      `json:"proxy_domains"`
	DirectDomains      string      `json:"direct_domains"`
	DirectCountries    string      `json:"direct_countries"`
	ProxyAllApps       bool        `json:"proxy_all_apps"`
	AutoConnectOnStart bool        `json:"auto_connect_on_start"`
	Rules              []RuleEntry `json:"rules"`
}

type Status struct {
	Running bool   `json:"running"`
	Message string `json:"message"`
}

type ConnectPayload struct {
	NodeID       string `json:"node_id"`
	Mode         string `json:"mode"`
	Proxy        string `json:"proxy_domains"`
	Direct       string `json:"direct_domains"`
	ProxyAllApps bool   `json:"proxy_all_apps"`
}

type SpeedResult struct {
	NodeID string `json:"node_id"`
	Tag    string `json:"tag"`
	Ms     int64  `json:"ms"`
	Ok     bool   `json:"ok"`
	Error  string `json:"error"`
}

type WebLoginResult struct {
	Success bool           `json:"success"`
	Message string         `json:"message"`
	Token   string         `json:"token"`
	User    map[string]any `json:"user"`
}

type WebResult struct {
	Success bool   `json:"success"`
	Message string `json:"message"`
	Content string `json:"content,omitempty"`
}

type WebSharedData struct {
	Success        bool             `json:"success"`
	Message        string           `json:"message"`
	Servers        []map[string]any `json:"servers"`
	MyLines        []map[string]any `json:"my_lines"`
	MyMtprotoLines []map[string]any `json:"my_mtproto_lines"`
}

type WebBillingData struct {
	Success bool             `json:"success"`
	Message string           `json:"message"`
	Records []map[string]any `json:"records"`
	Total   int              `json:"total"`
	Page    int              `json:"page"`
	PerPage int              `json:"per_page"`
}

type WebBalanceData struct {
	Success bool           `json:"success"`
	Message string         `json:"message"`
	Balance map[string]any `json:"balance"`
}

type WebRechargeData struct {
	Success bool             `json:"success"`
	Message string           `json:"message"`
	Records []map[string]any `json:"records"`
	Total   int              `json:"total"`
	Page    int              `json:"page"`
	PerPage int              `json:"per_page"`
}

func NewApp() *App {
	return &App{}
}

func (a *App) startup(ctx context.Context) {
	a.ctx = ctx
	_ = os.MkdirAll(a.dataDir(), 0755)
	_ = os.MkdirAll(a.singboxDir(), 0755)
	_ = a.clearStartupLogs()
	_ = a.ensureSingboxBinary()
	a.startRuleLearner()
	a.initTray()
	go a.autoConnectOnStart()
}

func (a *App) clearStartupLogs() error {
	files := []string{
		a.appLogPath(),
		a.ruleLogPath(),
		a.logPath(),
	}
	for _, filePath := range files {
		if err := os.WriteFile(filePath, []byte{}, 0644); err != nil {
			return err
		}
	}
	return nil
}

func (a *App) beforeClose(ctx context.Context) bool {
	a.trayMu.Lock()
	exit := a.exitRequested
	a.trayMu.Unlock()
	if exit {
		return false
	}
	wailsruntime.WindowHide(ctx)
	a.emitStatus("\u4e3b\u754c\u9762\u5df2\u9690\u85cf\u5230\u6258\u76d8")
	return true
}

func (a *App) shutdown(ctx context.Context) {
	a.stopRuleLearner()
	systray.Quit()
}

func (a *App) baseDir() string {
	exe, _ := os.Executable()
	return filepath.Dir(exe)
}

func (a *App) dataDir() string {
	if cfgDir, err := os.UserConfigDir(); err == nil && strings.TrimSpace(cfgDir) != "" {
		return filepath.Join(cfgDir, "FunMeGo VPN", "data")
	}
	return filepath.Join(a.baseDir(), "data")
}

func (a *App) statePath() string {
	return filepath.Join(a.dataDir(), "state.json")
}

func (a *App) singboxDir() string {
	return filepath.Join(a.dataDir(), "sing-box")
}

func (a *App) singboxExePath() string {
	return filepath.Join(a.singboxDir(), "sing-box.exe")
}

func (a *App) configPath() string {
	return filepath.Join(a.singboxDir(), "config.json")
}

func (a *App) logPath() string {
	return filepath.Join(a.singboxDir(), "run.log")
}

func (a *App) appLogPath() string {
	return filepath.Join(a.dataDir(), "app.log")
}

func (a *App) ruleLogPath() string {
	return filepath.Join(a.dataDir(), "rule-recognition.log")
}

func (a *App) pidPath() string {
	return filepath.Join(a.singboxDir(), "pid.txt")
}

func (a *App) trayIconPath() string {
	candidates := []string{
		filepath.Join(a.baseDir(), "icon.ico"),
		filepath.Join(a.baseDir(), "app.ico"),
		filepath.Join(a.baseDir(), "..", "windows", "icon.ico"),
		filepath.Join(a.baseDir(), "..", "appicon.png"),
		filepath.Join(a.baseDir(), "..", "..", "build", "windows", "icon.ico"),
	}
	for _, p := range candidates {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

func (a *App) trayIconBytes() []byte {
	if iconPath := a.trayIconPath(); iconPath != "" {
		if b, err := os.ReadFile(iconPath); err == nil && len(b) > 0 {
			return b
		}
	}
	if len(embeddedTrayIcon) > 0 {
		return embeddedTrayIcon
	}
	return nil
}

func (a *App) initTray() {
	a.trayMu.Lock()
	if a.trayInitialized {
		a.trayMu.Unlock()
		return
	}
	a.trayInitialized = true
	a.trayMu.Unlock()

	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		systray.Run(func() {
			if b := a.trayIconBytes(); len(b) > 0 {
				systray.SetIcon(b)
			}
			systray.SetTooltip("funmego.com")
			systray.SetOnClick(func(kind string) {
				a.safeCall("tray_on_click", func() {
					if a.ctx != nil {
						wailsruntime.WindowShow(a.ctx)
					}
					a.emitStatus("\u4e3b\u754c\u9762\u5df2\u6253\u5f00")
				})
			})

			mShow := systray.AddMenuItem("\u663e\u793a\u4e3b\u754c\u9762", "\u663e\u793a\u4e3b\u754c\u9762")
			a.traySwitchRoot = systray.AddMenuItem("\u5feb\u901f\u5207\u6362\u7ebf\u8def", "\u5feb\u901f\u5207\u6362\u7ebf\u8def")
			mRefresh := systray.AddMenuItem("\u5237\u65b0\u6258\u76d8\u83dc\u5355", "\u5237\u65b0\u6258\u76d8\u83dc\u5355")
			systray.AddSeparator()
			mQuit := systray.AddMenuItem("\u9000\u51fa", "\u9000\u51fa")

			go func() {
				for range mShow.ClickedCh {
					a.safeCall("tray_menu_show", func() {
						if a.ctx != nil {
							wailsruntime.WindowShow(a.ctx)
						}
					})
				}
			}()
			go func() {
				for range mRefresh.ClickedCh {
					a.safeCall("tray_menu_refresh", func() {
						a.rebuildTrayLines()
						a.emitStatus("\u6258\u76d8\u83dc\u5355\u5df2\u5237\u65b0")
					})
				}
			}()
			go func() {
				for range mQuit.ClickedCh {
					a.safeCall("tray_menu_quit", func() {
						a.quitFromTray()
					})
				}
			}()

			a.rebuildTrayLines()
		}, func() {})
	}()
}

func (a *App) quitFromTray() {
	a.trayMu.Lock()
	a.exitRequested = true
	a.trayMu.Unlock()
	_ = a.Disconnect()
	systray.Quit()
	wailsruntime.Quit(a.ctx)
}

func (a *App) emitStatus(message string) {
	defer func() {
		if r := recover(); r != nil {
			a.appendAppLog("emitStatus panic: " + fmt.Sprint(r))
		}
	}()
	if a.ctx == nil {
		return
	}
	wailsruntime.EventsEmit(a.ctx, "tray-status", message)
	func() {
		defer func() {
			if r := recover(); r != nil {
				a.appendAppLog("send notification panic: " + fmt.Sprint(r))
			}
		}()
		_ = wailsruntime.SendNotification(a.ctx, wailsruntime.NotificationOptions{
			ID:    fmt.Sprintf("funmego-%d", time.Now().UnixNano()),
			Title: "funmego.com",
			Body:  message,
		})
	}()
}
func (a *App) trimTrayLabel(label string, max int) string {
	label = strings.TrimSpace(label)
	if label == "" {
		label = "-"
	}
	rs := []rune(label)
	if len(rs) <= max {
		return label
	}
	return string(rs[:max-1]) + "\u2026"
}

func (a *App) entryDisplayLabel(e Entry, ns []Node) string {
	if e.Type == "node" {
		if len(ns) > 0 && strings.TrimSpace(ns[0].Tag) != "" {
			return ns[0].Tag
		}
		if e.Name != "" {
			return e.Name
		}
		return "proxy-node"
	}
	return fmt.Sprintf("\u8ba2\u9605(%d)", len(ns))
}

func (a *App) rebuildTrayLines() {
	a.trayMu.Lock()
	root := a.traySwitchRoot
	for _, item := range a.trayItems {
		item.Hide()
	}
	a.trayItems = nil
	a.trayMu.Unlock()
	if root == nil {
		return
	}

	a.mu.Lock()
	state := a.loadStateLocked()
	a.mu.Unlock()
	if len(state.Entries) == 0 {
		item := root.AddSubMenuItem("\u6682\u65e0\u5df2\u4fdd\u5b58\u8282\u70b9", "\u6682\u65e0\u5df2\u4fdd\u5b58\u8282\u70b9")
		item.Disable()
		a.trayMu.Lock()
		a.trayItems = append(a.trayItems, item)
		a.trayMu.Unlock()
		return
	}

	for _, entry := range state.Entries {
		entryCopy := entry
		nodes, err := a.parseNodesForEntry(entryCopy)
		if err != nil || len(nodes) == 0 {
			item := root.AddSubMenuItem(a.trimTrayLabel(entryCopy.Name+" (\u65e0\u8282\u70b9)", 36), "\u65e0\u8282\u70b9")
			item.Disable()
			a.trayMu.Lock()
			a.trayItems = append(a.trayItems, item)
			a.trayMu.Unlock()
			continue
		}
		parent := root.AddSubMenuItem(a.trimTrayLabel(a.entryDisplayLabel(entryCopy, nodes), 36), entryCopy.Source)
		a.trayMu.Lock()
		a.trayItems = append(a.trayItems, parent)
		a.trayMu.Unlock()
		if entryCopy.Type == "node" {
			nodeCopy := nodes[0]
			go a.watchTrayNode(parent, entryCopy.ID, nodeCopy.ID, nodeCopy.Tag)
			continue
		}
		for _, node := range nodes {
			nodeCopy := node
			child := parent.AddSubMenuItem(a.trimTrayLabel(nodeCopy.Tag, 42), nodeCopy.Tag)
			a.trayMu.Lock()
			a.trayItems = append(a.trayItems, child)
			a.trayMu.Unlock()
			go a.watchTrayNode(child, entryCopy.ID, nodeCopy.ID, nodeCopy.Tag)
		}
	}
}

func (a *App) watchTrayNode(item *systray.MenuItem, entryID, nodeID, tag string) {
	for range item.ClickedCh {
		a.safeCall("tray_switch_node", func() {
			if err := a.ConnectEntryNode(entryID, nodeID); err != nil {
				a.emitStatus("\u5207\u6362\u5931\u8d25: " + err.Error())
				return
			}
			label := a.trimTrayLabel(tag, 32)
			a.emitStatus("\u5df2\u5207\u6362\u4e3a: " + label)
		})
	}
}

func (a *App) ensureSingboxBinary() error {
	dst := a.singboxExePath()
	if _, err := os.Stat(dst); err == nil {
		return nil
	}
	candidates := []string{
		filepath.Join(a.baseDir(), "core", "sing-box.exe"),
		filepath.Join(a.baseDir(), "..", "core", "sing-box.exe"),
		filepath.Join(a.baseDir(), "..", "..", "core", "sing-box.exe"),
	}
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			b, err := os.ReadFile(c)
			if err != nil {
				return err
			}
			return os.WriteFile(dst, b, 0755)
		}
	}
	return errors.New("missing sing-box.exe")
}

func (a *App) loadStateLocked() AppState {
	b, err := os.ReadFile(a.statePath())
	if err != nil {
		return AppState{Mode: "rule_v4"}
	}
	var s AppState
	if json.Unmarshal(b, &s) != nil {
		return AppState{Mode: "rule_v4"}
	}
	if s.Mode == "" {
		s.Mode = "rule_v4"
	}
	if strings.TrimSpace(s.DirectCountries) == "" {
		s.DirectCountries = "CN"
	}
	if s.Rules == nil {
		s.Rules = []RuleEntry{}
	}
	changed := false
	normalizedRules := make([]RuleEntry, 0, len(s.Rules))
	seen := map[string]struct{}{}
	for i := range s.Rules {
		s.Rules[i].Target = normalizeRuleTarget(s.Rules[i].Target)
		if s.Rules[i].Target == "" {
			changed = true
			continue
		}
		if strings.TrimSpace(s.Rules[i].ID) == "" {
			s.Rules[i].ID = s.Rules[i].Target
			if s.Rules[i].ID == "" {
				s.Rules[i].ID = fmt.Sprintf("rule-%d", i)
			}
			changed = true
		}
		if _, ok := seen[s.Rules[i].Target]; ok {
			changed = true
			continue
		}
		seen[s.Rules[i].Target] = struct{}{}
		normalizedRules = append(normalizedRules, s.Rules[i])
	}
	if len(normalizedRules) != len(s.Rules) {
		s.Rules = normalizedRules
		changed = true
	}
	if changed {
		_ = a.saveStateLocked(s)
	}
	return s
}

func (a *App) saveStateLocked(s AppState) error {
	b, _ := json.MarshalIndent(s, "", "  ")
	return os.WriteFile(a.statePath(), b, 0644)
}

func (a *App) emitRulesUpdated() {
	if a.ctx == nil {
		return
	}
	wailsruntime.EventsEmit(a.ctx, "rules-updated")
}

func (a *App) LoadState() AppState {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.loadStateLocked()
}

func (a *App) SaveEntry(source string) (AppState, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.loadStateLocked()
	source = strings.TrimSpace(source)
	if source == "" {
		return s, errors.New("empty source")
	}
	for _, e := range s.Entries {
		if e.Source == source {
			s.SelectedEntryID = e.ID
			_ = a.saveStateLocked(s)
			return s, nil
		}
	}
	id := time.Now().Format("20060102150405.000000000")
	t := "subscription"
	if isSupportedProxyLink(source) {
		t = "node"
	}
	name := "proxy-node"
	if t == "node" {
		name = parseNodeTag(source)
	}
	s.Entries = append([]Entry{{ID: id, Name: name, Source: source, Type: t}}, s.Entries...)
	s.SelectedEntryID = id
	return s, a.saveStateLocked(s)
}

func (a *App) UpdateEntry(entryID string, source string) (AppState, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	entryID = strings.TrimSpace(entryID)
	source = strings.TrimSpace(source)
	if entryID == "" {
		return a.loadStateLocked(), errors.New("empty entry id")
	}
	if source == "" {
		return a.loadStateLocked(), errors.New("empty source")
	}
	s := a.loadStateLocked()
	updated := false
	for i := range s.Entries {
		if s.Entries[i].ID != entryID {
			continue
		}
		s.Entries[i].Source = source
		if isSupportedProxyLink(source) {
			s.Entries[i].Type = "node"
			s.Entries[i].Name = parseNodeTag(source)
		} else {
			s.Entries[i].Type = "subscription"
		}
		updated = true
		break
	}
	if !updated {
		return s, errors.New("entry not found")
	}
	if s.SelectedEntryID == entryID {
		s.SelectedNodeID = ""
	}
	if err := a.saveStateLocked(s); err != nil {
		return s, err
	}
	go a.emitRulesUpdated()
	return s, nil
}

func (a *App) DeleteEntry(entryID string) (AppState, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	entryID = strings.TrimSpace(entryID)
	if entryID == "" {
		return a.loadStateLocked(), errors.New("empty entry id")
	}
	s := a.loadStateLocked()
	nextEntries := make([]Entry, 0, len(s.Entries))
	removed := false
	for _, entry := range s.Entries {
		if entry.ID == entryID {
			removed = true
			continue
		}
		nextEntries = append(nextEntries, entry)
	}
	if !removed {
		return s, errors.New("entry not found")
	}
	s.Entries = nextEntries
	if s.SelectedEntryID == entryID {
		s.SelectedEntryID = ""
		s.SelectedNodeID = ""
		if len(s.Entries) > 0 {
			s.SelectedEntryID = s.Entries[0].ID
		}
	}
	if s.SelectedEntryID != "" {
		var selectedEntry *Entry
		for i := range s.Entries {
			if s.Entries[i].ID == s.SelectedEntryID {
				selectedEntry = &s.Entries[i]
				break
			}
		}
		if selectedEntry == nil {
			s.SelectedEntryID = ""
			s.SelectedNodeID = ""
		}
	}
	if err := a.saveStateLocked(s); err != nil {
		return s, err
	}
	go a.emitRulesUpdated()
	return s, nil
}

func (a *App) SaveState(state AppState) (AppState, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if state.Mode == "" {
		state.Mode = "rule_v4"
	}
	if strings.TrimSpace(state.DirectCountries) == "" {
		state.DirectCountries = "CN"
	}
	if state.Rules == nil {
		state.Rules = []RuleEntry{}
	}
	if err := a.saveStateLocked(state); err != nil {
		return state, err
	}
	go a.scheduleLiveRuleRefresh("state saved")
	go a.emitRulesUpdated()
	return state, nil
}

var supportedProxySchemes = []string{"vless", "vmess", "trojan", "ss", "hysteria2", "hy2", "tuic"}

type parsedProxyLink struct {
	Scheme   string
	Tag      string
	Server   string
	Port     string
	Outbound map[string]any
}

func isSupportedProxyScheme(scheme string) bool {
	switch strings.ToLower(strings.TrimSpace(scheme)) {
	case "vless", "vmess", "trojan", "ss", "hysteria2", "hy2", "tuic":
		return true
	default:
		return false
	}
}

func isSupportedProxyLink(link string) bool {
	link = strings.ToLower(strings.TrimSpace(link))
	for _, scheme := range supportedProxySchemes {
		if strings.HasPrefix(link, scheme+"://") {
			return true
		}
	}
	return false
}

func containsSupportedProxyScheme(text string) bool {
	lower := strings.ToLower(text)
	for _, scheme := range supportedProxySchemes {
		if strings.Contains(lower, scheme+"://") {
			return true
		}
	}
	return false
}

func splitLinkFragment(link string) (string, string) {
	if idx := strings.Index(link, "#"); idx >= 0 {
		return link[:idx], link[idx+1:]
	}
	return link, ""
}

func queryHasAny(q url.Values, keys ...string) bool {
	for _, key := range keys {
		if strings.TrimSpace(q.Get(key)) != "" {
			return true
		}
	}
	return false
}

func queryFirst(q url.Values, keys ...string) string {
	for _, key := range keys {
		if value := strings.TrimSpace(q.Get(key)); value != "" {
			return value
		}
	}
	return ""
}

func queryBool(q url.Values, keys ...string) bool {
	for _, key := range keys {
		value := strings.ToLower(strings.TrimSpace(q.Get(key)))
		switch value {
		case "1", "true", "yes", "on":
			return true
		case "0", "false", "no", "off":
			return false
		}
	}
	return false
}

func queryInt(q url.Values, keys ...string) (int, bool) {
	for _, key := range keys {
		value := strings.TrimSpace(q.Get(key))
		if value == "" {
			continue
		}
		n, err := strconv.Atoi(value)
		if err == nil {
			return n, true
		}
	}
	return 0, false
}

func splitTextLines(text string) []string {
	rows := strings.FieldsFunc(text, func(r rune) bool {
		return r == '\n' || r == '\r'
	})
	out := make([]string, 0, len(rows))
	for _, row := range rows {
		row = strings.TrimSpace(row)
		if row != "" {
			out = append(out, row)
		}
	}
	return out
}

func decodeBase64Text(s string) string {
	x := strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(s, "\n", ""), "\r", ""))
	if x == "" {
		return ""
	}
	decoders := [][]byte{
		nil,
	}
	_ = decoders
	if b, err := base64.StdEncoding.DecodeString(x); err == nil {
		return string(b)
	}
	if b, err := base64.RawStdEncoding.DecodeString(x); err == nil {
		return string(b)
	}
	if b, err := base64.URLEncoding.DecodeString(x); err == nil {
		return string(b)
	}
	if b, err := base64.RawURLEncoding.DecodeString(x); err == nil {
		return string(b)
	}
	return ""
}

func cutSchemePrefix(link string) (string, string) {
	lower := strings.ToLower(link)
	for _, scheme := range supportedProxySchemes {
		prefix := scheme + "://"
		if strings.HasPrefix(lower, prefix) {
			return scheme, link[len(prefix):]
		}
	}
	return "", link
}

func parseUserInfoParts(raw string) (string, string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", false
	}
	if decoded := decodeBase64Text(raw); decoded != "" && strings.Contains(decoded, ":") {
		first, second, _ := strings.Cut(decoded, ":")
		return strings.TrimSpace(first), strings.TrimSpace(second), true
	}
	if first, second, ok := strings.Cut(raw, ":"); ok {
		return strings.TrimSpace(first), strings.TrimSpace(second), false
	}
	return raw, "", false
}

func extractTagFromLink(link string, q url.Values, fallback string) string {
	if tag := queryFirst(q, "remarks", "remark", "ps", "name", "tag"); tag != "" {
		tag, _ = url.QueryUnescape(tag)
		tag = strings.TrimSpace(tag)
		if tag != "" {
			return tag
		}
	}
	_, fragment := splitLinkFragment(link)
	if fragment != "" {
		fragment, _ = url.QueryUnescape(fragment)
		fragment = strings.TrimSpace(fragment)
		if fragment != "" {
			return fragment
		}
	}
	if fallback != "" {
		return fallback
	}
	return "proxy-node"
}

func normalizeTransportName(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "websocket", "ws":
		return "ws"
	case "grpc":
		return "grpc"
	case "http", "h2", "http2":
		return "http"
	case "httpupgrade", "http-upgrade":
		return "httpupgrade"
	case "tcp", "udp", "":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

func buildV2RayTransport(q url.Values) map[string]any {
	network := normalizeTransportName(queryFirst(q, "type", "network", "net", "obfs"))
	switch network {
	case "ws":
		transport := map[string]any{"type": "ws"}
		if path := queryFirst(q, "path"); path != "" {
			transport["path"] = path
		}
		if host := queryFirst(q, "host", "authority", "peer"); host != "" {
			transport["headers"] = map[string]any{"Host": host}
		}
		if early := queryFirst(q, "early_data_header_name"); early != "" {
			transport["early_data_header_name"] = early
		}
		if n, ok := queryInt(q, "max_early_data"); ok {
			transport["max_early_data"] = n
		}
		return transport
	case "grpc":
		transport := map[string]any{"type": "grpc"}
		if service := queryFirst(q, "serviceName", "service_name", "path"); service != "" {
			transport["service_name"] = service
		}
		if mode := queryFirst(q, "mode"); mode != "" {
			transport["mode"] = mode
		}
		return transport
	case "http":
		transport := map[string]any{"type": "http"}
		if host := queryFirst(q, "host", "authority", "peer"); host != "" {
			parts := strings.FieldsFunc(host, func(r rune) bool { return r == ',' || r == ';' || r == '|' })
			list := make([]string, 0, len(parts))
			for _, part := range parts {
				part = strings.TrimSpace(part)
				if part != "" {
					list = append(list, part)
				}
			}
			if len(list) > 0 {
				transport["host"] = list
			}
		}
		if path := queryFirst(q, "path"); path != "" {
			transport["path"] = path
		}
		return transport
	case "httpupgrade":
		transport := map[string]any{"type": "httpupgrade"}
		if host := queryFirst(q, "host", "authority", "peer"); host != "" {
			transport["host"] = host
		}
		if path := queryFirst(q, "path"); path != "" {
			transport["path"] = path
		}
		return transport
	default:
		return nil
	}
}

func buildTLSConfig(serverName string, q url.Values, force bool, allowReality bool) map[string]any {
	security := strings.ToLower(queryFirst(q, "security"))
	enable := force
	if !enable {
		enable = queryBool(q, "tls", "allowInsecure", "allow_insecure", "insecure")
	}
	if !enable {
		switch security {
		case "tls", "reality":
			enable = true
		}
	}
	if !enable {
		return nil
	}
	if serverName == "" {
		serverName = queryFirst(q, "sni", "serverName", "server_name", "peer", "host")
	}
	tlsObj := map[string]any{
		"enabled":     true,
		"server_name": serverName,
		"insecure":    queryBool(q, "insecure", "allowInsecure", "allow_insecure"),
	}
	if fp := queryFirst(q, "fp"); fp != "" {
		tlsObj["utls"] = map[string]any{
			"enabled":     true,
			"fingerprint": fp,
		}
	}
	if allowReality && security == "reality" {
		reality := map[string]any{"enabled": true}
		if pbk := queryFirst(q, "pbk", "publicKey", "public_key"); pbk != "" {
			reality["public_key"] = pbk
		}
		if sid := queryFirst(q, "sid", "shortId", "short_id"); sid != "" {
			reality["short_id"] = sid
		}
		tlsObj["reality"] = reality
	}
	return tlsObj
}

func parseVmessJSONLink(link string, fragment string) (*parsedProxyLink, error) {
	raw := strings.TrimSpace(link)
	raw = strings.TrimPrefix(raw, "vmess://")
	decoded := decodeBase64Text(raw)
	if decoded == "" {
		decoded = raw
	}
	decoded = strings.TrimSpace(decoded)
	if decoded == "" {
		return nil, errors.New("empty vmess payload")
	}
	profile := &parsedProxyLink{
		Scheme:   "vmess",
		Tag:      "proxy-node",
		Outbound: map[string]any{"type": "vmess", "tag": "proxy"},
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(decoded), &payload); err != nil {
		return nil, err
	}
	host := firstJSONString(payload, "add", "addr", "server", "host")
	if host == "" {
		return nil, errors.New("vmess missing server")
	}
	port := firstJSONString(payload, "port")
	if port == "" {
		port = "443"
	}
	uuid := firstJSONString(payload, "id")
	if uuid == "" {
		return nil, errors.New("vmess missing uuid")
	}
	profile.Server = host
	profile.Port = port
	tag := firstJSONString(payload, "ps", "name", "remarks")
	if tag == "" {
		tag = fragment
	}
	if tag != "" {
		tag, _ = url.QueryUnescape(tag)
		tag = strings.TrimSpace(tag)
	}
	if tag == "" {
		tag = host
	}
	profile.Tag = tag
	outbound := profile.Outbound
	outbound["server"] = host
	outbound["server_port"] = atoiOrDefault(port, 443)
	outbound["uuid"] = uuid
	if security := firstJSONString(payload, "scy", "security"); security != "" {
		outbound["security"] = security
	} else {
		outbound["security"] = "auto"
	}
	if alterID := firstJSONInt(payload, "aid", "alterId", "alter_id"); alterID >= 0 {
		outbound["alter_id"] = alterID
	}
	if flow := firstJSONString(payload, "flow"); flow != "" {
		outbound["flow"] = flow
	}
	if packetEncoding := firstJSONString(payload, "packet_encoding"); packetEncoding != "" {
		outbound["packet_encoding"] = packetEncoding
	}
	network := normalizeTransportName(firstJSONString(payload, "net", "type"))
	if network == "udp" {
		outbound["network"] = "udp"
	}
	if transport := buildV2RayTransportFromMap(payload); transport != nil {
		outbound["transport"] = transport
	}
	security := strings.ToLower(firstJSONString(payload, "tls", "security"))
	values := jsonMapToValues(payload)
	if tlsObj := buildTLSConfig(firstJSONString(payload, "sni", "host"), values, false, false); tlsObj != nil && (security == "tls" || queryBool(values, "tls", "allowInsecure", "allow_insecure", "insecure")) {
		outbound["tls"] = tlsObj
	}
	return profile, nil
}

func buildV2RayTransportFromMap(payload map[string]any) map[string]any {
	values := url.Values{}
	for key, value := range payload {
		switch typed := value.(type) {
		case string:
			values.Set(key, typed)
		case float64:
			values.Set(key, strconv.FormatInt(int64(typed), 10))
		case int:
			values.Set(key, strconv.Itoa(typed))
		case bool:
			if typed {
				values.Set(key, "1")
			} else {
				values.Set(key, "0")
			}
		}
	}
	return buildV2RayTransport(values)
}

func jsonMapToValues(payload map[string]any) url.Values {
	values := url.Values{}
	for key, value := range payload {
		switch typed := value.(type) {
		case string:
			values.Set(key, typed)
		case float64:
			values.Set(key, strconv.FormatInt(int64(typed), 10))
		case int:
			values.Set(key, strconv.Itoa(typed))
		case bool:
			if typed {
				values.Set(key, "1")
			} else {
				values.Set(key, "0")
			}
		}
	}
	return values
}

func firstJSONString(payload map[string]any, keys ...string) string {
	for _, key := range keys {
		if value, ok := payload[key]; ok {
			switch typed := value.(type) {
			case string:
				if strings.TrimSpace(typed) != "" {
					return strings.TrimSpace(typed)
				}
			case float64:
				return strconv.FormatInt(int64(typed), 10)
			case int:
				return strconv.Itoa(typed)
			}
		}
	}
	return ""
}

func firstJSONInt(payload map[string]any, keys ...string) int {
	for _, key := range keys {
		if value, ok := payload[key]; ok {
			switch typed := value.(type) {
			case float64:
				return int(typed)
			case int:
				return typed
			case string:
				if n, err := strconv.Atoi(strings.TrimSpace(typed)); err == nil {
					return n
				}
			}
		}
	}
	return -1
}

func parseCommonURLLink(rawLink string, scheme string, forceTLS bool, allowReality bool) (*parsedProxyLink, error) {
	u, err := url.Parse(strings.TrimSpace(rawLink))
	if err != nil {
		return nil, err
	}
	host := u.Hostname()
	if host == "" {
		return nil, errors.New("missing host")
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	q := u.Query()
	tag := extractTagFromLink(rawLink, q, host)
	outbound := map[string]any{"type": scheme, "tag": "proxy", "server": host}
	if n, err := strconv.Atoi(port); err == nil {
		outbound["server_port"] = n
	} else {
		outbound["server_port"] = 443
	}
	profile := &parsedProxyLink{
		Scheme:   scheme,
		Tag:      tag,
		Server:   host,
		Port:     port,
		Outbound: outbound,
	}
	return profile, nil
}

func parseVlessLikeLink(rawLink string) (*parsedProxyLink, error) {
	u, err := url.Parse(strings.TrimSpace(rawLink))
	if err != nil {
		return nil, err
	}
	host := u.Hostname()
	if host == "" {
		return nil, errors.New("missing host")
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	q := u.Query()
	tag := extractTagFromLink(rawLink, q, host)
	user := ""
	if u.User != nil {
		first, second, _ := parseUserInfoParts(u.User.Username())
		if strings.TrimSpace(second) != "" {
			user = second
		} else {
			user = first
		}
	}
	if strings.TrimSpace(user) == "" {
		user = queryFirst(q, "uuid", "id", "password")
	}
	if strings.TrimSpace(user) == "" {
		return nil, errors.New("missing user id")
	}
	outbound := map[string]any{
		"type":        "vless",
		"tag":         "proxy",
		"server":      host,
		"server_port": atoiOrDefault(port, 443),
		"uuid":        user,
	}
	if flow := queryFirst(q, "flow"); flow != "" {
		outbound["flow"] = flow
	}
	transport := buildV2RayTransport(q)
	if transport != nil {
		outbound["transport"] = transport
	}
	security := strings.ToLower(queryFirst(q, "security", "tls"))
	if tlsObj := buildTLSConfig(queryFirst(q, "sni", "peer", "serverName", "server_name"), q, false, true); tlsObj != nil {
		if security == "" || security == "tls" || security == "reality" || queryBool(q, "tls", "allowInsecure", "allow_insecure", "insecure") {
			outbound["tls"] = tlsObj
		}
	}
	profile := &parsedProxyLink{
		Scheme:   "vless",
		Tag:      tag,
		Server:   host,
		Port:     port,
		Outbound: outbound,
	}
	return profile, nil
}

func parseTrojanLikeLink(rawLink string) (*parsedProxyLink, error) {
	u, err := url.Parse(strings.TrimSpace(rawLink))
	if err != nil {
		return nil, err
	}
	host := u.Hostname()
	if host == "" {
		return nil, errors.New("missing host")
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	q := u.Query()
	tag := extractTagFromLink(rawLink, q, host)
	password := ""
	if u.User != nil {
		first, second, _ := parseUserInfoParts(u.User.Username())
		if strings.TrimSpace(second) != "" {
			password = second
		} else if rawPass, ok := u.User.Password(); ok && strings.TrimSpace(rawPass) != "" {
			password = rawPass
		} else {
			password = first
		}
	}
	if password == "" {
		password = queryFirst(q, "password", "uuid", "id")
	}
	if password == "" {
		return nil, errors.New("missing password")
	}
	outbound := map[string]any{
		"type":        "trojan",
		"tag":         "proxy",
		"server":      host,
		"server_port": atoiOrDefault(port, 443),
		"password":    password,
	}
	transport := buildV2RayTransport(q)
	if transport != nil {
		outbound["transport"] = transport
	}
	if tlsObj := buildTLSConfig(queryFirst(q, "sni", "peer", "serverName", "server_name"), q, true, false); tlsObj != nil {
		outbound["tls"] = tlsObj
	}
	profile := &parsedProxyLink{
		Scheme:   "trojan",
		Tag:      tag,
		Server:   host,
		Port:     port,
		Outbound: outbound,
	}
	return profile, nil
}

func parseHysteria2LikeLink(rawLink string) (*parsedProxyLink, error) {
	u, err := url.Parse(strings.TrimSpace(rawLink))
	if err != nil {
		return nil, err
	}
	host := u.Hostname()
	if host == "" {
		return nil, errors.New("missing host")
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	q := u.Query()
	tag := extractTagFromLink(rawLink, q, host)
	password := ""
	if u.User != nil {
		first, second, _ := parseUserInfoParts(u.User.Username())
		if second != "" {
			password = second
		} else {
			password = first
		}
	}
	if password == "" {
		password = queryFirst(q, "password", "auth", "token")
	}
	if password == "" {
		return nil, errors.New("missing password")
	}
	outbound := map[string]any{
		"type":        "hysteria2",
		"tag":         "proxy",
		"server":      host,
		"server_port": atoiOrDefault(port, 443),
		"password":    password,
	}
	if n, ok := queryInt(q, "upmbps", "up_mbps", "up"); ok {
		outbound["up_mbps"] = n
	}
	if n, ok := queryInt(q, "downmbps", "down_mbps", "down"); ok {
		outbound["down_mbps"] = n
	}
	if obfsType := queryFirst(q, "obfs", "obfs_type", "obfsType"); obfsType != "" && strings.ToLower(obfsType) != "none" {
		obfs := map[string]any{"type": obfsType}
		if obfsPassword := queryFirst(q, "obfs-password", "obfs_password", "obfsParam"); obfsPassword != "" {
			obfs["password"] = obfsPassword
		}
		outbound["obfs"] = obfs
	}
	if tlsObj := buildTLSConfig(queryFirst(q, "sni", "peer", "serverName", "server_name"), q, true, false); tlsObj != nil {
		outbound["tls"] = tlsObj
	}
	profile := &parsedProxyLink{
		Scheme:   "hysteria2",
		Tag:      tag,
		Server:   host,
		Port:     port,
		Outbound: outbound,
	}
	return profile, nil
}

func parseTuicLikeLink(rawLink string) (*parsedProxyLink, error) {
	u, err := url.Parse(strings.TrimSpace(rawLink))
	if err != nil {
		return nil, err
	}
	host := u.Hostname()
	if host == "" {
		return nil, errors.New("missing host")
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	q := u.Query()
	tag := extractTagFromLink(rawLink, q, host)
	uuid := ""
	password := ""
	if u.User != nil {
		first, second, _ := parseUserInfoParts(u.User.Username())
		uuid = first
		password = second
		if password == "" {
			if rawPass, ok := u.User.Password(); ok && strings.TrimSpace(rawPass) != "" {
				password = rawPass
			} else {
				password = first
			}
		}
	}
	if uuid == "" {
		uuid = queryFirst(q, "uuid", "id")
	}
	if password == "" {
		password = queryFirst(q, "password", "auth", "token")
	}
	if uuid == "" || password == "" {
		return nil, errors.New("missing tuic credentials")
	}
	outbound := map[string]any{
		"type":        "tuic",
		"tag":         "proxy",
		"server":      host,
		"server_port": atoiOrDefault(port, 443),
		"uuid":        uuid,
		"password":    password,
	}
	if cc := queryFirst(q, "congestion_control", "congestion-control", "congestion"); cc != "" {
		outbound["congestion_control"] = cc
	}
	if mode := queryFirst(q, "udp_relay_mode", "udp-relay-mode"); mode != "" {
		outbound["udp_relay_mode"] = mode
	}
	if queryBool(q, "udp_over_stream", "udp-over-stream") {
		outbound["udp_over_stream"] = true
	}
	if alpn := queryFirst(q, "alpn"); alpn != "" {
		parts := strings.FieldsFunc(alpn, func(r rune) bool { return r == ',' || r == ';' || r == '|' })
		list := make([]string, 0, len(parts))
		for _, part := range parts {
			part = strings.TrimSpace(part)
			if part != "" {
				list = append(list, part)
			}
		}
		if len(list) > 0 {
			outbound["tls"] = map[string]any{
				"enabled":     true,
				"server_name": queryFirst(q, "sni", "peer", "serverName", "server_name", "host"),
				"insecure":    queryBool(q, "insecure", "allowInsecure", "allow_insecure"),
				"alpn":        list,
			}
		}
	}
	if outbound["tls"] == nil {
		if tlsObj := buildTLSConfig(queryFirst(q, "sni", "peer", "serverName", "server_name"), q, true, false); tlsObj != nil {
			outbound["tls"] = tlsObj
		}
	}
	profile := &parsedProxyLink{
		Scheme:   "tuic",
		Tag:      tag,
		Server:   host,
		Port:     port,
		Outbound: outbound,
	}
	return profile, nil
}

func parseShadowsocksLikeLink(rawLink string) (*parsedProxyLink, error) {
	u, err := url.Parse(strings.TrimSpace(rawLink))
	if err != nil {
		return nil, err
	}
	host := u.Hostname()
	if host == "" {
		return nil, errors.New("missing host")
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	q := u.Query()
	tag := extractTagFromLink(rawLink, q, host)
	method := ""
	password := ""
	if u.User != nil {
		rawUser := u.User.Username()
		rawPass, passOK := u.User.Password()
		if decoded := decodeBase64Text(rawUser); decoded != "" && strings.Contains(decoded, ":") {
			method, password, _ = strings.Cut(decoded, ":")
		} else if strings.Contains(rawUser, ":") {
			method, password, _ = strings.Cut(rawUser, ":")
		} else {
			method = rawUser
			if passOK && strings.TrimSpace(rawPass) != "" {
				password = rawPass
			}
		}
	}
	if method == "" || password == "" {
		if decoded := decodeBase64Text(u.User.Username()); decoded != "" && strings.Contains(decoded, ":") {
			method, password, _ = strings.Cut(decoded, ":")
		}
	}
	if method == "" && password == "" {
		// Try the opaque form: ss://base64(method:password@host:port)
		opaque := strings.TrimPrefix(strings.TrimSpace(rawLink), "ss://")
		opaque, _ = url.QueryUnescape(opaque)
		if idx := strings.IndexAny(opaque, "?#"); idx >= 0 {
			opaque = opaque[:idx]
		}
		if decoded := decodeBase64Text(opaque); decoded != "" {
			if left, right, ok := strings.Cut(decoded, "@"); ok {
				if m, p, ok2 := strings.Cut(left, ":"); ok2 {
					method = strings.TrimSpace(m)
					password = strings.TrimSpace(p)
				}
				if h, prt, ok2 := strings.Cut(right, ":"); ok2 {
					host = strings.TrimSpace(h)
					port = strings.TrimSpace(prt)
				}
			}
		}
	}
	if method == "" || password == "" {
		// Some providers put the method/password in the auth part after base64 decoding.
		rawUser := ""
		if u.User != nil {
			rawUser = u.User.Username()
		}
		if decoded := decodeBase64Text(rawUser); decoded != "" {
			if m, p, ok := strings.Cut(decoded, ":"); ok {
				method = strings.TrimSpace(m)
				password = strings.TrimSpace(p)
			}
		}
	}
	if method == "" || password == "" {
		return nil, errors.New("missing shadowsocks credentials")
	}
	outbound := map[string]any{
		"type":        "shadowsocks",
		"tag":         "proxy",
		"server":      host,
		"server_port": atoiOrDefault(port, 443),
		"method":      method,
		"password":    password,
	}
	if plugin := queryFirst(q, "plugin"); plugin != "" {
		outbound["plugin"] = plugin
	}
	if pluginOpts := queryFirst(q, "plugin_opts", "plugin-opts", "pluginopts", "shadow-tls"); pluginOpts != "" {
		outbound["plugin_opts"] = pluginOpts
	}
	profile := &parsedProxyLink{
		Scheme:   "shadowsocks",
		Tag:      tag,
		Server:   host,
		Port:     port,
		Outbound: outbound,
	}
	return profile, nil
}

func inferLegacySSProtocol(rawLink string) string {
	u, err := url.Parse(strings.TrimSpace(rawLink))
	if err != nil {
		return "shadowsocks"
	}
	q := u.Query()
	if queryHasAny(q, "flow", "pbk", "peer", "headerType", "xtls", "security", "sni", "fp", "tls", "allowInsecure", "allow_insecure", "insecure") {
		return "vless"
	}
	if queryHasAny(q, "alterId", "alter_id", "aid") {
		return "vmess"
	}
	if strings.EqualFold(q.Get("obfs"), "websocket") || strings.EqualFold(q.Get("obfs"), "ws") {
		// Many providers use ss:// as a wrapper for VLESS/VMess websocket links.
		if queryHasAny(q, "path", "host", "remarks", "remark", "peer") {
			return "vless"
		}
	}
	return "shadowsocks"
}

func parseProxyLink(link string) (*parsedProxyLink, error) {
	link = strings.TrimSpace(link)
	if link == "" {
		return nil, errors.New("empty link")
	}
	scheme, _ := cutSchemePrefix(link)
	switch scheme {
	case "vmess":
		_, fragment := splitLinkFragment(link)
		if profile, err := parseVmessJSONLink(link, fragment); err == nil {
			return profile, nil
		}
		return parseVmessLikeSSLink(link)
	case "vless":
		return parseVlessLikeLink(link)
	case "trojan":
		return parseTrojanLikeLink(link)
	case "hysteria2", "hy2":
		return parseHysteria2LikeLink(link)
	case "tuic":
		return parseTuicLikeLink(link)
	case "ss":
		switch inferLegacySSProtocol(link) {
		case "vless":
			return parseVlessLikeLink(link)
		case "vmess":
			return parseVmessLikeSSLink(link)
		default:
			return parseShadowsocksLikeLink(link)
		}
	default:
		return nil, errors.New("unsupported proxy link")
	}
}

func parseVmessLikeSSLink(link string) (*parsedProxyLink, error) {
	u, err := url.Parse(strings.TrimSpace(link))
	if err != nil {
		return nil, err
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		port = "443"
	}
	q := u.Query()
	tag := extractTagFromLink(link, q, host)
	user := ""
	if u.User != nil {
		first, second, _ := parseUserInfoParts(u.User.Username())
		if second != "" {
			user = second
		} else {
			user = first
		}
	}
	if user == "" {
		user = queryFirst(q, "id", "uuid")
	}
	if user == "" {
		return nil, errors.New("missing vmess uuid")
	}
	outbound := map[string]any{
		"type":        "vmess",
		"tag":         "proxy",
		"server":      host,
		"server_port": atoiOrDefault(port, 443),
		"uuid":        user,
		"security":    strings.ToLower(queryFirst(q, "scy", "security")),
	}
	if outbound["security"] == "" {
		outbound["security"] = "auto"
	}
	if alterID, ok := queryInt(q, "alterId", "alter_id", "aid"); ok {
		outbound["alter_id"] = alterID
	}
	if flow := queryFirst(q, "flow"); flow != "" {
		outbound["flow"] = flow
	}
	transport := buildV2RayTransport(q)
	if transport != nil {
		outbound["transport"] = transport
	}
	if tlsObj := buildTLSConfig(queryFirst(q, "sni", "peer", "serverName", "server_name"), q, false, false); tlsObj != nil {
		if queryBool(q, "tls", "allowInsecure", "allow_insecure", "insecure") || strings.EqualFold(queryFirst(q, "security"), "tls") {
			outbound["tls"] = tlsObj
		}
	}
	if path := queryFirst(q, "path"); path != "" {
		outbound["path"] = path
	}
	if hostHeader := queryFirst(q, "host", "authority", "peer"); hostHeader != "" {
		outbound["host"] = hostHeader
	}
	profile := &parsedProxyLink{
		Scheme:   "vmess",
		Tag:      tag,
		Server:   host,
		Port:     port,
		Outbound: outbound,
	}
	return profile, nil
}

func parseNodeTag(link string) string {
	link = strings.TrimSpace(link)
	if link == "" {
		return "proxy-node"
	}
	if profile, err := parseProxyLink(link); err == nil && strings.TrimSpace(profile.Tag) != "" {
		return profile.Tag
	}
	_, fragment := splitLinkFragment(link)
	if fragment != "" {
		fragment, _ = url.QueryUnescape(fragment)
		fragment = strings.TrimSpace(fragment)
		if fragment != "" {
			return fragment
		}
	}
	switch {
	case strings.HasPrefix(strings.ToLower(link), "vmess://"):
		return "vmess-node"
	case strings.HasPrefix(strings.ToLower(link), "trojan://"):
		return "trojan-node"
	case strings.HasPrefix(strings.ToLower(link), "hysteria2://"), strings.HasPrefix(strings.ToLower(link), "hy2://"):
		return "hysteria2-node"
	case strings.HasPrefix(strings.ToLower(link), "tuic://"):
		return "tuic-node"
	case strings.HasPrefix(strings.ToLower(link), "ss://"):
		return "ss-node"
	default:
		return "proxy-node"
	}
}

func parseVlessTag(link string) string {
	return parseNodeTag(link)
}

func atoiOrDefault(raw string, fallback int) int {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return fallback
	}
	if n, err := strconv.Atoi(raw); err == nil {
		return n
	}
	return fallback
}

func (a *App) parseNodesForEntry(entry Entry) ([]Node, error) {
	lines := []string{}
	if entry.Type == "node" {
		lines = []string{entry.Source}
	} else {
		client := &http.Client{Timeout: 20 * time.Second}
		resp, err := client.Get(entry.Source)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		txt := string(body)
		if containsSupportedProxyScheme(txt) {
			lines = splitTextLines(txt)
		} else {
			decoded := decodeBase64Text(txt)
			if decoded != "" {
				lines = splitTextLines(decoded)
			}
		}
	}

	nodes := make([]Node, 0)
	for i, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if !isSupportedProxyLink(line) && !containsSupportedProxyScheme(line) {
			continue
		}
		if strings.HasPrefix(strings.ToLower(line), "ss://") {
			// ss:// can be a real shadowsocks link, or a provider-specific wrapper for vless/vmess.
			// parseProxyLink will decide.
		}
		if _, err := parseProxyLink(line); err != nil {
			continue
		}
		id := fmt.Sprintf("%s-%d", entry.ID, i)
		tag := parseNodeTag(line)
		nodes = append(nodes, Node{ID: id, Tag: tag, Link: line})
	}
	if len(nodes) == 0 {
		return nil, errors.New("no nodes parsed")
	}
	return nodes, nil
}
func (a *App) appendRuleLog(msg string) {
	_ = os.MkdirAll(a.dataDir(), 0755)
	f, err := os.OpenFile(a.ruleLogPath(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return
	}
	defer f.Close()
	line := time.Now().Format("2006-01-02 15:04:05") + " " + msg + "\r\n"
	_, _ = f.WriteString(line)
}

func isLocalOrPrivateIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified()
}

func (a *App) startRuleLearner() {
	a.ruleLearnMu.Lock()
	if a.ruleLearnStop != nil {
		a.ruleLearnMu.Unlock()
		return
	}
	a.ruleLearnStop = make(chan struct{})
	if a.ruleLearnSeen == nil {
		a.ruleLearnSeen = map[string]time.Time{}
	}
	stop := a.ruleLearnStop
	a.ruleLearnMu.Unlock()

	a.ruleLearnWG.Add(1)
	go func() {
		defer a.ruleLearnWG.Done()
		a.appendAppLog("rule learner started")
		ticker := time.NewTicker(3 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				a.scanRuleLearnerOnce()
			case <-stop:
				a.appendAppLog("rule learner stopped")
				return
			}
		}
	}()
}

func (a *App) stopRuleLearner() {
	a.ruleLearnMu.Lock()
	stop := a.ruleLearnStop
	a.ruleLearnStop = nil
	a.ruleLearnMu.Unlock()
	if stop != nil {
		close(stop)
	}
	a.ruleLearnWG.Wait()
}

func (a *App) scanRuleLearnerOnce() {
	b, err := os.ReadFile(a.logPath())
	if err != nil || len(b) == 0 {
		return
	}
	lines := strings.Split(string(b), "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		idx := strings.Index(line, "inbound connection to ")
		if idx < 0 {
			continue
		}
		target := strings.TrimSpace(line[idx+len("inbound connection to "):])
		target = normalizeRuleTarget(target)
		if target == "" {
			continue
		}
		if ip := net.ParseIP(target); ip != nil && isLocalOrPrivateIP(ip) {
			continue
		}
		if _, rule := a.findRuleLocked(target); rule.Target != "" {
			continue
		}
		a.queueRuleLearning(target)
	}
}

func (a *App) queueRuleLearning(target string) {
	target = normalizeRuleTarget(target)
	if target == "" {
		return
	}
	a.ruleLearnMu.Lock()
	last, ok := a.ruleLearnSeen[target]
	if ok && time.Since(last) < 60*time.Second {
		a.ruleLearnMu.Unlock()
		return
	}
	a.ruleLearnSeen[target] = time.Now()
	a.ruleLearnMu.Unlock()

	a.appendRuleLog("learn queue: " + target)
	go func() {
		rule, err := a.AddRule(target, "")
		if err != nil {
			a.appendRuleLog("learn failed: " + target + " - " + err.Error())
			return
		}
		a.appendRuleLog(fmt.Sprintf("learn saved: %s => %s(%s) route=%s", target, rule.CountryName, rule.CountryCode, ruleRouteLabel(rule.Proxy)))
	}()
}

func (a *App) scheduleLiveRuleRefresh(reason string) {
	a.ruleRefreshMu.Lock()
	if a.ruleRefreshBusy {
		a.ruleRefreshMu.Unlock()
		return
	}
	a.ruleRefreshBusy = true
	a.ruleRefreshMu.Unlock()

	go func() {
		defer func() {
			a.ruleRefreshMu.Lock()
			a.ruleRefreshBusy = false
			a.ruleRefreshMu.Unlock()
		}()
		time.Sleep(350 * time.Millisecond)
		if st := a.GetStatus(); !st.Running {
			return
		}
		payload, ok := a.currentConnectPayload()
		if !ok {
			return
		}
		a.appendAppLog("live rule refresh: " + reason)
		if err := a.ConnectSelected(payload); err != nil {
			a.appendAppLog("live rule refresh failed: " + err.Error())
			a.appendRuleLog("live refresh failed: " + err.Error())
			return
		}
		a.appendAppLog("live rule refresh ok")
	}()
}

func (a *App) currentConnectPayload() (ConnectPayload, bool) {
	a.mu.Lock()
	s := a.loadStateLocked()
	a.mu.Unlock()
	entryID := strings.TrimSpace(s.SelectedEntryID)
	nodeID := strings.TrimSpace(s.SelectedNodeID)
	if entryID == "" || nodeID == "" {
		return ConnectPayload{}, false
	}
	foundEntry := false
	for _, entry := range s.Entries {
		if entry.ID == entryID {
			foundEntry = true
			break
		}
	}
	if !foundEntry {
		return ConnectPayload{}, false
	}
	mode := s.Mode
	if mode == "" {
		mode = "rule_v4"
	}
	return ConnectPayload{
		NodeID:       nodeID,
		Mode:         mode,
		Proxy:        s.ProxyDomains,
		Direct:       s.DirectDomains,
		ProxyAllApps: s.ProxyAllApps,
	}, true
}

func normalizeRuleTarget(target string) string {
	target = strings.TrimSpace(target)
	target = strings.TrimPrefix(target, "http://")
	target = strings.TrimPrefix(target, "https://")
	target = strings.TrimPrefix(target, "//")
	if idx := strings.IndexAny(target, "/?#"); idx >= 0 {
		target = target[:idx]
	}
	target = strings.TrimSpace(target)
	if strings.HasPrefix(target, "[") && strings.Contains(target, "]") {
		if end := strings.Index(target, "]"); end > 0 {
			host := target[1:end]
			rest := strings.TrimSpace(target[end+1:])
			if rest == "" || strings.HasPrefix(rest, ":") {
				target = host
			}
		}
	} else if idx := strings.LastIndex(target, ":"); idx > 0 {
		portPart := target[idx+1:]
		if portPart != "" && strings.Trim(portPart, "0123456789") == "" && strings.Count(target, ":") == 1 {
			target = target[:idx]
		}
	}
	target = strings.TrimSpace(target)
	target = strings.TrimSuffix(strings.ToLower(target), ".")
	if target == "" {
		return ""
	}
	if ip := net.ParseIP(target); ip != nil {
		return target
	}
	if root, err := publicsuffix.EffectiveTLDPlusOne(target); err == nil && strings.TrimSpace(root) != "" {
		return strings.ToLower(strings.TrimSpace(root))
	}
	return target
}

func inferRuleMatchType(target string) string {
	host := normalizeRuleTarget(target)
	if host == "" {
		return "suffix"
	}
	if ip := net.ParseIP(host); ip != nil {
		return "ip"
	}
	return "suffix"
}

func ruleRouteLabel(proxy bool) string {
	if proxy {
		return "proxy"
	}
	return "direct"
}

func normalizeCountryCodeList(raw string) map[string]struct{} {
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == '\n' || r == '\r' || r == ' ' || r == '\t'
	})
	out := map[string]struct{}{}
	for _, part := range parts {
		code := strings.ToUpper(strings.TrimSpace(part))
		if code == "" {
			continue
		}
		out[code] = struct{}{}
	}
	if len(out) == 0 {
		out["CN"] = struct{}{}
	}
	return out
}

func (a *App) directCountryCodes() map[string]struct{} {
	a.mu.Lock()
	s := a.loadStateLocked()
	a.mu.Unlock()
	return normalizeCountryCodeList(s.DirectCountries)
}

func (a *App) isDirectCountryCode(code string) bool {
	code = strings.ToUpper(strings.TrimSpace(code))
	if code == "" {
		return false
	}
	_, ok := a.directCountryCodes()[code]
	return ok
}
func (a *App) findRuleLocked(target string) (int, RuleEntry) {
	norm := normalizeRuleTarget(target)
	s := a.loadStateLocked()
	for i, rule := range s.Rules {
		if normalizeRuleTarget(rule.Target) == norm {
			return i, rule
		}
	}
	return -1, RuleEntry{}
}

func (a *App) AddRule(target, remark string) (RuleEntry, error) {
	target = normalizeRuleTarget(target)
	remark = strings.TrimSpace(remark)
	if target == "" {
		return RuleEntry{}, errors.New("empty rule target")
	}
	a.appendRuleLog("start recognize: " + target)

	a.mu.Lock()
	s := a.loadStateLocked()
	for _, rule := range s.Rules {
		if normalizeRuleTarget(rule.Target) == target {
			a.appendAppLog("重复规则已忽略: " + target)
			a.appendRuleLog("cache hit: " + target + " => " + rule.CountryCode + " " + rule.CountryName + " route=" + ruleRouteLabel(rule.Proxy))
			a.mu.Unlock()
			return rule, nil
		}
	}
	a.mu.Unlock()

	resolved, err := a.resolveRuleTarget(target)
	if err != nil {
		a.appendAppLog("规则识别失败: " + target + " - " + err.Error())
		a.appendRuleLog("recognize failed: " + target + " - " + err.Error())
		resolved = RuleEntry{
			Target:      target,
			MatchType:   inferRuleMatchType(target),
			Proxy:       true,
			CountryCode: "",
			CountryName: "",
			Source:      "auto",
			Remark:      remark,
			CreatedAt:   time.Now().Format("2006-01-02 15:04:05"),
			UpdatedAt:   time.Now().Format("2006-01-02 15:04:05"),
		}
	}
	if remark != "" {
		resolved.Remark = remark
	}
	if strings.TrimSpace(resolved.ID) == "" {
		resolved.ID = target
	}
	a.appendRuleLog(fmt.Sprintf("recognize ok: %s => %s(%s) route=%s", target, resolved.CountryName, resolved.CountryCode, ruleRouteLabel(resolved.Proxy)))

	a.mu.Lock()
	defer a.mu.Unlock()
	s = a.loadStateLocked()
	for _, rule := range s.Rules {
		if normalizeRuleTarget(rule.Target) == target {
			return rule, nil
		}
	}
	s.Rules = append([]RuleEntry{resolved}, s.Rules...)
	if err := a.saveStateLocked(s); err != nil {
		return RuleEntry{}, err
	}
	go a.emitRulesUpdated()
	go a.scheduleLiveRuleRefresh("rule added")
	return resolved, nil
}

func (a *App) UpdateRule(ruleID, target, remark string) (RuleEntry, error) {
	ruleID = strings.TrimSpace(ruleID)
	target = normalizeRuleTarget(target)
	remark = strings.TrimSpace(remark)
	if ruleID == "" {
		return RuleEntry{}, errors.New("missing rule id")
	}
	if target == "" {
		return RuleEntry{}, errors.New("empty rule target")
	}
	a.appendRuleLog("start update: " + target)

	a.mu.Lock()
	s := a.loadStateLocked()
	index := -1
	var existing RuleEntry
	for i, rule := range s.Rules {
		if rule.ID == ruleID {
			index = i
			existing = rule
			break
		}
	}
	if index < 0 {
		a.mu.Unlock()
		return RuleEntry{}, errors.New("rule not found")
	}
	if normalizeRuleTarget(existing.Target) == target {
		s.Rules[index].Target = target
		s.Rules[index].Remark = remark
		s.Rules[index].UpdatedAt = time.Now().Format("2006-01-02 15:04:05")
		s.Rules[index].Source = "manual"
		updated := s.Rules[index]
		if err := a.saveStateLocked(s); err != nil {
			a.mu.Unlock()
			return RuleEntry{}, err
		}
		a.appendRuleLog("update saved: " + target + " route=" + ruleRouteLabel(updated.Proxy))
		a.mu.Unlock()
		go a.emitRulesUpdated()
		go a.scheduleLiveRuleRefresh("rule updated")
		return updated, nil
	}
	for _, rule := range s.Rules {
		if rule.ID != ruleID && normalizeRuleTarget(rule.Target) == target {
			a.appendRuleLog("update blocked duplicate: " + target)
			a.mu.Unlock()
			return RuleEntry{}, errors.New("rule target already exists")
		}
	}
	a.mu.Unlock()

	resolved, err := a.resolveRuleTarget(target)
	if err != nil {
		a.appendRuleLog("update recognize failed: " + target + " - " + err.Error())
		return RuleEntry{}, err
	}
	resolved.ID = existing.ID
	if strings.TrimSpace(resolved.ID) == "" {
		resolved.ID = target
	}
	resolved.CreatedAt = existing.CreatedAt
	resolved.Remark = remark
	resolved.Source = "manual"
	resolved.UpdatedAt = time.Now().Format("2006-01-02 15:04:05")
	a.appendRuleLog(fmt.Sprintf("update recognized: %s => %s(%s) route=%s", target, resolved.CountryName, resolved.CountryCode, ruleRouteLabel(resolved.Proxy)))

	a.mu.Lock()
	defer a.mu.Unlock()
	s = a.loadStateLocked()
	for i, rule := range s.Rules {
		if rule.ID == ruleID {
			s.Rules[i] = resolved
			if err := a.saveStateLocked(s); err != nil {
				return RuleEntry{}, err
			}
			go a.emitRulesUpdated()
			go a.scheduleLiveRuleRefresh("rule updated")
			return resolved, nil
		}
	}
	return RuleEntry{}, errors.New("rule not found")
}

type countryLookupResult struct {
	Code string
	Name string
	API  string
}

func (a *App) resolveHostToIPs(host string) ([]string, error) {
	host = normalizeRuleTarget(host)
	if host == "" {
		return nil, errors.New("empty host")
	}
	if ip := net.ParseIP(host); ip != nil {
		return []string{host}, nil
	}
	ips, err := net.DefaultResolver.LookupHost(context.Background(), host)
	if err != nil {
		return nil, err
	}
	uniq := make([]string, 0, len(ips))
	seen := map[string]struct{}{}
	for _, item := range ips {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if _, ok := seen[item]; ok {
			continue
		}
		seen[item] = struct{}{}
		uniq = append(uniq, item)
	}
	if len(uniq) == 0 {
		return nil, errors.New("no ip resolved")
	}
	return uniq, nil
}

func (a *App) lookupCountryFromGeoLite2(target string) (countryLookupResult, error) {
	ip := net.ParseIP(strings.TrimSpace(target))
	if ip == nil {
		return countryLookupResult{}, errors.New("target is not an ip")
	}
	candidates := []string{
		filepath.Join(a.dataDir(), "GeoLite2-Country.mmdb"),
		filepath.Join(a.dataDir(), "geoip", "GeoLite2-Country.mmdb"),
		filepath.Join(a.singboxDir(), "rules", "GeoLite2-Country.mmdb"),
		filepath.Join(a.baseDir(), "GeoLite2-Country.mmdb"),
		filepath.Join(a.baseDir(), "geoip", "GeoLite2-Country.mmdb"),
		filepath.Join(a.baseDir(), "data", "sing-box", "rules", "GeoLite2-Country.mmdb"),
	}
	for _, candidate := range candidates {
		if _, err := os.Stat(candidate); err != nil {
			continue
		}
		db, err := geoip2.Open(candidate)
		if err != nil {
			a.appendRuleLog("geoip2 open failed: " + candidate + " - " + err.Error())
			continue
		}
		record, err := db.Country(ip)
		_ = db.Close()
		if err != nil {
			a.appendRuleLog("geoip2 lookup failed: " + target + " - " + err.Error())
			continue
		}
		code := strings.ToUpper(strings.TrimSpace(record.Country.IsoCode))
		name := strings.TrimSpace(record.Country.Names["en"])
		if name == "" {
			name = code
		}
		if code == "" && name == "" {
			return countryLookupResult{}, errors.New("empty geoip2 country")
		}
		return countryLookupResult{Code: code, Name: name, API: "geoip2-country"}, nil
	}
	return countryLookupResult{}, errors.New("geoip2 country database not found")
}

func (a *App) queryCountryFromProviders(target string) (countryLookupResult, error) {
	target = normalizeRuleTarget(target)
	if target == "" {
		return countryLookupResult{}, errors.New("empty target")
	}
	if local, err := a.lookupCountryFromGeoLite2(target); err == nil {
		a.appendRuleLog("geoip2 ok: " + target + " => " + local.Code + " " + local.Name)
		return local, nil
	} else {
		a.appendRuleLog("geoip2 skip: " + target + " - " + err.Error())
	}

	lookupTarget := target
	if matchType := inferRuleMatchType(target); matchType != "ip" {
		ips, err := a.resolveHostToIPs(target)
		if err != nil {
			a.appendRuleLog("dns resolve failed: " + target + " - " + err.Error())
		} else if len(ips) > 0 {
			lookupTarget = ips[0]
			a.appendRuleLog("dns resolve ok: " + target + " => " + lookupTarget)
		}
	}

	client := &http.Client{Timeout: 12 * time.Second}
	providers := make([]struct {
		name string
		do   func() (countryLookupResult, error)
	}, 0, 5)

	token := strings.TrimSpace(os.Getenv("FUNMEGO_IPINFO_TOKEN"))
	if token == "" {
		token = strings.TrimSpace(os.Getenv("IPINFO_TOKEN"))
	}
	if token != "" {
		providers = append(providers, struct {
			name string
			do   func() (countryLookupResult, error)
		}{
			name: "ipinfo-lite",
			do: func() (countryLookupResult, error) {
				reqURL := "https://api.ipinfo.io/lite/" + url.PathEscape(lookupTarget) + "?token=" + url.QueryEscape(token)
				a.appendRuleLog("request api: " + reqURL)
				res, err := client.Get(reqURL)
				if err != nil {
					return countryLookupResult{}, err
				}
				defer res.Body.Close()
				body, _ := io.ReadAll(res.Body)
				var parsed struct {
					CountryCode string `json:"country_code"`
					Country     string `json:"country"`
				}
				if err := json.Unmarshal(body, &parsed); err != nil {
					return countryLookupResult{}, err
				}
				if parsed.CountryCode == "" {
					return countryLookupResult{}, errors.New("empty country code")
				}
				return countryLookupResult{Code: parsed.CountryCode, Name: parsed.Country, API: "ipinfo-lite"}, nil
			},
		})
	} else {
		a.appendRuleLog("api skip: ipinfo-lite missing token")
	}

	providers = append(providers,
		struct {
			name string
			do   func() (countryLookupResult, error)
		}{
			name: "country.is",
			do: func() (countryLookupResult, error) {
				reqURL := "https://api.country.is/" + url.PathEscape(lookupTarget)
				a.appendRuleLog("request api: " + reqURL)
				res, err := client.Get(reqURL)
				if err != nil {
					return countryLookupResult{}, err
				}
				defer res.Body.Close()
				body, _ := io.ReadAll(res.Body)
				var parsed struct {
					Country string `json:"country"`
				}
				if err := json.Unmarshal(body, &parsed); err != nil {
					return countryLookupResult{}, err
				}
				if parsed.Country == "" {
					return countryLookupResult{}, errors.New("empty country")
				}
				return countryLookupResult{Code: parsed.Country, Name: parsed.Country, API: "country.is"}, nil
			},
		},
		struct {
			name string
			do   func() (countryLookupResult, error)
		}{
			name: "geoip.vuiz.net",
			do: func() (countryLookupResult, error) {
				reqURL := "https://geoip.vuiz.net/geoip?ip=" + url.QueryEscape(lookupTarget)
				a.appendRuleLog("request api: " + reqURL)
				res, err := client.Get(reqURL)
				if err != nil {
					return countryLookupResult{}, err
				}
				defer res.Body.Close()
				body, _ := io.ReadAll(res.Body)
				var parsed struct {
					Country     string `json:"country"`
					CountryCode string `json:"countryCode"`
				}
				if err := json.Unmarshal(body, &parsed); err != nil {
					return countryLookupResult{}, err
				}
				if parsed.CountryCode == "" {
					return countryLookupResult{}, errors.New("empty country code")
				}
				return countryLookupResult{Code: parsed.CountryCode, Name: parsed.Country, API: "geoip.vuiz.net"}, nil
			},
		},
		struct {
			name string
			do   func() (countryLookupResult, error)
		}{
			name: "db-ip",
			do: func() (countryLookupResult, error) {
				reqURL := "http://api.db-ip.com/v2/free/" + url.PathEscape(lookupTarget)
				a.appendRuleLog("request api: " + reqURL)
				res, err := client.Get(reqURL)
				if err != nil {
					return countryLookupResult{}, err
				}
				defer res.Body.Close()
				body, _ := io.ReadAll(res.Body)
				var parsed struct {
					CountryCode string `json:"countryCode"`
					CountryName string `json:"countryName"`
				}
				if err := json.Unmarshal(body, &parsed); err != nil {
					return countryLookupResult{}, err
				}
				if parsed.CountryCode == "" {
					return countryLookupResult{}, errors.New("empty country code")
				}
				return countryLookupResult{Code: parsed.CountryCode, Name: parsed.CountryName, API: "db-ip"}, nil
			},
		},
		struct {
			name string
			do   func() (countryLookupResult, error)
		}{
			name: "ip-api",
			do: func() (countryLookupResult, error) {
				reqURL := "http://ip-api.com/json/" + url.PathEscape(lookupTarget) + "?fields=status,message,countryCode,country,query"
				a.appendRuleLog("request api: " + reqURL)
				res, err := client.Get(reqURL)
				if err != nil {
					return countryLookupResult{}, err
				}
				defer res.Body.Close()
				body, _ := io.ReadAll(res.Body)
				var parsed struct {
					Status      string `json:"status"`
					Message     string `json:"message"`
					CountryCode string `json:"countryCode"`
					Country     string `json:"country"`
				}
				if err := json.Unmarshal(body, &parsed); err != nil {
					return countryLookupResult{}, err
				}
				if strings.ToLower(parsed.Status) != "success" {
					if parsed.Message == "" {
						parsed.Message = "lookup failed"
					}
					return countryLookupResult{}, errors.New(parsed.Message)
				}
				return countryLookupResult{Code: parsed.CountryCode, Name: parsed.Country, API: "ip-api"}, nil
			},
		},
	)
	if len(providers) == 0 {
		return countryLookupResult{}, errors.New("no lookup providers configured")
	}
	start := int(time.Now().UnixNano() % int64(len(providers)))
	if start < 0 {
		start = -start
	}
	for offset := 0; offset < len(providers); offset++ {
		p := providers[(start+offset)%len(providers)]
		result, err := p.do()
		if err != nil {
			a.appendRuleLog("api failed: " + p.name + " - " + err.Error())
			continue
		}
		a.appendRuleLog(fmt.Sprintf("api ok: %s => %s(%s) via=%s", lookupTarget, result.Name, result.Code, p.name))
		return result, nil
	}
	return countryLookupResult{}, errors.New("all lookup providers failed")
}

func (a *App) resolveRuleTarget(target string) (RuleEntry, error) {
	target = normalizeRuleTarget(target)
	if target == "" {
		return RuleEntry{}, errors.New("empty rule target")
	}
	matchType := inferRuleMatchType(target)
	nowText := time.Now().Format("2006-01-02 15:04:05")
	result, err := a.queryCountryFromProviders(target)
	if err != nil {
		a.appendRuleLog("recognize failed: " + target + " - " + err.Error())
		return RuleEntry{
			ID:          target,
			Target:      target,
			MatchType:   matchType,
			Proxy:       true,
			CountryCode: "",
			CountryName: "",
			Source:      "auto",
			Remark:      "",
			CreatedAt:   nowText,
			UpdatedAt:   nowText,
		}, err
	}
	proxy := !a.isDirectCountryCode(result.Code)
	a.appendAppLog(fmt.Sprintf("规则识别: %s => %s(%s) route=%s", target, result.Name, result.Code, ruleRouteLabel(proxy)))
	a.appendRuleLog(fmt.Sprintf("recognize ok: %s => %s(%s) route=%s", target, result.Name, result.Code, ruleRouteLabel(proxy)))
	return RuleEntry{
		ID:          target,
		Target:      target,
		MatchType:   matchType,
		Proxy:       proxy,
		CountryCode: result.Code,
		CountryName: result.Name,
		Source:      "auto",
		Remark:      "",
		CreatedAt:   nowText,
		UpdatedAt:   nowText,
	}, nil
}
func (a *App) ParseSelectedNodes() ([]Node, error) {
	a.mu.Lock()
	s := a.loadStateLocked()
	a.mu.Unlock()

	var entry *Entry
	for i := range s.Entries {
		if s.Entries[i].ID == s.SelectedEntryID {
			entry = &s.Entries[i]
			break
		}
	}
	if entry == nil {
		return nil, errors.New("no selected entry")
	}
	return a.parseNodesForEntry(*entry)
}

func (a *App) SelectEntry(id string) (AppState, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return AppState{}, errors.New("empty entry id")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.loadStateLocked()
	found := false
	for _, entry := range s.Entries {
		if entry.ID == id {
			found = true
			break
		}
	}
	if !found {
		return s, errors.New("entry not found")
	}
	s.SelectedEntryID = id
	if err := a.saveStateLocked(s); err != nil {
		return s, err
	}
	return s, nil
}
func routeRuleForEntry(rule RuleEntry) map[string]any {
	target := normalizeRuleTarget(rule.Target)
	if target == "" {
		return nil
	}
	matchType := strings.ToLower(strings.TrimSpace(rule.MatchType))
	outbound := "proxy"
	if !rule.Proxy {
		outbound = "direct"
	}
	result := map[string]any{"outbound": outbound}
	switch matchType {
	case "ip":
		ip := net.ParseIP(target)
		if ip == nil {
			return nil
		}
		if ip.To4() != nil {
			result["ip_cidr"] = []string{target + "/32"}
		} else {
			result["ip_cidr"] = []string{target + "/128"}
		}
	case "keyword":
		result["domain_keyword"] = target
	case "regex":
		result["domain_regex"] = target
	default:
		result["domain_suffix"] = target
	}
	return result
}
func buildConfigFromLink(link, mode string, ruleEntries []RuleEntry) (map[string]any, error) {
	profile, err := parseProxyLink(link)
	if err != nil {
		return nil, err
	}
	outbound := profile.Outbound
	routeRules := []any{
		map[string]any{"protocol": "dns", "action": "hijack-dns"},
	}
	for _, rule := range ruleEntries {
		if routeRule := routeRuleForEntry(rule); routeRule != nil {
			routeRules = append(routeRules, routeRule)
		}
	}

	routeFinal := "proxy"
	ruleSet := []any{}
	if mode == "rule_v4" {
		exePath, _ := os.Executable()
		baseDir := filepath.Dir(exePath)
		geoipPath := filepath.Join(baseDir, "data", "sing-box", "rules", "geoip-cn.srs")
		geositePath := filepath.Join(baseDir, "data", "sing-box", "rules", "geosite-cn.srs")
		if _, err := os.Stat(geoipPath); err == nil {
			ruleSet = append(ruleSet, map[string]any{
				"tag":    "geoip-cn",
				"type":   "local",
				"format": "binary",
				"path":   geoipPath,
			})
			routeRules = append(routeRules, map[string]any{"rule_set": "geoip-cn", "outbound": "direct"})
		}
		if _, err := os.Stat(geositePath); err == nil {
			ruleSet = append(ruleSet, map[string]any{
				"tag":    "geosite-cn",
				"type":   "local",
				"format": "binary",
				"path":   geositePath,
			})
			routeRules = append(routeRules, map[string]any{"rule_set": "geosite-cn", "outbound": "direct"})
		}
		routeRules = append(routeRules,
			map[string]any{"domain_suffix": ".cn", "outbound": "direct"},
			map[string]any{"ip_is_private": true, "outbound": "direct"},
		)
		routeFinal = "proxy"
	}
	if mode == "global" {
		routeFinal = "proxy"
	}

	dnsStrategy := "prefer_ipv4"

	cfg := map[string]any{
		"log": map[string]any{
			"level":     "info",
			"timestamp": true,
		},
		"dns": map[string]any{
			"servers": []any{
				map[string]any{"tag": "local", "address": "223.5.5.5"},
				map[string]any{"tag": "remote", "address": "8.8.8.8", "detour": "proxy"},
			},
			"strategy": dnsStrategy,
			"final":    "remote",
		},
		"inbounds": []any{
			map[string]any{
				"type":        "mixed",
				"tag":         "mixed-in",
				"listen":      "127.0.0.1",
				"listen_port": 2080,
			},
		},
		"outbounds": []any{
			outbound,
			map[string]any{"type": "direct", "tag": "direct"},
			map[string]any{"type": "block", "tag": "block"},
		},
		"route": map[string]any{
			"auto_detect_interface": true,
			"rule_set":              ruleSet,
			"rules":                 routeRules,
			"final":                 routeFinal,
		},
	}
	return cfg, nil
}

func buildConfigFromVless(link, mode string, ruleEntries []RuleEntry) (map[string]any, error) {
	return buildConfigFromLink(link, mode, ruleEntries)
}

func enableTunInbound(cfg map[string]any) {
	inbounds, ok := cfg["inbounds"].([]any)
	if !ok {
		return
	}
	tunInbound := map[string]any{
		"type":           "tun",
		"tag":            "tun-in",
		"interface_name": "FunMeGoTun",
		"inet4_address":  "172.19.0.1/30",
		"auto_route":     true,
		"strict_route":   true,
		"stack":          "mixed",
	}
	cfg["inbounds"] = append(inbounds, tunInbound)
}

func (a *App) disconnectInternal(clearAuto bool) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	b, err := os.ReadFile(a.pidPath())
	if err != nil {
		if clearAuto {
			s := a.loadStateLocked()
			s.AutoConnectOnStart = false
			_ = a.saveStateLocked(s)
		}
		return nil
	}
	pid := strings.TrimSpace(string(b))
	if pid == "" {
		if clearAuto {
			s := a.loadStateLocked()
			s.AutoConnectOnStart = false
			_ = a.saveStateLocked(s)
		}
		return nil
	}
	cmd := hiddenCommand("taskkill", "/F", "/PID", pid)
	_ = cmd.Run()
	_ = os.Remove(a.pidPath())
	_ = a.setSystemProxy(false)
	if clearAuto {
		s := a.loadStateLocked()
		s.AutoConnectOnStart = false
		_ = a.saveStateLocked(s)
	}
	return nil
}

func (a *App) Disconnect() error {
	return a.disconnectInternal(true)
}

func (a *App) ConnectSelected(payload ConnectPayload) error {
	nodes, err := a.ParseSelectedNodes()
	if err != nil {
		return err
	}
	var target *Node
	for i := range nodes {
		if nodes[i].ID == payload.NodeID {
			target = &nodes[i]
			break
		}
	}
	if target == nil {
		target = &nodes[0]
	}
	if err := a.ensureSingboxBinary(); err != nil {
		return err
	}
	a.mu.Lock()
	snapshot := a.loadStateLocked()
	a.mu.Unlock()
	a.appendRuleLog(fmt.Sprintf("build config: mode=%s rules=%d node=%s", payload.Mode, len(snapshot.Rules), target.ID))
	cfg, err := buildConfigFromVless(target.Link, payload.Mode, snapshot.Rules)
	if err != nil {
		return err
	}
	if payload.ProxyAllApps {
		enableTunInbound(cfg)
	}
	_ = a.disconnectInternal(true)
	_ = os.MkdirAll(a.singboxDir(), 0755)
	_ = os.WriteFile(a.logPath(), []byte{}, 0644)
	b, _ := json.MarshalIndent(cfg, "", "  ")
	if err := os.WriteFile(a.configPath(), b, 0644); err != nil {
		return err
	}
	cmd := hiddenCommand(a.singboxExePath(), "run", "-c", a.configPath(), "-D", a.singboxDir())
	cmd.Env = append(
		os.Environ(),
		"ENABLE_DEPRECATED_LEGACY_DNS_SERVERS=true",
		"ENABLE_DEPRECATED_MISSING_DOMAIN_RESOLVER=true",
	)
	logFile, _ := os.OpenFile(a.logPath(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		return err
	}
	_ = os.WriteFile(a.pidPath(), []byte(strconv.Itoa(cmd.Process.Pid)), 0644)
	go cmd.Wait()
	started := false
	for i := 0; i < 15; i++ {
		time.Sleep(200 * time.Millisecond)
		if st := a.GetStatus(); st.Running {
			started = true
			break
		}
	}
	if !started {
		tail := ""
		if b, err := os.ReadFile(a.logPath()); err == nil {
			txt := string(b)
			if len(txt) > 3000 {
				txt = txt[len(txt)-3000:]
			}
			tail = txt
		}
		a.appendAppLog("sing-box start failed")
		if tail != "" {
			a.appendAppLog("sing-box log tail: " + tail)
		}
		return errors.New("sing-box start failed, please check logs")
	}
	_ = a.setSystemProxy(true)

	a.mu.Lock()
	s := a.loadStateLocked()
	s.Mode = payload.Mode
	s.ProxyDomains = ""
	s.DirectDomains = ""
	s.DirectCountries = strings.TrimSpace(s.DirectCountries)
	if s.DirectCountries == "" {
		s.DirectCountries = "CN"
	}
	s.ProxyAllApps = payload.ProxyAllApps
	s.AutoConnectOnStart = true
	s.SelectedNodeID = target.ID
	_ = a.saveStateLocked(s)
	a.mu.Unlock()
	return nil
}

func (a *App) autoConnectOnStart() {
	time.Sleep(1200 * time.Millisecond)
	if st := a.GetStatus(); st.Running {
		return
	}
	a.mu.Lock()
	s := a.loadStateLocked()
	a.mu.Unlock()
	if !s.AutoConnectOnStart || strings.TrimSpace(s.SelectedEntryID) == "" || strings.TrimSpace(s.SelectedNodeID) == "" {
		return
	}
	payload := ConnectPayload{
		NodeID:       s.SelectedNodeID,
		Mode:         s.Mode,
		Proxy:        s.ProxyDomains,
		Direct:       s.DirectDomains,
		ProxyAllApps: s.ProxyAllApps,
	}
	if payload.Mode == "" {
		payload.Mode = "rule_v4"
	}
	if err := a.ConnectSelected(payload); err != nil {
		a.appendAppLog("auto connect failed: " + err.Error())
		a.appendRuleLog("auto connect failed: " + err.Error())
		return
	}
	a.appendAppLog("auto connect ok")
	a.appendRuleLog("auto connect ok")
}

func (a *App) ConnectEntryNode(entryID string, nodeID string) error {
	a.mu.Lock()
	s := a.loadStateLocked()
	found := false
	for _, e := range s.Entries {
		if e.ID == entryID {
			found = true
			break
		}
	}
	if !found {
		a.mu.Unlock()
		return errors.New("entry not found")
	}
	s.SelectedEntryID = entryID
	s.SelectedNodeID = nodeID
	mode := s.Mode
	if mode == "" {
		mode = "rule_v4"
	}
	payload := ConnectPayload{
		NodeID:       nodeID,
		Mode:         mode,
		Proxy:        s.ProxyDomains,
		Direct:       s.DirectDomains,
		ProxyAllApps: s.ProxyAllApps,
	}
	err := a.saveStateLocked(s)
	a.mu.Unlock()
	if err != nil {
		return err
	}
	return a.ConnectSelected(payload)
}

func (a *App) RestartApp() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	_ = a.disconnectInternal(false)
	a.mu.Lock()
	s := a.loadStateLocked()
	s.AutoConnectOnStart = true
	_ = a.saveStateLocked(s)
	a.mu.Unlock()
	args := os.Args[1:]
	cmd := exec.Command(exe, args...)
	cmd.Dir = filepath.Dir(exe)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	a.appendAppLog("restart requested")
	a.appendRuleLog("restart requested")
	a.trayMu.Lock()
	a.exitRequested = true
	a.trayMu.Unlock()
	systray.Quit()
	go func() {
		time.Sleep(700 * time.Millisecond)
		if a.ctx != nil {
			wailsruntime.Quit(a.ctx)
		}
		time.Sleep(800 * time.Millisecond)
		os.Exit(0)
	}()
	return nil
}

func (a *App) setSystemProxy(enable bool) error {
	if enable {
		cmd := hiddenCommand("reg", "add", `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "1", "/f")
		_ = cmd.Run()
		cmd2 := hiddenCommand("reg", "add", `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`, "/v", "ProxyServer", "/t", "REG_SZ", "/d", "127.0.0.1:2080", "/f")
		_ = cmd2.Run()
		cmd3 := hiddenCommand("reg", "add", `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`, "/v", "AutoDetect", "/t", "REG_DWORD", "/d", "0", "/f")
		_ = cmd3.Run()
		cmd4 := hiddenCommand("reg", "delete", `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`, "/v", "AutoConfigURL", "/f")
		_ = cmd4.Run()
		cmd5 := hiddenCommand("reg", "add", `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`, "/v", "ProxyOverride", "/t", "REG_SZ", "/d", "<local>", "/f")
		_ = cmd5.Run()
	} else {
		cmd := hiddenCommand("reg", "add", `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "0", "/f")
		_ = cmd.Run()
	}
	// trigger wininet refresh
	hiddenCommand("RUNDLL32.EXE", "inetcpl.cpl,ClearMyTracksByProcess", "8").Run()
	return nil
}

func (a *App) GetStatus() Status {
	b, err := os.ReadFile(a.pidPath())
	if err != nil {
		return Status{Running: false, Message: "\u672a\u8fde\u63a5"}
	}
	pid := strings.TrimSpace(string(b))
	if pid == "" {
		return Status{Running: false, Message: "\u672a\u8fde\u63a5"}
	}
	cmd := hiddenCommand("tasklist", "/FI", "PID eq "+pid)
	out, _ := cmd.Output()
	if strings.Contains(strings.ToLower(string(out)), "sing-box") {
		if ip := a.connectedNodeIP(); ip != "" {
			return Status{Running: true, Message: "\u5df2\u8fde\u63a5 " + ip}
		}
		return Status{Running: true, Message: "\u5df2\u8fde\u63a5"}
	}
	return Status{Running: false, Message: "\u672a\u8fde\u63a5"}
}

func (a *App) connectedNodeIP() string {
	a.mu.Lock()
	s := a.loadStateLocked()
	a.mu.Unlock()
	if strings.TrimSpace(s.SelectedEntryID) == "" {
		return ""
	}
	var entry *Entry
	for i := range s.Entries {
		if s.Entries[i].ID == s.SelectedEntryID {
			entry = &s.Entries[i]
			break
		}
	}
	if entry == nil {
		return ""
	}
	nodes, err := a.parseNodesForEntry(*entry)
	if err != nil || len(nodes) == 0 {
		return ""
	}
	target := nodes[0]
	if selectedID := strings.TrimSpace(s.SelectedNodeID); selectedID != "" {
		for i := range nodes {
			if nodes[i].ID == selectedID {
				target = nodes[i]
				break
			}
		}
	}
	host, _, err := parseNodeServerPort(target.Link)
	if err != nil {
		return ""
	}
	return host
}

func (a *App) ReadLogs() string {
	parts := make([]string, 0, 2)
	if b, err := os.ReadFile(a.logPath()); err == nil {
		txt := string(b)
		if len(txt) > 12000 {
			txt = txt[len(txt)-12000:]
		}
		if strings.TrimSpace(txt) != "" {
			parts = append(parts, txt)
		}
	}
	if b, err := os.ReadFile(a.appLogPath()); err == nil {
		txt := string(b)
		if len(txt) > 12000 {
			txt = txt[len(txt)-12000:]
		}
		if strings.TrimSpace(txt) != "" {
			parts = append(parts, "\r\n===== APP LOG =====\r\n"+txt)
		}
	}
	return strings.Join(parts, "")
}

func (a *App) ReadRuleLogs() string {
	if b, err := os.ReadFile(a.ruleLogPath()); err == nil {
		txt := string(b)
		if len(txt) > 12000 {
			txt = txt[len(txt)-12000:]
		}
		lines := strings.Split(txt, "\n")
		out := make([]string, 0, len(lines))
		for _, line := range lines {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			out = append(out, simplifyRuleLogLine(line))
		}
		return strings.Join(out, "\r\n")
	}
	return ""
}

func simplifyRuleLogLine(line string) string {
	if len(line) < 19 {
		return line
	}
	ts := line[:19]
	msg := strings.TrimSpace(line[19:])
	if msg == "" {
		return line
	}
	msg = simplifyRuleLogMessage(msg)
	return ts + " " + msg
}

func simplifyRuleLogMessage(msg string) string {
	switch {
	case strings.HasPrefix(msg, "start recognize: "):
		return "\u5f00\u59cb\u8bc6\u522b\uff1a" + strings.TrimPrefix(msg, "start recognize: ")
	case strings.HasPrefix(msg, "cache hit: "):
		body := strings.TrimPrefix(msg, "cache hit: ")
		if idx := strings.LastIndex(body, " route="); idx >= 0 {
			targetPart := strings.TrimSpace(body[:idx])
			routePart := strings.TrimPrefix(body[idx+1:], "route=")
			if routePart == "proxy" {
				routePart = "\u8d70\u4ee3\u7406"
			} else if routePart == "direct" {
				routePart = "\u76f4\u8fde"
			}
			return "\u547d\u4e2d\u89c4\u5219\uff1a" + targetPart + "\uff0c\u7ed3\u679c\uff1a" + routePart
		}
		return "\u547d\u4e2d\u89c4\u5219\uff1a" + body
	case strings.HasPrefix(msg, "recognize ok: "):
		body := strings.TrimPrefix(msg, "recognize ok: ")
		if idx := strings.LastIndex(body, " route="); idx >= 0 {
			targetPart := strings.TrimSpace(body[:idx])
			routePart := strings.TrimPrefix(body[idx+1:], "route=")
			if routePart == "proxy" {
				routePart = "\u8d70\u4ee3\u7406"
			} else if routePart == "direct" {
				routePart = "\u76f4\u8fde"
			}
			return "\u8bc6\u522b\u5b8c\u6210\uff1a" + targetPart + "\uff0c\u7ed3\u679c\uff1a" + routePart
		}
		return "\u8bc6\u522b\u5b8c\u6210\uff1a" + body
	case strings.HasPrefix(msg, "recognize failed: "):
		return "\u8bc6\u522b\u5931\u8d25\uff1a" + strings.TrimPrefix(msg, "recognize failed: ")
	case strings.HasPrefix(msg, "learn queue: "):
		return "\u540e\u53f0\u5b66\u4e60\uff1a" + strings.TrimPrefix(msg, "learn queue: ")
	case strings.HasPrefix(msg, "learn saved: "):
		body := strings.TrimPrefix(msg, "learn saved: ")
		if idx := strings.LastIndex(body, " route="); idx >= 0 {
			targetPart := strings.TrimSpace(body[:idx])
			routePart := strings.TrimPrefix(body[idx+1:], "route=")
			if routePart == "proxy" {
				routePart = "\u8d70\u4ee3\u7406"
			} else if routePart == "direct" {
				routePart = "\u76f4\u8fde"
			}
			return "\u540e\u53f0\u5b66\u4e60\u5b8c\u6210\uff1a" + targetPart + "\uff0c\u7ed3\u679c\uff1a" + routePart
		}
		return "\u540e\u53f0\u5b66\u4e60\u5b8c\u6210\uff1a" + body
	case strings.HasPrefix(msg, "api ok: "):
		body := strings.TrimPrefix(msg, "api ok: ")
		if idx := strings.LastIndex(body, " route="); idx >= 0 {
			targetPart := strings.TrimSpace(body[:idx])
			routePart := strings.TrimPrefix(body[idx+1:], "route=")
			if routePart == "proxy" {
				routePart = "\u8d70\u4ee3\u7406"
			} else if routePart == "direct" {
				routePart = "\u76f4\u8fde"
			}
			return "\u63a5\u53e3\u8bc6\u522b\uff1a" + targetPart + "\uff0c\u7ed3\u679c\uff1a" + routePart
		}
		return "\u63a5\u53e3\u8bc6\u522b\uff1a" + body
	case strings.HasPrefix(msg, "api failed: "):
		return "\u63a5\u53e3\u8bc6\u522b\u5931\u8d25\uff1a" + strings.TrimPrefix(msg, "api failed: ")
	case strings.HasPrefix(msg, "request api: "):
		return "\u8bf7\u6c42\u8bc6\u522b\u63a5\u53e3\uff1a" + strings.TrimPrefix(msg, "request api: ")
	case strings.HasPrefix(msg, "request failed: "):
		return "\u8bf7\u6c42\u63a5\u53e3\u5931\u8d25\uff1a" + strings.TrimPrefix(msg, "request failed: ")
	default:
		return msg
	}
}

type NetSpeed struct {
	UpKBs   float64 `json:"up_kbs"`
	DownKBs float64 `json:"down_kbs"`
}

var (
	lastNetTS   time.Time
	lastNetRx   float64
	lastNetTx   float64
	lastNetLock sync.Mutex
)

func (a *App) GetRealtimeSpeed() NetSpeed {
	lastNetLock.Lock()
	defer lastNetLock.Unlock()
	cmd := hiddenCommand("powershell", "-NoProfile", "-Command", "(Get-Counter '\\Network Interface(*)\\Bytes Received/sec','\\Network Interface(*)\\Bytes Sent/sec').CounterSamples | ForEach-Object { $_.CookedValue }")
	out, err := cmd.Output()
	if err != nil {
		return NetSpeed{}
	}
	lines := strings.Fields(strings.TrimSpace(string(out)))
	total := 0.0
	for _, x := range lines {
		v, _ := strconv.ParseFloat(strings.ReplaceAll(x, ",", ""), 64)
		total += v
	}
	// first half rx, second half tx
	half := len(lines) / 2
	rx := 0.0
	tx := 0.0
	for i := 0; i < len(lines); i++ {
		v, _ := strconv.ParseFloat(strings.ReplaceAll(lines[i], ",", ""), 64)
		if i < half {
			rx += v
		} else {
			tx += v
		}
	}
	now := time.Now()
	if lastNetTS.IsZero() {
		lastNetTS = now
		lastNetRx = rx
		lastNetTx = tx
		return NetSpeed{}
	}
	_ = total
	return NetSpeed{
		UpKBs:   tx / 1024.0,
		DownKBs: rx / 1024.0,
	}
}

func hiddenCommand(name string, arg ...string) *exec.Cmd {
	cmd := exec.Command(name, arg...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: 0x08000000,
	}
	return cmd
}

func parseNodeServerPort(link string) (string, string, error) {
	profile, err := parseProxyLink(link)
	if err != nil {
		return "", "", err
	}
	host := strings.TrimSpace(profile.Server)
	port := strings.TrimSpace(profile.Port)
	if host == "" {
		return "", "", errors.New("missing host")
	}
	if port == "" {
		port = "443"
	}
	return host, port, nil
}

func (a *App) SpeedTestSelected() ([]SpeedResult, error) {
	nodes, err := a.ParseSelectedNodes()
	if err != nil {
		return nil, err
	}
	results := make([]SpeedResult, 0, len(nodes))
	for _, n := range nodes {
		host, port, err := parseNodeServerPort(n.Link)
		if err != nil {
			results = append(results, SpeedResult{NodeID: n.ID, Tag: n.Tag, Ok: false, Error: err.Error()})
			continue
		}
		start := time.Now()
		conn, err := (&net.Dialer{Timeout: 4 * time.Second}).Dial("tcp", net.JoinHostPort(host, port))
		if err != nil {
			results = append(results, SpeedResult{NodeID: n.ID, Tag: n.Tag, Ok: false, Error: err.Error()})
			continue
		}
		_ = conn.Close()
		results = append(results, SpeedResult{NodeID: n.ID, Tag: n.Tag, Ok: true, Ms: time.Since(start).Milliseconds()})
	}
	sort.Slice(results, func(i, j int) bool {
		if results[i].Ok != results[j].Ok {
			return results[i].Ok
		}
		return results[i].Ms < results[j].Ms
	})
	return results, nil
}

func normalizeRootURL(raw string) string {
	u := strings.TrimSpace(raw)
	if u == "" {
		return ""
	}
	if !strings.HasPrefix(strings.ToLower(u), "http://") && !strings.HasPrefix(strings.ToLower(u), "https://") {
		u = "http://" + u
	}
	return strings.TrimRight(u, "/")
}

func (a *App) getWebClient() *http.Client {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.webClient != nil {
		return a.webClient
	}
	jar, _ := cookiejar.New(nil)
	a.webClient = &http.Client{
		Timeout: 20 * time.Second,
		Jar:     jar,
	}
	return a.webClient
}

func (a *App) webJSON(root, method, path string, payload any) (map[string]any, int, error) {
	base := normalizeRootURL(root)
	if base == "" {
		return map[string]any{"success": false, "message": "base url is empty"}, 0, nil
	}
	body := ""
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return nil, 0, err
		}
		body = string(b)
	}
	req, err := http.NewRequest(method, base+path, strings.NewReader(body))
	if err != nil {
		return nil, 0, err
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := a.getWebClient().Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	out := map[string]any{}
	_ = json.Unmarshal(raw, &out)
	return out, resp.StatusCode, nil
}

func (a *App) WebHealthCheck(root string) string {
	base := normalizeRootURL(root)
	if base == "" {
		return "base url is empty"
	}
	client := &http.Client{Timeout: 8 * time.Second}
	paths := []string{"/api/health", "/health", "/"}
	for _, p := range paths {
		resp, err := client.Get(base + p)
		if err != nil {
			continue
		}
		_ = resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 500 {
			return "health check ok: " + base
		}
	}
	return "health check failed"
}

func (a *App) WebLogin(root, account, password string) WebLoginResult {
	base := normalizeRootURL(root)
	if base == "" {
		return WebLoginResult{Success: false, Message: "base url is empty"}
	}
	secret := strings.TrimSpace(os.Getenv("FM_DESKTOP_LOGIN_SECRET"))
	if secret == "" {
		secret = "change-me-desktop-secret"
	}
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	raw := account + "|" + password + "|" + ts
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(raw))
	sig := hex.EncodeToString(mac.Sum(nil))

	payload := map[string]any{
		"username":  account,
		"email":     account,
		"password":  password,
		"ts":        ts,
		"sig":       sig,
		"device_id": "desktop-go-client",
	}
	b, _ := json.Marshal(payload)
	req, _ := http.NewRequest("POST", base+"/api/auth/desktop-login", strings.NewReader(string(b)))
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.getWebClient().Do(req)
	if err != nil {
		return WebLoginResult{Success: false, Message: err.Error()}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	var data map[string]any
	_ = json.Unmarshal(body, &data)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg, _ := data["message"].(string)
		if msg == "" {
			msg = fmt.Sprintf("HTTP %d", resp.StatusCode)
		}
		return WebLoginResult{Success: false, Message: msg}
	}
	token, _ := data["token"].(string)
	user, _ := data["user"].(map[string]any)
	if token == "" {
		token = "desktop-session"
	}
	return WebLoginResult{Success: true, Message: "登录成功", Token: token, User: user}
}

func (a *App) WebSharedOverview(root string) WebSharedData {
	d, _, err := a.webJSON(root, "GET", "/api/shared-servers", nil)
	if err != nil {
		return WebSharedData{Success: false, Message: err.Error()}
	}
	ok, _ := d["success"].(bool)
	if !ok {
		msg, _ := d["message"].(string)
		return WebSharedData{Success: false, Message: msg}
	}
	out := WebSharedData{Success: true}
	if v, yes := d["servers"].([]any); yes {
		for _, x := range v {
			if m, ok := x.(map[string]any); ok {
				out.Servers = append(out.Servers, m)
			}
		}
	}
	if v, yes := d["my_lines"].([]any); yes {
		for _, x := range v {
			if m, ok := x.(map[string]any); ok {
				out.MyLines = append(out.MyLines, m)
			}
		}
	}
	if v, yes := d["my_mtproto_lines"].([]any); yes {
		for _, x := range v {
			if m, ok := x.(map[string]any); ok {
				out.MyMtprotoLines = append(out.MyMtprotoLines, m)
			}
		}
	}
	return out
}

func (a *App) WebRequestLine(root string, sharedServerID int) WebResult {
	path := fmt.Sprintf("/api/shared-servers/%d/request-ip", sharedServerID)
	d, _, err := a.webJSON(root, "POST", path, map[string]any{})
	if err != nil {
		return WebResult{Success: false, Message: err.Error()}
	}
	ok, _ := d["success"].(bool)
	msg, _ := d["message"].(string)
	return WebResult{Success: ok, Message: msg}
}

func (a *App) WebReleaseLine(root string, lineID int, mtproto bool) WebResult {
	path := ""
	if mtproto {
		path = fmt.Sprintf("/api/shared-servers/mtproto-lines/%d/release", lineID)
	} else {
		path = fmt.Sprintf("/api/shared-servers/lines/%d/release", lineID)
	}
	d, _, err := a.webJSON(root, "POST", path, map[string]any{})
	if err != nil {
		return WebResult{Success: false, Message: err.Error()}
	}
	ok, _ := d["success"].(bool)
	msg, _ := d["message"].(string)
	return WebResult{Success: ok, Message: msg}
}

func (a *App) WebLineSubURL(root string, lineID int, suffix string) WebResult {
	if suffix == "" {
		suffix = "v2rayn"
	}
	path := fmt.Sprintf("/api/shared-servers/lines/%d/sub-url/%s", lineID, suffix)
	d, _, err := a.webJSON(root, "GET", path, nil)
	if err != nil {
		return WebResult{Success: false, Message: err.Error()}
	}
	ok, _ := d["success"].(bool)
	msg, _ := d["message"].(string)
	u, _ := d["url"].(string)
	return WebResult{Success: ok, Message: msg, Content: u}
}

func (a *App) WebBillingRecords(root string, page, perPage int, source string) WebBillingData {
	if page <= 0 {
		page = 1
	}
	if perPage <= 0 {
		perPage = 20
	}
	path := fmt.Sprintf("/api/billing/records?page=%d&per_page=%d&source=%s", page, perPage, url.QueryEscape(source))
	d, _, err := a.webJSON(root, "GET", path, nil)
	if err != nil {
		return WebBillingData{Success: false, Message: err.Error()}
	}
	ok, _ := d["success"].(bool)
	if !ok {
		msg, _ := d["message"].(string)
		return WebBillingData{Success: false, Message: msg}
	}
	out := WebBillingData{Success: true}
	if v, yes := d["records"].([]any); yes {
		for _, x := range v {
			if m, ok := x.(map[string]any); ok {
				out.Records = append(out.Records, m)
			}
		}
	}
	if f, ok := d["total"].(float64); ok {
		out.Total = int(f)
	}
	if f, ok := d["page"].(float64); ok {
		out.Page = int(f)
	}
	if f, ok := d["per_page"].(float64); ok {
		out.PerPage = int(f)
	}
	return out
}

func (a *App) WebBalance(root string) WebBalanceData {
	d, _, err := a.webJSON(root, "GET", "/api/billing/balance", nil)
	if err != nil {
		return WebBalanceData{Success: false, Message: err.Error()}
	}
	ok, _ := d["success"].(bool)
	if !ok {
		msg, _ := d["message"].(string)
		return WebBalanceData{Success: false, Message: msg}
	}
	m, _ := d["balance"].(map[string]any)
	return WebBalanceData{Success: true, Balance: m}
}

func (a *App) WebRechargeHistory(root string, page, perPage int) WebRechargeData {
	if page <= 0 {
		page = 1
	}
	if perPage <= 0 {
		perPage = 20
	}
	path := fmt.Sprintf("/api/recharge/history?page=%d&per_page=%d", page, perPage)
	d, _, err := a.webJSON(root, "GET", path, nil)
	if err != nil {
		return WebRechargeData{Success: false, Message: err.Error()}
	}
	ok, _ := d["success"].(bool)
	if !ok {
		msg, _ := d["message"].(string)
		return WebRechargeData{Success: false, Message: msg}
	}
	out := WebRechargeData{Success: true}
	if v, yes := d["records"].([]any); yes {
		for _, x := range v {
			if m, ok := x.(map[string]any); ok {
				out.Records = append(out.Records, m)
			}
		}
	}
	if f, ok := d["total"].(float64); ok {
		out.Total = int(f)
	}
	if f, ok := d["page"].(float64); ok {
		out.Page = int(f)
	}
	if f, ok := d["per_page"].(float64); ok {
		out.PerPage = int(f)
	}
	return out
}

func (a *App) WebChangePassword(root, oldPassword, newPassword string) WebResult {
	d, _, err := a.webJSON(root, "POST", "/api/profile/change-password", map[string]any{
		"old_password": oldPassword,
		"new_password": newPassword,
	})
	if err != nil {
		return WebResult{Success: false, Message: err.Error()}
	}
	ok, _ := d["success"].(bool)
	msg, _ := d["message"].(string)
	return WebResult{Success: ok, Message: msg}
}

func (a *App) WebOpenSite(root string, path string) WebResult {
	base := normalizeRootURL(root)
	if base == "" {
		return WebResult{Success: false, Message: "base url is empty"}
	}
	p := strings.TrimSpace(path)
	if p == "" {
		p = "/shared-servers"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	target := base + p
	cmd := hiddenCommand("rundll32", "url.dll,FileProtocolHandler", target)
	if err := cmd.Start(); err != nil {
		return WebResult{Success: false, Message: err.Error()}
	}
	return WebResult{Success: true, Message: "ok"}
}

func (a *App) appendAppLog(msg string) {
	_ = os.MkdirAll(a.dataDir(), 0755)
	f, err := os.OpenFile(a.appLogPath(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return
	}
	defer f.Close()
	line := time.Now().Format("2006-01-02 15:04:05") + " " + msg + "\r\n"
	_, _ = f.WriteString(line)
}

func (a *App) safeCall(name string, fn func()) {
	defer func() {
		if r := recover(); r != nil {
			a.appendAppLog(name + " panic: " + fmt.Sprint(r))
		}
	}()
	fn()
}
