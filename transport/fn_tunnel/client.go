package fntunnel

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/transport/vmess"

	"github.com/metacubex/http"
	"github.com/metacubex/tls"
)

const (
	headerSession = "X-Fn-Tunnel-Session"
	httpsIdlePoll = 400 * time.Millisecond
	httpsMaxBatch = 64
)

var (
	ErrNotConnected = errors.New("fn-tunnel: not connected")
	ErrAuthFailed   = errors.New("fn-tunnel: auth failed")
	ErrClosed       = errors.New("fn-tunnel: client closed")
)

// Option configures the FN Tunnel client.
type Option struct {
	// Dialer for the uplink to the tunnel server.
	Dialer C.Dialer

	// Server host (e.g. xxx.fnos.net). May also be a full URL.
	Server string
	Port   int
	// Path on the reverse proxy, e.g. /onlyoffice/
	Path string
	// Mode is "wss" or "https". Empty defaults to wss; auto-detected from Server scheme when possible.
	Mode string
	// Cookie for FN Connect (typically "mode=relay").
	Cookie string
	// Token shared secret (auth + AES-GCM). Empty disables encryption (debug only).
	Token string
	// Headers are extra request headers on WSS/HTTPS uplink.
	Headers map[string]string
	// TLS / cert options
	SNI            string
	SkipCertVerify bool
	// DialTimeout for stream open and uplink connect.
	DialTimeout time.Duration
}

// Client is a multiplexed FN Tunnel session (WSS or HTTPS).
type Client struct {
	opt Option

	mu     sync.Mutex
	mode   string // "wss" | "https"
	box    *Box
	closed atomic.Bool

	// WSS
	wsConn net.Conn

	// HTTPS
	httpsOut    chan Frame
	httpsClient *http.Client
	httpsURL    string
	httpsSess   string

	writeMu  sync.Mutex
	nextID   atomic.Uint32
	streams  sync.Map // uint32 -> *stream
	pending  map[uint32]chan error
	pendingM sync.Mutex

	// background loop control
	stopCh   chan struct{}
	stopOnce sync.Once
	ready    chan struct{}
	readyMu  sync.Mutex
}

type stream struct {
	id     uint32
	local  net.Conn
	closed atomic.Bool
}

// NewClient creates a client. Call Dial to open streams; uplink is established lazily.
func NewClient(opt Option) *Client {
	if opt.DialTimeout <= 0 {
		opt.DialTimeout = 20 * time.Second
	}
	if opt.Port <= 0 {
		opt.Port = 443
	}
	if opt.Path == "" {
		opt.Path = "/"
	}
	if opt.Cookie == "" {
		opt.Cookie = "mode=relay"
	}
	c := &Client{
		opt:     opt,
		pending: make(map[uint32]chan error),
		stopCh:  make(chan struct{}),
		ready:   make(chan struct{}), // open until first successful connect
	}
	c.nextID.Store(1)
	go c.loop()
	return c
}

func (c *Client) loop() {
	backoff := time.Second
	const maxBack = 30 * time.Second
	for {
		if c.closed.Load() {
			return
		}
		select {
		case <-c.stopCh:
			return
		default:
		}

		err := c.connectOnce()
		if err != nil {
			if !c.closed.Load() {
				log.Warnln("[fn-tunnel] uplink error: %v", err)
			}
		}
		c.dropUplink()
		c.signalNotReady()

		select {
		case <-c.stopCh:
			return
		case <-time.After(backoff):
		}
		backoff *= 2
		if backoff > maxBack {
			backoff = maxBack
		}
	}
}

func (c *Client) signalReady() {
	c.readyMu.Lock()
	defer c.readyMu.Unlock()
	select {
	case <-c.ready:
		// already closed; make new open channel then close
	default:
		close(c.ready)
	}
}

func (c *Client) signalNotReady() {
	c.readyMu.Lock()
	defer c.readyMu.Unlock()
	select {
	case <-c.ready:
		c.ready = make(chan struct{})
	default:
	}
}

func (c *Client) waitReady(ctx context.Context) error {
	c.readyMu.Lock()
	ch := c.ready
	c.readyMu.Unlock()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-c.stopCh:
		return ErrClosed
	case <-ch:
		if c.closed.Load() {
			return ErrClosed
		}
		return nil
	}
}

func (c *Client) connectOnce() error {
	mode, host, port, path, err := c.resolveEndpoint()
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.mode = mode
	c.mu.Unlock()

	if mode == "https" {
		return c.runHTTPS(host, port, path)
	}
	return c.runWSS(host, port, path)
}

func (c *Client) resolveEndpoint() (mode, host string, port int, path string, err error) {
	mode = normalizeMode(c.opt.Mode)
	host = c.opt.Server
	port = c.opt.Port
	path = c.opt.Path
	if path == "" {
		path = "/"
	}

	// Allow full URL in server field.
	raw := strings.TrimSpace(c.opt.Server)
	if strings.Contains(raw, "://") {
		u, perr := url.Parse(raw)
		if perr != nil {
			return "", "", 0, "", perr
		}
		host = u.Hostname()
		if u.Port() != "" {
			if p, e := strconv.Atoi(u.Port()); e == nil {
				port = p
			}
		} else if u.Scheme == "http" || u.Scheme == "ws" {
			port = 80
		} else {
			port = 443
		}
		if u.Path != "" {
			path = u.Path
		}
		switch strings.ToLower(u.Scheme) {
		case "https", "http":
			if mode == "" || mode == "wss" {
				// Prefer explicit mode; if URL is https and mode default wss, switch only when mode empty
			}
			if c.opt.Mode == "" {
				mode = "https"
			}
		case "wss", "ws":
			if c.opt.Mode == "" {
				mode = "wss"
			}
		}
	}

	if mode == "" {
		mode = "wss"
	}
	if host == "" {
		return "", "", 0, "", errors.New("fn-tunnel: empty server")
	}
	if port <= 0 {
		port = 443
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return mode, host, port, path, nil
}

func normalizeMode(m string) string {
	switch strings.ToLower(strings.TrimSpace(m)) {
	case "", "wss", "ws", "websocket":
		return "wss"
	case "https", "http", "post", "h2":
		return "https"
	default:
		return strings.ToLower(m)
	}
}

func (c *Client) runWSS(host string, port int, path string) error {
	ctx, cancel := context.WithTimeout(context.Background(), c.opt.DialTimeout)
	defer cancel()

	addr := net.JoinHostPort(host, strconv.Itoa(port))
	raw, err := c.opt.Dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("dial %s: %w", addr, err)
	}

	sni := c.opt.SNI
	if sni == "" {
		sni = host
	}
	headers := http.Header{}
	if c.opt.Cookie != "" {
		headers.Set("Cookie", c.opt.Cookie)
	}
	for k, v := range c.opt.Headers {
		headers.Set(k, v)
	}

	wsOpts := &vmess.WebsocketConfig{
		Host:    sni,
		Port:    strconv.Itoa(port),
		Path:    path,
		Headers: headers,
		TLS:     true,
		TLSConfig: &tls.Config{
			ServerName:         sni,
			InsecureSkipVerify: c.opt.SkipCertVerify,
			MinVersion:         tls.VersionTLS12,
			NextProtos:         []string{"http/1.1"},
		},
	}
	// Host header should be the original hostname for FN edge
	if headers.Get("Host") == "" {
		headers.Set("Host", host)
	}

	conn, err := vmess.StreamWebsocketConn(ctx, raw, wsOpts)
	if err != nil {
		_ = raw.Close()
		return fmt.Errorf("wss upgrade: %w", err)
	}

	var box *Box
	if c.opt.Token != "" {
		box, err = NewBox(c.opt.Token)
		if err != nil {
			_ = conn.Close()
			return err
		}
		proof, err := box.SealAuth()
		if err != nil {
			_ = conn.Close()
			return err
		}
		if err := c.writeWSSFrame(conn, nil, Frame{Type: TypeAuth, Payload: proof}); err != nil {
			_ = conn.Close()
			return err
		}
		_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
		f, err := Decode(conn)
		if err != nil {
			_ = conn.Close()
			return err
		}
		if f.Type != TypeAuthOK {
			msg := string(f.Payload)
			if msg == "" {
				msg = "auth rejected"
			}
			_ = conn.Close()
			return fmt.Errorf("%w: %s", ErrAuthFailed, msg)
		}
		log.Infoln("[fn-tunnel] wss connected (encrypted): %s%s", host, path)
	} else {
		log.Warnln("[fn-tunnel] wss connected without token (no encryption): %s%s", host, path)
	}

	c.mu.Lock()
	c.wsConn = conn
	c.box = box
	c.mode = "wss"
	c.mu.Unlock()
	c.signalReady()

	// read loop until error
	for {
		_ = conn.SetReadDeadline(time.Now().Add(120 * time.Second))
		f, err := Decode(conn)
		if err != nil {
			return err
		}
		f, err = openFrame(box, f)
		if err != nil {
			return err
		}
		c.dispatch(f)
	}
}

func (c *Client) writeWSSFrame(conn net.Conn, box *Box, f Frame) error {
	f, err := sealFrame(box, f)
	if err != nil {
		return err
	}
	data, err := EncodeBytes(f)
	if err != nil {
		return err
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_ = conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
	_, err = conn.Write(data)
	return err
}

func (c *Client) runHTTPS(host string, port int, path string) error {
	sni := c.opt.SNI
	if sni == "" {
		sni = host
	}
	scheme := "https"
	if port == 80 {
		scheme = "http"
	}
	u := &url.URL{
		Scheme: scheme,
		Host:   net.JoinHostPort(host, strconv.Itoa(port)),
		Path:   path,
	}
	// Prefer host without :443 in Host header
	if (scheme == "https" && port == 443) || (scheme == "http" && port == 80) {
		u.Host = host
	}
	httpsURL := u.String()

	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			return c.opt.Dialer.DialContext(ctx, network, address)
		},
		TLSClientConfig: &tls.Config{
			ServerName:         sni,
			InsecureSkipVerify: c.opt.SkipCertVerify,
			MinVersion:         tls.VersionTLS12,
		},
		MaxIdleConns:        4,
		IdleConnTimeout:     90 * time.Second,
		DisableCompression:  true,
		ForceAttemptHTTP2:   true,
		MaxIdleConnsPerHost: 4,
	}
	client := &http.Client{
		Timeout:   60 * time.Second,
		Transport: transport,
	}

	var box *Box
	var err error
	if c.opt.Token != "" {
		box, err = NewBox(c.opt.Token)
		if err != nil {
			return err
		}
	}

	outCh := make(chan Frame, 256)
	c.mu.Lock()
	c.httpsOut = outCh
	c.httpsClient = client
	c.httpsURL = httpsURL
	c.httpsSess = ""
	c.box = box
	c.mode = "https"
	c.mu.Unlock()

	authPayload := []byte("anon")
	if box != nil {
		proof, err := box.SealAuth()
		if err != nil {
			return err
		}
		authPayload = proof
	} else if c.opt.Token != "" {
		authPayload = []byte(c.opt.Token)
	}

	respFrames, sid, err := c.httpsRound(client, httpsURL, "", []Frame{{
		Type:    TypeAuth,
		Payload: authPayload,
	}}, box)
	if err != nil {
		return err
	}
	ok := false
	for _, f := range respFrames {
		if f.Type == TypeAuthOK {
			ok = true
		} else if f.Type == TypeAuthFail {
			return fmt.Errorf("%w: %s", ErrAuthFailed, string(f.Payload))
		} else {
			c.dispatch(f)
		}
	}
	if !ok {
		return fmt.Errorf("%w: no AuthOK", ErrAuthFailed)
	}
	if sid == "" {
		return errors.New("fn-tunnel: missing session id")
	}
	c.mu.Lock()
	c.httpsSess = sid
	c.mu.Unlock()

	if box != nil {
		log.Infoln("[fn-tunnel] https connected (encrypted): %s sess=%s", httpsURL, sid[:min(8, len(sid))])
	} else {
		log.Warnln("[fn-tunnel] https connected without token: %s", httpsURL)
	}
	c.signalReady()

	for {
		select {
		case <-c.stopCh:
			return nil
		default:
		}
		batch := c.collectOut(outCh, httpsIdlePoll, httpsMaxBatch)
		respFrames, newsid, err := c.httpsRound(client, httpsURL, sid, batch, box)
		if err != nil {
			return err
		}
		if newsid != "" {
			sid = newsid
			c.mu.Lock()
			c.httpsSess = sid
			c.mu.Unlock()
		}
		for _, f := range respFrames {
			c.dispatch(f)
		}
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func (c *Client) collectOut(ch <-chan Frame, wait time.Duration, max int) []Frame {
	var batch []Frame
	timer := time.NewTimer(wait)
	defer timer.Stop()
	for len(batch) < max {
		select {
		case f := <-ch:
			batch = append(batch, f)
		default:
			goto waitMore
		}
	}
	return batch
waitMore:
	if len(batch) > 0 {
		t2 := time.NewTimer(20 * time.Millisecond)
		defer t2.Stop()
		for len(batch) < max {
			select {
			case f := <-ch:
				batch = append(batch, f)
			case <-t2.C:
				return batch
			case <-c.stopCh:
				return batch
			}
		}
		return batch
	}
	select {
	case f := <-ch:
		batch = append(batch, f)
		t2 := time.NewTimer(20 * time.Millisecond)
		defer t2.Stop()
		for len(batch) < max {
			select {
			case f := <-ch:
				batch = append(batch, f)
			case <-t2.C:
				return batch
			case <-c.stopCh:
				return batch
			}
		}
	case <-timer.C:
	case <-c.stopCh:
	}
	return batch
}

func (c *Client) httpsRound(client *http.Client, urlStr, sess string, frames []Frame, box *Box) ([]Frame, string, error) {
	wired := make([]Frame, 0, len(frames))
	for _, f := range frames {
		// Auth payload already sealed via SealAuth; do not double-seal.
		if f.Type != TypeAuth {
			var err error
			f, err = sealFrame(box, f)
			if err != nil {
				return nil, sess, err
			}
		}
		wired = append(wired, f)
	}
	body, err := EncodeBatch(wired)
	if err != nil {
		return nil, sess, err
	}
	req, err := http.NewRequest(http.MethodPost, urlStr, bytes.NewReader(body))
	if err != nil {
		return nil, sess, err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Cache-Control", "no-store")
	if c.opt.Cookie != "" {
		req.Header.Set("Cookie", c.opt.Cookie)
	}
	for k, v := range c.opt.Headers {
		req.Header.Set(k, v)
	}
	if sess != "" {
		req.Header.Set(headerSession, sess)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, sess, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, sess, err
	}
	if resp.StatusCode == http.StatusUnauthorized {
		return nil, sess, fmt.Errorf("%w: http %s", ErrAuthFailed, resp.Status)
	}
	if resp.StatusCode == http.StatusGone {
		return nil, sess, errors.New("fn-tunnel: https session expired")
	}
	if resp.StatusCode != http.StatusOK {
		msg := string(data)
		if len(msg) > 120 {
			msg = msg[:120]
		}
		return nil, sess, fmt.Errorf("fn-tunnel https: http %s: %s", resp.Status, msg)
	}
	if newsid := resp.Header.Get(headerSession); newsid != "" {
		sess = newsid
	}
	out, err := DecodeBatch(data)
	if err != nil {
		return nil, sess, err
	}
	for i := range out {
		out[i], err = openFrame(box, out[i])
		if err != nil {
			return nil, sess, err
		}
	}
	return out, sess, nil
}

func (c *Client) dispatch(f Frame) {
	switch f.Type {
	case TypeData:
		c.onData(f)
	case TypeClose:
		c.onRemoteClose(f.StreamID)
	case TypeOpenOK:
		c.completeOpen(f.StreamID, nil)
	case TypeOpenFail:
		msg := string(f.Payload)
		if msg == "" {
			msg = "open failed"
		}
		c.completeOpen(f.StreamID, errors.New(msg))
	case TypePing:
		_ = c.writeFrame(Frame{Type: TypePong, StreamID: f.StreamID, Payload: f.Payload})
	case TypePong, TypeAuthOK:
	case TypeAuthFail:
		log.Warnln("[fn-tunnel] auth fail: %s", f.Payload)
	default:
		log.Debugln("[fn-tunnel] ignore type=0x%02x", f.Type)
	}
}

func (c *Client) transportReady() bool {
	if c.closed.Load() {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.mode == "https" {
		return c.httpsOut != nil
	}
	return c.wsConn != nil
}

// Dial opens a multiplexed TCP stream to network/address on the server side.
func (c *Client) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	if network == "" {
		network = "tcp"
	}
	if c.closed.Load() {
		return nil, ErrClosed
	}

	if !c.transportReady() {
		if err := c.waitReady(ctx); err != nil {
			return nil, err
		}
		if !c.transportReady() {
			return nil, ErrNotConnected
		}
	}

	id := c.nextID.Add(1) - 1
	if id == 0 {
		id = c.nextID.Add(1) - 1
	}

	c1, c2 := net.Pipe()
	st := &stream{id: id, local: c1}
	c.streams.Store(id, st)

	wait := make(chan error, 1)
	c.pendingM.Lock()
	c.pending[id] = wait
	c.pendingM.Unlock()

	payload := EncodeOpen(network, address)
	if err := c.writeFrame(Frame{Type: TypeOpen, StreamID: id, Payload: payload}); err != nil {
		c.cleanupPending(id)
		c.streams.Delete(id)
		_ = c1.Close()
		_ = c2.Close()
		return nil, err
	}

	timer := time.NewTimer(c.opt.DialTimeout)
	defer timer.Stop()

	select {
	case err := <-wait:
		if err != nil {
			c.streams.Delete(id)
			_ = c1.Close()
			_ = c2.Close()
			return nil, err
		}
	case <-timer.C:
		c.cleanupPending(id)
		c.streams.Delete(id)
		_ = c1.Close()
		_ = c2.Close()
		return nil, fmt.Errorf("fn-tunnel: open timeout: %s", address)
	case <-ctx.Done():
		c.cleanupPending(id)
		c.streams.Delete(id)
		_ = c1.Close()
		_ = c2.Close()
		return nil, ctx.Err()
	case <-c.stopCh:
		c.cleanupPending(id)
		c.streams.Delete(id)
		_ = c1.Close()
		_ = c2.Close()
		return nil, ErrClosed
	}

	go c.pipeLocal(st)
	return c2, nil
}

func (c *Client) pipeLocal(st *stream) {
	buf := make([]byte, 32*1024)
	for {
		n, err := st.local.Read(buf)
		if n > 0 {
			payload := make([]byte, n)
			copy(payload, buf[:n])
			if werr := c.writeFrame(Frame{
				Type:     TypeData,
				StreamID: st.id,
				Payload:  payload,
			}); werr != nil {
				c.finishStream(st, true)
				return
			}
		}
		if err != nil {
			c.finishStream(st, true)
			return
		}
	}
}

func (c *Client) onData(f Frame) {
	v, ok := c.streams.Load(f.StreamID)
	if !ok || len(f.Payload) == 0 {
		return
	}
	st := v.(*stream)
	if _, err := st.local.Write(f.Payload); err != nil {
		c.finishStream(st, true)
	}
}

func (c *Client) onRemoteClose(id uint32) {
	if v, ok := c.streams.Load(id); ok {
		c.finishStream(v.(*stream), false)
	}
}

func (c *Client) completeOpen(id uint32, err error) {
	c.pendingM.Lock()
	ch, ok := c.pending[id]
	if ok {
		delete(c.pending, id)
	}
	c.pendingM.Unlock()
	if !ok {
		return
	}
	select {
	case ch <- err:
	default:
	}
}

func (c *Client) cleanupPending(id uint32) {
	c.pendingM.Lock()
	delete(c.pending, id)
	c.pendingM.Unlock()
}

func (c *Client) finishStream(st *stream, notifyRemote bool) {
	if !st.closed.CompareAndSwap(false, true) {
		return
	}
	c.streams.Delete(st.id)
	_ = st.local.Close()
	if notifyRemote {
		_ = c.writeFrame(Frame{Type: TypeClose, StreamID: st.id})
	}
}

func (c *Client) writeFrame(f Frame) error {
	c.mu.Lock()
	mode := c.mode
	conn := c.wsConn
	box := c.box
	outCh := c.httpsOut
	c.mu.Unlock()

	if mode == "https" {
		if outCh == nil {
			return ErrNotConnected
		}
		select {
		case outCh <- f:
			return nil
		case <-c.stopCh:
			return ErrClosed
		case <-time.After(5 * time.Second):
			return errors.New("fn-tunnel: https outbox full")
		}
	}
	if conn == nil {
		return ErrNotConnected
	}
	return c.writeWSSFrame(conn, box, f)
}

func (c *Client) dropUplink() {
	c.mu.Lock()
	conn := c.wsConn
	c.wsConn = nil
	c.box = nil
	c.httpsOut = nil
	c.httpsClient = nil
	c.httpsURL = ""
	c.httpsSess = ""
	c.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
	c.streams.Range(func(_, value any) bool {
		c.finishStream(value.(*stream), false)
		return true
	})
	c.pendingM.Lock()
	for id, ch := range c.pending {
		select {
		case ch <- ErrNotConnected:
		default:
		}
		delete(c.pending, id)
	}
	c.pendingM.Unlock()
}

// Close stops the client and all streams.
func (c *Client) Close() error {
	if !c.closed.CompareAndSwap(false, true) {
		return nil
	}
	c.stopOnce.Do(func() { close(c.stopCh) })
	c.dropUplink()
	c.signalReady() // unblock waiters
	return nil
}
