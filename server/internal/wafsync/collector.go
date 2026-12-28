package wafsync

import (
	"encoding/json"
	"log"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"

	"btwaf/server/internal/model"
	"btwaf/server/internal/store"
)

// LogCollector receives non-blocking UDP / Unix DGRAM attack event packets from ngx_http_btwaf_module.
type LogCollector struct {
	addr     string
	pipeline *store.LogPipeline
	conn     net.PacketConn
	stopCh   chan struct{}
	wg       sync.WaitGroup

	mu      sync.RWMutex
	onEvent func(model.AttackLogEvent)
}

func NewLogCollector(addr string, pipeline *store.LogPipeline) *LogCollector {
	return &LogCollector{
		addr:     addr,
		pipeline: pipeline,
		stopCh:   make(chan struct{}),
	}
}

func (c *LogCollector) SetOnEvent(fn func(model.AttackLogEvent)) {
	c.mu.Lock()
	c.onEvent = fn
	c.mu.Unlock()
}

func (c *LogCollector) Start() error {
	if c.addr == "" {
		return nil
	}

	var conn net.PacketConn
	var err error

	if strings.HasPrefix(c.addr, "unix:") && runtime.GOOS != "windows" {
		sockPath := strings.TrimPrefix(c.addr, "unix:")
		_ = os.Remove(sockPath)
		conn, err = net.ListenPacket("unixgram", sockPath)
		if err == nil {
			_ = os.Chmod(sockPath, 0666)
		}
	} else {
		listenAddr := strings.TrimPrefix(c.addr, "udp://")
		if strings.HasPrefix(listenAddr, "unix:") {
			listenAddr = "127.0.0.1:19514"
		}
		conn, err = net.ListenPacket("udp", listenAddr)
	}

	if err != nil {
		return err
	}

	c.conn = conn
	c.wg.Add(1)
	go c.readLoop()
	log.Printf("[wafsync] Attack log collector listening on %s", c.addr)
	return nil
}

func (c *LogCollector) readLoop() {
	defer c.wg.Done()
	buf := make([]byte, 32768)
	for {
		n, _, err := c.conn.ReadFrom(buf)
		if err != nil {
			select {
			case <-c.stopCh:
				return
			default:
				continue
			}
		}
		if n <= 2 {
			continue
		}
		var ev model.AttackLogEvent
		if err := json.Unmarshal(buf[:n], &ev); err == nil {
			c.pipeline.Ingest(ev)
			c.mu.RLock()
			fn := c.onEvent
			c.mu.RUnlock()
			if fn != nil {
				fn(ev)
			}
		}
	}
}

func (c *LogCollector) Stop() {
	close(c.stopCh)
	if c.conn != nil {
		_ = c.conn.Close()
	}
	c.wg.Wait()
}
