package main

import (
	"context"
	"embed"
	"flag"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"btwaf/server/config"
	"btwaf/server/internal/api"
	"btwaf/server/internal/certmgr"
	"btwaf/server/internal/nginxmgr"
	"btwaf/server/internal/store"
	"btwaf/server/internal/wafsync"
)

//go:embed all:webdist
var embeddedWeb embed.FS

func main() {
	dataDir := flag.String("data", "./data", "Data directory for metadata, logs, and managed Nginx configs")
	configPath := flag.String("config", "", "Path to config.yaml (defaults to <data>/config.yaml)")
	listenOverride := flag.String("listen", "", "Override HTTP listen address (e.g. :9443)")
	flag.Parse()

	cfgFile := *configPath
	if cfgFile == "" {
		cfgFile = filepath.Join(*dataDir, "config.yaml")
	}

	cfg, err := config.LoadOrInit(cfgFile, *dataDir)
	if err != nil {
		log.Fatalf("[bt-waf] Failed to load configuration: %v", err)
	}
	if *listenOverride != "" {
		_ = cfg.Update(func(c *config.AppConfig) {
			c.ListenAddr = *listenOverride
		})
	}

	snap := cfg.Snapshot()

	metaStore, err := store.NewMetaStore(snap.Database, snap.DataDir)
	if err != nil {
		log.Fatalf("[bt-waf] Failed to initialize metadata store: %v", err)
	}
	defer metaStore.Close()

	trafficStore, err := store.NewTrafficStatsStore(snap.Database, snap.DataDir)
	if err != nil {
		log.Fatalf("[bt-waf] Failed to initialize traffic statistics store: %v", err)
	}
	defer trafficStore.Close()

	logPipeline, err := store.NewLogPipeline(snap.LogStorage, snap.Database.MySQL, snap.DataDir)
	if err != nil {
		log.Fatalf("[bt-waf] Failed to initialize log storage pipeline: %v", err)
	}
	defer logPipeline.Close()

	collector := wafsync.NewLogCollector(snap.Nginx.LogListenAddr, logPipeline)
	if err := collector.Start(); err != nil {
		log.Printf("[bt-waf] Warning: log collector could not bind %s (%v)", snap.Nginx.LogListenAddr, err)
	} else {
		defer collector.Stop()
	}

	nxMgr := nginxmgr.NewManager(cfg, metaStore)
	pusher := wafsync.NewRulePusher(cfg, metaStore, logPipeline, trafficStore)
	collector.SetOnEvent(pusher.HandleModuleEvent)
	pusher.Start()
	defer pusher.Stop()

	// Optional SSL certificate auto-renewal scheduler (disabled by default, not forced on startup)
	certManager := certmgr.NewCertManager(cfg, metaStore, nxMgr)
	certManager.StartIfEnabled()
	defer certManager.StopScheduler()

	webSubFS, err := fs.Sub(embeddedWeb, "webdist")
	if err != nil {
		log.Fatalf("[bt-waf] Failed to mount embedded web UI: %v", err)
	}

	srvHandler := api.NewServer(cfg, metaStore, logPipeline, trafficStore, pusher, nxMgr, certManager, webSubFS).Handler()

	httpSrv := &http.Server{
		Addr:              snap.ListenAddr,
		Handler:           srvHandler,
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		adminState := "Initialized"
		if !metaStore.HasAdminUser() {
			adminState = "Pending First-Visit Setup"
		}
		log.Printf("========================================================")
		log.Printf("  BT-WAF Control Plane & Visual Console Started")
		log.Printf("  Panel URL        : http://127.0.0.1%s", snap.ListenAddr)
		log.Printf("  Admin Account    : %s", adminState)
		log.Printf("  Main DB Driver   : %s", metaStore.Dialect())
		log.Printf("  Log Driver       : %s (dedup=%ds)", logPipeline.DriverName(), snap.LogStorage.DedupWindowSec)
		log.Printf("  Auto Cert Renew  : %v (optional)", snap.CertAutoRenew.Enabled)
		log.Printf("========================================================")
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("[bt-waf] HTTP server error: %v", err)
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	<-sigCh

	log.Printf("[bt-waf] Shutting down gracefully...")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(ctx)
}
