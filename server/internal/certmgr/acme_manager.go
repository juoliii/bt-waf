package certmgr

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"time"

	"btwaf/server/config"
	"btwaf/server/internal/model"
	"btwaf/server/internal/nginxmgr"
	"btwaf/server/internal/store"

	"golang.org/x/crypto/acme"
)

// CertManager manages manual SSL certificates and an OPTIONAL ACME auto-renewal scheduler.
// By design, when CertAutoRenew.Enabled is false (default), no background scheduler goroutine is started.
type CertManager struct {
	cfg      *config.AppConfig
	meta     *store.MetaStore
	nginxMgr *nginxmgr.Manager

	mu      sync.Mutex
	running bool
	stopCh  chan struct{}
	wg      sync.WaitGroup
}

func NewCertManager(cfg *config.AppConfig, meta *store.MetaStore, nginxMgr *nginxmgr.Manager) *CertManager {
	return &CertManager{
		cfg:      cfg,
		meta:     meta,
		nginxMgr: nginxMgr,
	}
}

// StartIfEnabled starts the background renewal worker ONLY if explicitly enabled in configuration.
func (m *CertManager) StartIfEnabled() {
	snap := m.cfg.Snapshot()
	if !snap.CertAutoRenew.Enabled {
		log.Printf("[certmgr] SSL auto-renewal scheduler is disabled (optional, not started on boot)")
		return
	}
	m.StartScheduler()
}

func (m *CertManager) StartScheduler() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.running {
		return
	}
	m.stopCh = make(chan struct{})
	m.running = true
	m.wg.Add(1)
	go m.schedulerLoop(m.stopCh)
	log.Printf("[certmgr] Optional SSL auto-renewal scheduler STARTED")
}

func (m *CertManager) StopScheduler() {
	m.mu.Lock()
	if !m.running {
		m.mu.Unlock()
		return
	}
	ch := m.stopCh
	m.running = false
	m.mu.Unlock()

	close(ch)
	m.wg.Wait()
	log.Printf("[certmgr] Optional SSL auto-renewal scheduler STOPPED")
}

func (m *CertManager) IsRunning() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.running
}

func (m *CertManager) ApplyConfig(enabled bool) {
	if enabled {
		m.StartScheduler()
	} else {
		m.StopScheduler()
	}
}

func (m *CertManager) schedulerLoop(stopCh chan struct{}) {
	defer m.wg.Done()

	snap := m.cfg.Snapshot()
	hours := snap.CertAutoRenew.CheckIntervalHours
	if hours <= 0 {
		hours = 12
	}
	ticker := time.NewTicker(time.Duration(hours) * time.Hour)
	defer ticker.Stop()

	for {
		select {
		case <-stopCh:
			return
		case <-ticker.C:
			m.CheckAndRenewDueCertificates()
		}
	}
}

// UploadManualCertificate validates PEM cert/key pair, extracts X.509 metadata, and saves it on disk.
func (m *CertManager) UploadManualCertificate(name, certPEM, keyPEM string, autoRenew bool) (model.SSLCertificate, error) {
	pair, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		return model.SSLCertificate{}, fmt.Errorf("证书与私钥不匹配或 PEM 格式无效: %w", err)
	}
	if len(pair.Certificate) == 0 {
		return model.SSLCertificate{}, errors.New("未解析到有效的 X.509 证书")
	}

	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return model.SSLCertificate{}, fmt.Errorf("解析 X.509 证书失败: %w", err)
	}

	domains := leaf.DNSNames
	if len(domains) == 0 && leaf.Subject.CommonName != "" {
		domains = []string{leaf.Subject.CommonName}
	}
	if name == "" {
		if len(domains) > 0 {
			name = domains[0]
		} else {
			name = "cert-" + time.Now().Format("20060102150405")
		}
	}

	snap := m.cfg.Snapshot()
	_ = os.MkdirAll(snap.Nginx.CertsDir, 0755)
	stamp := fmt.Sprintf("%d", time.Now().UnixNano())
	certPath := filepath.Join(snap.Nginx.CertsDir, "cert_"+stamp+".pem")
	keyPath := filepath.Join(snap.Nginx.CertsDir, "cert_"+stamp+".key")

	if err := os.WriteFile(certPath, []byte(certPEM), 0644); err != nil {
		return model.SSLCertificate{}, err
	}
	if err := os.WriteFile(keyPath, []byte(keyPEM), 0600); err != nil {
		_ = os.Remove(certPath)
		return model.SSLCertificate{}, err
	}

	issuer := leaf.Issuer.CommonName
	if issuer == "" && len(leaf.Issuer.Organization) > 0 {
		issuer = leaf.Issuer.Organization[0]
	}
	if issuer == "" {
		issuer = "Custom / Manual"
	}

	certModel := model.SSLCertificate{
		Name:      name,
		Domains:   domains,
		Issuer:    issuer,
		Source:    "manual",
		AutoRenew: autoRenew,
		CertPath:  certPath,
		KeyPath:   keyPath,
		NotBefore: leaf.NotBefore,
		NotAfter:  leaf.NotAfter,
		DaysLeft:  int(leaf.NotAfter.Sub(time.Now()).Hours() / 24),
	}
	return m.meta.SaveCertificate(certModel)
}

// GenerateSelfSignedCertificate generates a 365-day ECDSA P-256 self-signed certificate for quick testing.
func (m *CertManager) GenerateSelfSignedCertificate(name string, domains []string) (model.SSLCertificate, error) {
	if len(domains) == 0 {
		return model.SSLCertificate{}, errors.New("请至少填写一个域名")
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return model.SSLCertificate{}, err
	}

	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	now := time.Now()
	tpl := x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   domains[0],
			Organization: []string{"BT-WAF Self-Signed"},
		},
		DNSNames:              domains,
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, &tpl, &tpl, &priv.PublicKey, priv)
	if err != nil {
		return model.SSLCertificate{}, err
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return model.SSLCertificate{}, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if name == "" {
		name = domains[0] + " (自签名测试)"
	}
	return m.UploadManualCertificate(name, string(certPEM), string(keyPEM), false)
}

// CheckAndRenewDueCertificates checks certificates flagged with AutoRenew=true and renews via ACME HTTP-01.
func (m *CertManager) CheckAndRenewDueCertificates() int {
	snap := m.cfg.Snapshot()
	if !snap.CertAutoRenew.Enabled {
		return 0
	}
	beforeDays := snap.CertAutoRenew.RenewBeforeDays
	if beforeDays <= 0 {
		beforeDays = 30
	}

	certs, err := m.meta.ListCertificates()
	if err != nil {
		return 0
	}

	renewed := 0
	for _, c := range certs {
		if !c.AutoRenew || len(c.Domains) == 0 {
			continue
		}
		if c.DaysLeft > beforeDays {
			continue
		}
		if _, err := m.IssueOrRenewACME(c.ID, c.Name, c.Domains); err == nil {
			renewed++
		}
	}

	if renewed > 0 && m.nginxMgr != nil {
		_, _ = m.nginxMgr.Reload()
	}
	return renewed
}

// IssueOrRenewACME requests or renews a certificate using ACME v2 HTTP-01 webroot challenge.
func (m *CertManager) IssueOrRenewACME(existingID int64, name string, domains []string) (model.SSLCertificate, error) {
	if len(domains) == 0 {
		return model.SSLCertificate{}, errors.New("域名列表不能为空")
	}
	snap := m.cfg.Snapshot()
	if snap.CertAutoRenew.Email == "" {
		return model.SSLCertificate{}, errors.New("请先在证书自动续签设置中填写 ACME 联系邮箱")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	accKey, err := m.loadOrCreateAccountKey()
	if err != nil {
		return model.SSLCertificate{}, err
	}

	dirURL := snap.CertAutoRenew.DirectoryURL
	if dirURL == "" {
		dirURL = acme.LetsEncryptURL
	}
	client := &acme.Client{
		Key:          accKey,
		DirectoryURL: dirURL,
	}

	acct := &acme.Account{Contact: []string{"mailto:" + snap.CertAutoRenew.Email}}
	if _, err := client.Register(ctx, acct, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		// Ignore already-registered error
		var ae *acme.Error
		if !errors.As(err, &ae) || ae.StatusCode != 409 {
			m.recordCertError(existingID, err)
			return model.SSLCertificate{}, fmt.Errorf("ACME 账户注册失败: %w", err)
		}
	}

	order, err := client.AuthorizeOrder(ctx, acme.DomainIDs(domains...))
	if err != nil {
		m.recordCertError(existingID, err)
		return model.SSLCertificate{}, fmt.Errorf("创建 ACME 订单失败: %w", err)
	}

	challengeDir := filepath.Join(snap.CertAutoRenew.WebrootPath, ".well-known", "acme-challenge")
	if err := os.MkdirAll(challengeDir, 0755); err != nil {
		return model.SSLCertificate{}, err
	}

	var writtenFiles []string
	defer func() {
		for _, f := range writtenFiles {
			_ = os.Remove(f)
		}
	}()

	for _, authURL := range order.AuthzURLs {
		authz, err := client.GetAuthorization(ctx, authURL)
		if err != nil {
			m.recordCertError(existingID, err)
			return model.SSLCertificate{}, err
		}
		if authz.Status == acme.StatusValid {
			continue
		}
		var chal *acme.Challenge
		for _, c := range authz.Challenges {
			if c.Type == "http-01" {
				chal = c
				break
			}
		}
		if chal == nil {
			err := fmt.Errorf("域名 %s 未提供 HTTP-01 验证方式", authz.Identifier.Value)
			m.recordCertError(existingID, err)
			return model.SSLCertificate{}, err
		}

		respBody, err := client.HTTP01ChallengeResponse(chal.Token)
		if err != nil {
			return model.SSLCertificate{}, err
		}
		tokenFile := filepath.Join(challengeDir, filepath.Base(chal.Token))
		if err := os.WriteFile(tokenFile, []byte(respBody), 0644); err != nil {
			return model.SSLCertificate{}, err
		}
		writtenFiles = append(writtenFiles, tokenFile)

		if _, err := client.Accept(ctx, chal); err != nil {
			m.recordCertError(existingID, err)
			return model.SSLCertificate{}, err
		}
		if _, err := client.WaitAuthorization(ctx, authz.URI); err != nil {
			m.recordCertError(existingID, err)
			return model.SSLCertificate{}, fmt.Errorf("ACME HTTP-01 域名验证失败: %w", err)
		}
	}

	order, err = client.WaitOrder(ctx, order.URI)
	if err != nil {
		m.recordCertError(existingID, err)
		return model.SSLCertificate{}, err
	}

	certKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return model.SSLCertificate{}, err
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: domains[0]},
		DNSNames: domains,
	}, certKey)
	if err != nil {
		return model.SSLCertificate{}, err
	}

	derChain, _, err := client.CreateOrderCert(ctx, order.FinalizeURL, csrDER, true)
	if err != nil {
		m.recordCertError(existingID, err)
		return model.SSLCertificate{}, err
	}

	var certBuf []byte
	for _, der := range derChain {
		certBuf = append(certBuf, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	keyDER, _ := x509.MarshalECPrivateKey(certKey)
	keyBuf := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	leaf, err := x509.ParseCertificate(derChain[0])
	if err != nil {
		return model.SSLCertificate{}, err
	}

	var certModel model.SSLCertificate
	if existingID > 0 {
		certModel, _ = m.meta.GetCertificate(existingID)
	}
	if certModel.CertPath == "" {
		stamp := fmt.Sprintf("%d", time.Now().UnixNano())
		certModel.CertPath = filepath.Join(snap.Nginx.CertsDir, "acme_"+stamp+".pem")
		certModel.KeyPath = filepath.Join(snap.Nginx.CertsDir, "acme_"+stamp+".key")
	}

	if err := os.WriteFile(certModel.CertPath, certBuf, 0644); err != nil {
		return model.SSLCertificate{}, err
	}
	if err := os.WriteFile(certModel.KeyPath, keyBuf, 0600); err != nil {
		return model.SSLCertificate{}, err
	}

	if name == "" {
		name = domains[0]
	}
	certModel.Name = name
	certModel.Domains = domains
	certModel.Issuer = leaf.Issuer.CommonName
	certModel.Source = "acme"
	certModel.AutoRenew = true
	certModel.NotBefore = leaf.NotBefore
	certModel.NotAfter = leaf.NotAfter
	certModel.DaysLeft = int(leaf.NotAfter.Sub(time.Now()).Hours() / 24)
	certModel.LastRenewAt = time.Now().Format("2006-01-02 15:04:05")
	certModel.LastError = ""

	return m.meta.SaveCertificate(certModel)
}

func (m *CertManager) recordCertError(id int64, err error) {
	if id <= 0 || err == nil {
		return
	}
	if c, getErr := m.meta.GetCertificate(id); getErr == nil {
		c.LastError = err.Error()
		_, _ = m.meta.SaveCertificate(c)
	}
}

func (m *CertManager) loadOrCreateAccountKey() (*ecdsa.PrivateKey, error) {
	snap := m.cfg.Snapshot()
	keyFile := filepath.Join(snap.DataDir, "acme_account.key")
	if raw, err := os.ReadFile(keyFile); err == nil {
		if blk, _ := pem.Decode(raw); blk != nil {
			if k, err := x509.ParseECPrivateKey(blk.Bytes); err == nil {
				return k, nil
			}
		}
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	_ = os.WriteFile(keyFile, pemBytes, 0600)
	return priv, nil
}
