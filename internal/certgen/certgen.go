// Package certgen creates a private CA and a server certificate for slapd.
package certgen

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"time"
)

// Paths are the files Generate writes.
type Paths struct {
	CACert     string
	CAKey      string
	ServerCert string
	ServerKey  string
}

// Options configures Generate.
type Options struct {
	Dir        string
	Org        string
	CommonName string
	DNSNames   []string
	IPs        []net.IP
	OwnerUser  string
	OwnerGroup string
	Days       int
}

// Generate writes a CA and a server certificate. When all four files already
// exist nothing is touched and created is false, so re-running an
// initialisation does not invalidate the certificates clients already trust.
func Generate(opts Options) (paths Paths, created bool, err error) {
	dir := opts.Dir
	if dir == "" {
		dir = "/etc/openldap/certs"
	}
	days := opts.Days
	if days <= 0 {
		days = 3650
	}

	paths = Paths{
		CACert:     filepath.Join(dir, "ca.crt"),
		CAKey:      filepath.Join(dir, "ca.key"),
		ServerCert: filepath.Join(dir, "server.crt"),
		ServerKey:  filepath.Join(dir, "server.key"),
	}

	caCertExists := exists(paths.CACert)
	caKeyExists := exists(paths.CAKey)
	if caCertExists != caKeyExists {
		return paths, false, fmt.Errorf("%s and %s must exist together; remove both to regenerate the CA", paths.CACert, paths.CAKey)
	}
	serverCertExists := exists(paths.ServerCert)
	serverKeyExists := exists(paths.ServerKey)

	if caCertExists && serverCertExists && serverKeyExists {
		caCert, _, err := loadCA(paths)
		if err != nil {
			return paths, false, err
		}
		if err := verifyServer(paths, caCert); err != nil {
			return paths, false, err
		}
		if err := applyPermissions(paths, opts); err != nil {
			return paths, false, err
		}
		return paths, false, nil
	}

	if err := os.MkdirAll(dir, 0o755); err != nil {
		return paths, false, fmt.Errorf("create %s: %w", dir, err)
	}

	var caCert *x509.Certificate
	var caKey *rsa.PrivateKey
	if caCertExists {
		if caCert, caKey, err = loadCA(paths); err != nil {
			return paths, false, err
		}
	} else {
		if caKey, err = rsa.GenerateKey(rand.Reader, 4096); err != nil {
			return paths, false, fmt.Errorf("generate CA key: %w", err)
		}
		caTemplate := &x509.Certificate{
			SerialNumber:          serial(),
			Subject:               pkix.Name{CommonName: opts.Org + "-LDAP-CA", Organization: []string{opts.Org}},
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().AddDate(0, 0, days),
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
		}
		caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
		if err != nil {
			return paths, false, fmt.Errorf("sign CA certificate: %w", err)
		}
		if caCert, err = x509.ParseCertificate(caDER); err != nil {
			return paths, false, fmt.Errorf("parse generated CA: %w", err)
		}
		if err := writePEM(paths.CACert, caDER, nil, 0o444); err != nil {
			return paths, false, err
		}
		if err := writePEM(paths.CAKey, nil, caKey, 0o400); err != nil {
			return paths, false, err
		}
	}

	serverKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return paths, false, fmt.Errorf("generate server key: %w", err)
	}
	commonName := opts.CommonName
	if commonName == "" && len(opts.DNSNames) > 0 {
		commonName = opts.DNSNames[0]
	}
	serverTemplate := &x509.Certificate{
		SerialNumber: serial(),
		Subject:      pkix.Name{CommonName: commonName, Organization: []string{opts.Org}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(0, 0, days),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     opts.DNSNames,
		IPAddresses:  opts.IPs,
	}
	serverDER, err := x509.CreateCertificate(rand.Reader, serverTemplate, caCert, &serverKey.PublicKey, caKey)
	if err != nil {
		return paths, false, fmt.Errorf("sign server certificate: %w", err)
	}

	if err := writePEM(paths.ServerCert, serverDER, nil, 0o444); err != nil {
		return paths, false, err
	}
	if err := writePEM(paths.ServerKey, nil, serverKey, 0o400); err != nil {
		return paths, false, err
	}
	if err := applyPermissions(paths, opts); err != nil {
		return paths, false, err
	}
	return paths, true, nil
}

func loadCA(paths Paths) (*x509.Certificate, *rsa.PrivateKey, error) {
	if err := regularFile(paths.CACert); err != nil {
		return nil, nil, err
	}
	if err := regularFile(paths.CAKey); err != nil {
		return nil, nil, err
	}
	certPEM, err := os.ReadFile(paths.CACert)
	if err != nil {
		return nil, nil, fmt.Errorf("read CA certificate: %w", err)
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return nil, nil, fmt.Errorf("%s contains no PEM certificate", paths.CACert)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("parse CA certificate: %w", err)
	}
	if !cert.IsCA {
		return nil, nil, fmt.Errorf("%s is not a CA certificate", paths.CACert)
	}

	keyPEM, err := os.ReadFile(paths.CAKey)
	if err != nil {
		return nil, nil, fmt.Errorf("read CA key: %w", err)
	}
	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return nil, nil, fmt.Errorf("%s contains no PEM key", paths.CAKey)
	}
	key, err := x509.ParsePKCS1PrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("parse CA key: %w", err)
	}
	pub, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok || pub.N.Cmp(key.N) != 0 {
		return nil, nil, fmt.Errorf("%s does not match %s", paths.CAKey, paths.CACert)
	}
	return cert, key, nil
}

func verifyServer(paths Paths, ca *x509.Certificate) error {
	if err := regularFile(paths.ServerCert); err != nil {
		return err
	}
	if err := regularFile(paths.ServerKey); err != nil {
		return err
	}
	if _, err := tls.LoadX509KeyPair(paths.ServerCert, paths.ServerKey); err != nil {
		return fmt.Errorf("server certificate/key pair is invalid: %w", err)
	}
	certPEM, err := os.ReadFile(paths.ServerCert)
	if err != nil {
		return err
	}
	block, _ := pem.Decode(certPEM)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return fmt.Errorf("parse server certificate: %w", err)
	}
	if err := cert.CheckSignatureFrom(ca); err != nil {
		return fmt.Errorf("server certificate was not signed by %s: %w", paths.CACert, err)
	}
	return nil
}

// applyPermissions always enforces the intended mode and owner, including on
// files that already existed. The CA key never belongs to the slapd user.
func applyPermissions(paths Paths, opts Options) error {
	modes := map[string]os.FileMode{
		paths.CACert:     0o444,
		paths.CAKey:      0o400,
		paths.ServerCert: 0o444,
		paths.ServerKey:  0o400,
	}
	for path, mode := range modes {
		if err := regularFile(path); err != nil {
			return err
		}
		if err := os.Chmod(path, mode); err != nil {
			return fmt.Errorf("chmod %s: %w", path, err)
		}
	}
	if os.Geteuid() == 0 {
		if err := os.Chown(paths.CACert, 0, 0); err != nil {
			return fmt.Errorf("chown %s: %w", paths.CACert, err)
		}
		if err := os.Chown(paths.CAKey, 0, 0); err != nil {
			return fmt.Errorf("chown %s: %w", paths.CAKey, err)
		}
	}
	for _, path := range []string{paths.ServerCert, paths.ServerKey} {
		if err := chown(path, opts.OwnerUser, opts.OwnerGroup); err != nil {
			return err
		}
	}
	return nil
}

func regularFile(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("refusing %s: not a regular file", path)
	}
	return nil
}

func writePEM(path string, certDER []byte, key *rsa.PrivateKey, mode os.FileMode) error {
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return fmt.Errorf("refusing to write %s: not a regular file", path)
		}
		// The previous certificate is 0444, so it has to go before a
		// non-root run can write the replacement.
		if err := os.Remove(path); err != nil {
			return fmt.Errorf("replace %s: %w", path, err)
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	var block *pem.Block
	if key != nil {
		block = &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}
	} else {
		block = &pem.Block{Type: "CERTIFICATE", Bytes: certDER}
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(block), mode); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	// WriteFile honours the umask, force the mode we asked for.
	return os.Chmod(path, mode)
}

func chown(path, userName, groupName string) error {
	if userName == "" && groupName == "" {
		return nil
	}
	uid, gid := -1, -1
	if userName != "" {
		u, err := user.Lookup(userName)
		if err != nil {
			return nil // the account is optional, keep the files root-owned
		}
		if uid, err = strconv.Atoi(u.Uid); err != nil {
			return fmt.Errorf("parse uid of %s: %w", userName, err)
		}
	}
	if groupName != "" {
		g, err := user.LookupGroup(groupName)
		if err != nil {
			return nil
		}
		if gid, err = strconv.Atoi(g.Gid); err != nil {
			return fmt.Errorf("parse gid of %s: %w", groupName, err)
		}
	}
	if err := os.Chown(path, uid, gid); err != nil {
		return fmt.Errorf("chown %s: %w", path, err)
	}
	return nil
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// serial returns a random 128 bit certificate serial number.
func serial() *big.Int {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return big.NewInt(time.Now().UnixNano())
	}
	return n
}
