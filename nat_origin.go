package main

import (
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const originAuthHeader = "X-Dun-Origin-Auth"

type natOrigin struct {
	gateway netip.Addr
	token   string
	cert    tls.Certificate
}

func loadNATOrigin() (*natOrigin, error) {
	gateway, token := os.Getenv("DUN_NAT_GATEWAY"), os.Getenv("DUN_ORIGIN_TOKEN")
	certFile, keyFile := os.Getenv("DUN_ORIGIN_TLS_CERT"), os.Getenv("DUN_ORIGIN_TLS_KEY")
	if gateway == "" && token == "" && certFile == "" && keyFile == "" {
		return nil, nil
	}

	ip, err := netip.ParseAddr(gateway)
	if err != nil || ip.Zone() != "" || ip.Unmap().IsUnspecified() || ip.Unmap().IsMulticast() {
		return nil, errors.New("DUN_NAT_GATEWAY 必须是单个有效 IP 地址")
	}
	if len(token) != 64 || strings.ContainsFunc(token, func(c rune) bool {
		return !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f')
	}) {
		return nil, errors.New("DUN_ORIGIN_TOKEN 必须是 64 位小写十六进制字符")
	}
	if !filepath.IsAbs(certFile) || !filepath.IsAbs(keyFile) {
		return nil, errors.New("DUN_ORIGIN_TLS_CERT 和 DUN_ORIGIN_TLS_KEY 必须是绝对路径")
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, errors.New("无法加载 WS 回源 TLS 证书与私钥，检查文件权限和 PEM 格式")
	}
	return &natOrigin{gateway: ip.Unmap(), token: token, cert: cert}, nil
}

func (nat *natOrigin) allows(r *http.Request, peer, host string) bool {
	if nat == nil || r.TLS == nil || host == "" {
		return false
	}
	ip, err := netip.ParseAddr(peer)
	if err != nil || ip.Unmap() != nat.gateway {
		return false
	}
	authority := r.Host
	if name, port, err := net.SplitHostPort(authority); err == nil {
		if number, err := strconv.ParseUint(port, 10, 16); err != nil || number == 0 {
			return false
		}
		authority = name
	}
	if !strings.EqualFold(authority, host) {
		return false
	}
	values := r.Header.Values(originAuthHeader)
	return len(values) == 1 && subtle.ConstantTimeCompare([]byte(values[0]), []byte(nat.token)) == 1
}
