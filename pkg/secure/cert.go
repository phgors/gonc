package secure

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"reflect"
	"strings"
	"time"
)

// ReadPSKFile 读取 "@文件" 形态的 PSK（取文件首个非空行）；入参不带 @
// 前缀时视为字面口令原样返回。
func ReadPSKFile(filepath string) (string, error) {
	// 检查是否以@开头
	if !strings.HasPrefix(filepath, "@") {
		return filepath, nil // 如果不是文件路径，直接返回原内容
	}

	// 提取实际文件路径（去掉@符号）
	filename := strings.TrimPrefix(filepath, "@")

	// 打开文件
	file, err := os.Open(filename)
	if err != nil {
		return "", err
	}
	defer file.Close()

	// 读取第一行
	scanner := bufio.NewScanner(file)
	if scanner.Scan() {
		// 去除首尾空白字符和换行符
		line := strings.TrimSpace(scanner.Text())
		return line, nil
	}

	// 处理文件为空的情况
	if err := scanner.Err(); err != nil {
		return "", err
	}
	return "", nil // 空文件返回空字符串
}

// DeriveECDSAPrivateKey 从预共享密钥（PSK）派生出一个 ECDSA 私钥（secp256r1）
func DeriveECDSAPrivateKey(psk string) (*ecdsa.PrivateKey, error) {
	curve := elliptic.P256()

	// 用 HMAC 生成一个与曲线阶相适配的整数
	h := hmac.New(sha256.New, []byte(psk))
	h.Write([]byte("ecdsa-psk-derive"))
	digest := h.Sum(nil)

	// 将 digest 作为 big.Int 并做 mod 运算以适配曲线阶
	d := new(big.Int).SetBytes(digest)
	n := curve.Params().N
	d.Mod(d, n)

	// 构造私钥
	priv := new(ecdsa.PrivateKey)
	priv.PublicKey.Curve = curve
	priv.D = d
	priv.PublicKey.X, priv.PublicKey.Y = curve.ScalarBaseMult(d.Bytes())

	return priv, nil
}

// DeriveRSAPrivateKey 从预共享密钥（PSK）确定性派生 RSA 2048 私钥：
// HMAC-SHA256 以不同标签为两个素数生成候选种子，候选固定最高两比特
// 保证模数恰为 2048 位，自候选起线性搜索素数并与 e=65537 互素
// （与 DeriveECDSAPrivateKey 同构的确定性派生）。
func DeriveRSAPrivateKey(psk string) (*rsa.PrivateKey, error) {
	p, err := deriveRSAPrime(psk, "rsa-psk-derive-p")
	if err != nil {
		return nil, err
	}
	q, err := deriveRSAPrime(psk, "rsa-psk-derive-q")
	if err != nil {
		return nil, err
	}
	priv := &rsa.PrivateKey{
		PublicKey: rsa.PublicKey{N: new(big.Int).Mul(p, q), E: 65537},
		Primes:    []*big.Int{p, q},
	}
	// D = e^-1 mod λ(N)，λ = lcm(p-1, q-1)；素数搜索已保证 e 与 p-1/q-1 互素
	e := big.NewInt(65537)
	p1 := new(big.Int).Sub(p, big.NewInt(1))
	q1 := new(big.Int).Sub(q, big.NewInt(1))
	lambda := new(big.Int).Mul(p1, q1)
	lambda.Div(lambda, new(big.Int).GCD(nil, nil, p1, q1))
	priv.D = new(big.Int).ModInverse(e, lambda)
	if priv.D == nil {
		return nil, errors.New("derived RSA primes not invertible with e=65537")
	}
	if err := priv.Validate(); err != nil {
		return nil, fmt.Errorf("derived RSA key invalid: %w", err)
	}
	priv.Precompute()
	return priv, nil
}

// deriveRSAPrime 从 PSK 派生一个 1024 位素数：HMAC-SHA256 计数器模式
// 流生成满宽候选（保证 p、q 中段差异充分，满足 |p-q| 下限），置最高
// 两比特（保证 N=p*q 为 2048 位）与最低比特（奇数），逐 +2 搜索直到
// 通过素性检测且与公钥指数互素。
func deriveRSAPrime(psk, label string) (*big.Int, error) {
	buf := make([]byte, 0, 128)
	for counter := uint32(0); len(buf) < 128; counter++ {
		h := hmac.New(sha256.New, []byte(psk))
		h.Write([]byte(label))
		h.Write([]byte{byte(counter >> 24), byte(counter >> 16), byte(counter >> 8), byte(counter)})
		buf = append(buf, h.Sum(nil)...)
	}
	candidate := new(big.Int).SetBytes(buf)
	candidate.SetBit(candidate, 1023, 1)
	candidate.SetBit(candidate, 1022, 1)
	candidate.SetBit(candidate, 0, 1)

	e := big.NewInt(65537)
	gcd := new(big.Int)
	pMinus1 := new(big.Int)
	for {
		if candidate.ProbablyPrime(20) {
			pMinus1.Sub(candidate, big.NewInt(1))
			if gcd.GCD(nil, nil, e, pMinus1).Int64() == 1 {
				return candidate, nil
			}
		}
		candidate.Add(candidate, big.NewInt(2))
	}
}

// VerifyPeerCertificateByPSK 构造 TLS/DTLS 的对端证书校验函数：用 PSK
// 派生出期望的 ECDSA 公钥，与对端证书公钥比对——一致即证明对端持有
// 同一 PSK（防中间人）。
func VerifyPeerCertificateByPSK(psk string) func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
	return VerifyPeerCertificateByPSKWithAlgorithm(psk, "")
}

// VerifyPeerCertificateByPSKWithAlgorithm 是 VerifyPeerCertificateByPSK 的
// 算法可选版：algorithm 为空或 "ECDSA" 走 v3 默认的 ECDSA 派生比对，
// "RSA" 走 RSA 2048 派生比对（配合 DeriveRSAPrivateKey 生成的证书）。
func VerifyPeerCertificateByPSKWithAlgorithm(psk, algorithm string) func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
	return func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return errors.New("no server certificate provided")
		}

		// 解析服务端证书
		serverCert, err := x509.ParseCertificate(rawCerts[0])
		if err != nil {
			return err
		}

		switch algorithm {
		case "", "ECDSA":
			// 根据 PSK 派生 ECDSA 私钥
			priv, err := DeriveECDSAPrivateKey(psk)
			if err != nil {
				return err
			}

			expectedPub := &priv.PublicKey

			// 对比公钥是否一致（即服务端是基于这个 PSK 派生出来的）
			if !reflect.DeepEqual(serverCert.PublicKey, expectedPub) {
				return errors.New("PSK identity mismatch: invalid server certificate or possible MITM")
			}
		case "RSA":
			priv, err := DeriveRSAPrivateKey(psk)
			if err != nil {
				return err
			}
			serverPub, ok := serverCert.PublicKey.(*rsa.PublicKey)
			if !ok {
				return errors.New("PSK identity mismatch: peer certificate is not RSA")
			}
			if serverPub.N.Cmp(priv.N) != 0 || serverPub.E != priv.E {
				return errors.New("PSK identity mismatch: invalid server certificate or possible MITM")
			}
		default:
			return fmt.Errorf("unsupported PSK derive algorithm: %s", algorithm)
		}

		return nil
	}
}

// GenerateRSACACertificate 生成自签名 RSA CA 证书，返回证书与私钥的 PEM。
func GenerateRSACACertificate(CN string) ([]byte, []byte, error) {
	// 生成 RSA 密钥对
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, err
	}
	// 生成随机序列号
	serialNumberLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serialNumber, err := rand.Int(rand.Reader, serialNumberLimit)
	if err != nil {
		return nil, nil, err
	}

	// 准备自签名证书模板
	template := x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName: CN,
		},
		NotBefore:             time.Now().AddDate(-1, 0, 0),
		NotAfter:              time.Now().AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	// 生成自签名 CA 证书
	derBytes, err := x509.CreateCertificate(rand.Reader, &template, &template, &privateKey.PublicKey, privateKey)
	if err != nil {
		return nil, nil, err
	}

	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	key := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(privateKey)})

	return cert, key, nil
}

// GenerateRSACertificate 以临时 RSA CA 自签一张服务端证书（leaf 复用
// CA 私钥），返回可直接用于 TLS 的证书对。
func GenerateRSACertificate(sni string) (*tls.Certificate, error) {
	ca_data, cakey_data, err := GenerateRSACACertificate("Root CA")
	if err != nil {
		return nil, err
	}
	caCertBlock, _ := pem.Decode(ca_data)
	caKeyBlock, _ := pem.Decode(cakey_data)
	caCert, err := x509.ParseCertificate(caCertBlock.Bytes)
	if err != nil {
		return nil, err
	}
	caKey, err := x509.ParsePKCS1PrivateKey(caKeyBlock.Bytes)
	if err != nil {
		return nil, err
	}

	// // 生成 RSA 密钥对
	// privateKey, err := rsa.GenerateKey(rand.Reader, 1024)
	// if err != nil {
	// 	return nil, err
	// }
	// 直接使用 CA 证书的私钥，而不生成新的私钥
	privateKey := caKey

	// 生成随机序列号
	serialNumberLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serialNumber, err := rand.Int(rand.Reader, serialNumberLimit)
	if err != nil {
		return nil, err
	}

	// 创建证书
	template := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName: sni,
		},
		NotBefore:   time.Now().AddDate(-1, 0, 0),
		NotAfter:    time.Now().AddDate(1, 0, 0),
		KeyUsage:    x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:    []string{sni},
	}

	certBytes, err := x509.CreateCertificate(rand.Reader, template, caCert, &privateKey.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	certPEM := new(bytes.Buffer)
	pem.Encode(certPEM, &pem.Block{
		Type:  "CERTIFICATE",
		Bytes: certBytes,
	})

	certPrivKeyPEM := new(bytes.Buffer)
	pem.Encode(certPrivKeyPEM, &pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(privateKey),
	})

	// 将证书和私钥组合为 tls.Certificate
	certificate, err := tls.X509KeyPair(certPEM.Bytes(), certPrivKeyPEM.Bytes())
	if err != nil {
		return nil, err
	}

	return &certificate, nil
}

// GenerateECDSACACertificate 生成自签名 ECDSA CA 证书；psk 非空时私钥
// 从 PSK 派生（配合 PSK 互验），否则随机生成。
func GenerateECDSACACertificate(CN, psk string) ([]byte, []byte, error) {
	var privateKey *ecdsa.PrivateKey
	var err error
	// 生成 ECDSA 密钥对
	if psk != "" {
		privateKey, err = DeriveECDSAPrivateKey(psk)
	} else {
		privateKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	if err != nil {
		return nil, nil, err
	}
	// 生成序列号
	serialNumberLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serialNumber, err := rand.Int(rand.Reader, serialNumberLimit)
	if err != nil {
		return nil, nil, err
	}

	// 证书模板
	template := x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName: CN,
		},
		NotBefore:             time.Now().AddDate(-1, 0, 0),
		NotAfter:              time.Now().AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	// 自签发
	derBytes, err := x509.CreateCertificate(rand.Reader, &template, &template, &privateKey.PublicKey, privateKey)
	if err != nil {
		return nil, nil, err
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	privKeyBytes, err := x509.MarshalECPrivateKey(privateKey)
	if err != nil {
		return nil, nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: privKeyBytes})

	return certPEM, keyPEM, nil
}

// GenerateECDSACertificate 以 ECDSA CA（psk 可派生）自签一张服务端证书，
// leaf 复用 CA 私钥，返回可直接用于 TLS 的证书对。
func GenerateECDSACertificate(sni, psk string) (*tls.Certificate, error) {
	caData, caKeyData, err := GenerateECDSACACertificate("Root CA", psk)
	if err != nil {
		return nil, err
	}

	caCertBlock, _ := pem.Decode(caData)
	caKeyBlock, _ := pem.Decode(caKeyData)

	caCert, err := x509.ParseCertificate(caCertBlock.Bytes)
	if err != nil {
		return nil, err
	}

	caKey, err := x509.ParseECPrivateKey(caKeyBlock.Bytes)
	if err != nil {
		return nil, err
	}

	// 使用 CA 密钥作为 leaf cert 的密钥（如果你想单独生成新的，可以改这里）
	privateKey := caKey

	serialNumberLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serialNumber, err := rand.Int(rand.Reader, serialNumberLimit)
	if err != nil {
		return nil, err
	}

	leafTemplate := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName: sni,
		},
		NotBefore:   time.Now().AddDate(-1, 0, 0),
		NotAfter:    time.Now().AddDate(1, 0, 0),
		KeyUsage:    x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:    []string{sni},
	}

	certDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, caCert, &privateKey.PublicKey, caKey)
	if err != nil {
		return nil, err
	}

	certPEM := new(bytes.Buffer)
	pem.Encode(certPEM, &pem.Block{Type: "CERTIFICATE", Bytes: certDER})

	keyPEM := new(bytes.Buffer)
	privKeyBytes, err := x509.MarshalECPrivateKey(privateKey)
	if err != nil {
		return nil, err
	}
	pem.Encode(keyPEM, &pem.Block{Type: "EC PRIVATE KEY", Bytes: privKeyBytes})

	certificate, err := tls.X509KeyPair(certPEM.Bytes(), keyPEM.Bytes())
	if err != nil {
		return nil, err
	}

	return &certificate, nil
}

// GenerateRSAPSKCertificate 以 PSK 派生的 RSA 2048 密钥自签 CA 与服务端
// 证书（leaf 复用 CA 私钥），返回可直接用于 TLS 的证书对；psk 为空时
// 退化为随机密钥。与 GenerateECDSACertificate(sni, psk) 同构。
func GenerateRSAPSKCertificate(sni, psk string) (*tls.Certificate, error) {
	var privateKey *rsa.PrivateKey
	var err error
	if psk != "" {
		privateKey, err = DeriveRSAPrivateKey(psk)
	} else {
		privateKey, err = rsa.GenerateKey(rand.Reader, 2048)
	}
	if err != nil {
		return nil, err
	}

	// 自签 CA（与 leaf 复用同一密钥，镜像 GenerateECDSACertificate 结构）
	serialNumberLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	caSerial, err := rand.Int(rand.Reader, serialNumberLimit)
	if err != nil {
		return nil, err
	}
	caTemplate := x509.Certificate{
		SerialNumber:          caSerial,
		Subject:               pkix.Name{CommonName: "Root CA"},
		NotBefore:             time.Now().AddDate(-1, 0, 0),
		NotAfter:              time.Now().AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, &caTemplate, &caTemplate, &privateKey.PublicKey, privateKey)
	if err != nil {
		return nil, err
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return nil, err
	}

	leafSerial, err := rand.Int(rand.Reader, serialNumberLimit)
	if err != nil {
		return nil, err
	}
	leafTemplate := x509.Certificate{
		SerialNumber: leafSerial,
		Subject:      pkix.Name{CommonName: sni},
		NotBefore:    time.Now().AddDate(-1, 0, 0),
		NotAfter:     time.Now().AddDate(1, 0, 0),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{sni},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, &leafTemplate, caCert, &privateKey.PublicKey, privateKey)
	if err != nil {
		return nil, err
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(privateKey)})
	certificate, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	return &certificate, nil
}

// LoadCertificate 从 PEM 文件加载证书与私钥组成 tls.Certificate。
func LoadCertificate(certPath, keyPath string) (*tls.Certificate, error) {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, err
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, err
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	return &cert, nil
}
