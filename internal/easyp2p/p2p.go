package easyp2p

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	mathrand "math/rand"
	"net"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/threatexpert/gonc/v3/internal/netx"
	"github.com/threatexpert/gonc/v3/internal/secure"
	"github.com/threatexpert/gonc/v3/internal/termout"
)

// DefaultPunchingShortTTL 是 UDP 打洞短 TTL 探测包的默认跳数上限
// （每会话设置可覆盖，见 settings.go）。
const DefaultPunchingShortTTL = 5

// TopicDesc_Signal 信令客户端 ID 的用途标记（原包级 var，随去全局化转为常量；
// 服务器列表与穿透探测旋钮见 settings.go 的每会话设置）。
const TopicDesc_Signal = "SG"

const (
	// CapMultiExitUDPPunch 能力标识，支持并行UDP打洞
	CapMultiExitUDPPunch = "multi-exit-udp-punch"
)

// P2PSessionContext 描述一次打洞会话的全局上下文（所有候选共享）。
type P2PSessionContext struct {
	SharedKey             [32]byte         // ECDHE 派生的会话共享密钥
	Signal                SignalingSession // 本次会话复用的信令会话
	LocalBindIP           string           // 本地绑定 IP（可空）
	LocalPublicIPv4Count  int              // 本端公网IPv4出口数量，用于调整打洞策略
	LocalPublicIPv6Count  int              // 本端公网 IPv6 出口数量
	RemotePublicIPv4Count int              // 对端公网 IPv4 出口数量
	RemotePublicIPv6Count int              // 对端公网 IPv6 出口数量
	RelayAvailable        bool             // 两侧任一存在可用中继出口
	LocalCaps             []string         // 本端能力列表
	RemoteCaps            []string         // 对端能力列表（版本协商）
}

// P2PAddressInfo 是一条可尝试的打洞候选：同一网络协议下本端与对端
// 地址的两两配对（经地址交换后派生）。
type P2PAddressInfo struct {
	Network                  string   // 网络协议（tcp/tcp4/tcp6/udp/udp4/udp6）
	LocalLAN                 string   // 本端局域网地址
	LocalNAT                 string   // 本端 NAT 公网映射地址
	LocalNATType             string   // 本端 NAT 类型（easy/hard/symm/relay）
	RemoteLAN                string   // 对端局域网地址
	RemoteNAT                string   // 对端 NAT 公网映射地址
	RemoteNATType            string   // 对端 NAT 类型
	LANProbeOnly             bool     // 仅 LAN 直连探测候选（公网打洞被策略排除）
	RemoteUDP4NATAlternative []string // 对端的其他UDP4 NAT地址（多出口IP并行打洞用）
}

// securePayload 是信令信道的 AES-GCM 加密封包（nonce 与密文均 base64）。
type securePayload struct {
	Nonce string `json:"nonce"`
	Data  string `json:"data"`
}

// UnRetryableError 包装"不应再重试"的失败：规划器见到它即放弃该候选。
type UnRetryableError struct {
	Err error
}

func (e UnRetryableError) Error() string {
	return e.Err.Error()
}

func (e UnRetryableError) Unwrap() error {
	return e.Err
}

// WrapUnRetryable 把错误标记为不可重试（nil 安全）。
func WrapUnRetryable(err error) error {
	if err == nil {
		return nil
	}
	return UnRetryableError{Err: err}
}

// IsUnRetryable 判断错误链中是否含不可重试标记。
func IsUnRetryable(err error) bool {
	var target UnRetryableError
	return err != nil && errors.As(err, &target)
}

// p2pLogger 构造统一 [P2P] 前缀的日志器（nil writer 归一为 io.Discard）。
func p2pLogger(logWriter io.Writer) *log.Logger {
	if logWriter == nil {
		logWriter = io.Discard
	}
	return termout.NewLog(logWriter, "[P2P] ", log.LstdFlags|log.Lmsgprefix)
}

// p2pLogf 以 [P2P] 前缀打一行日志。
func p2pLogf(logWriter io.Writer, format string, args ...any) {
	p2pLogger(logWriter).Printf(format, args...)
}

// encryptAES 以 AES-GCM 加密并封包为 base64 的 securePayload
// （信令信道全部载荷的统一加密封套）。
func encryptAES(key, plaintext []byte) (*securePayload, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}

	ciphertext := gcm.Seal(nil, nonce, plaintext, nil)
	return &securePayload{
		Nonce: base64.StdEncoding.EncodeToString(nonce),
		Data:  base64.StdEncoding.EncodeToString(ciphertext),
	}, nil
}

// decryptAES 解开 encryptAES 的封包（先 base64 再 GCM 认证解密）。
func decryptAES(key []byte, payload *securePayload) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonce, err := base64.StdEncoding.DecodeString(payload.Nonce)
	if err != nil {
		return nil, err
	}
	ciphertext, err := base64.StdEncoding.DecodeString(payload.Data)
	if err != nil {
		return nil, err
	}

	return gcm.Open(nil, nonce, ciphertext, nil)
}

// CalculateMD5 计算输入的 MD5 十六进制摘要（仅作非安全用途指纹，
// 如 topic 与候选排序的确定性 tiebreaker）。
func CalculateMD5(input string) string {
	// 计算 MD5 哈希
	hash := md5.Sum([]byte(input))
	// 转换为十六进制字符串
	return hex.EncodeToString(hash[:])
}

// deriveKeyForTopic 从 salt+uid 派生 topic 后缀（16 位 hex，非密钥用途）。
func deriveKeyForTopic(salt, uid string) string {
	h := sha256.New()
	h.Write([]byte(salt))
	h.Write([]byte(CalculateMD5(uid)))
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// deriveKeyForPayload 派生打洞载荷指纹：ascii 输出 8 位 hex，否则输出
// 原始 8 字节——UDP/TCP 打洞包内容的识别依据，非加密用途。
func deriveKeyForPayload(uid string, ascii bool) string {
	h := sha256.New()
	h.Write([]byte("gonc-p2p-payload"))
	h.Write([]byte(CalculateMD5(uid)))
	if ascii {
		return hex.EncodeToString(h.Sum(nil))[:8]
	} else {
		return string(h.Sum(nil)[:8])
	}
}

// deriveKey 以固定域分隔符组合 salt+uid 派生 32 字节 AES 密钥
// （信令信道对称加密的密钥材料）。
func deriveKey(salt, uid string) [32]byte {
	salt0 := "nc-p2p-tool"
	h := sha256.New()
	h.Write([]byte(salt0))
	h.Write([]byte(salt))
	h.Write([]byte(uid))
	return sha256.Sum256(h.Sum(nil))
}

const (
	// EXMODE_mutual 双向交换：双方各发各收，任一方先到即配对。
	EXMODE_mutual int = 0
	// EXMODE_waitOnly 只收不发（等待会合形态）。
	EXMODE_waitOnly int = 1

	// exmodePublishOnly 只发不收（单向发布 ACK 类消息）。
	exmodePublishOnly int = 2
)

// MQTT_SecureExchangeWithSession 在信令信道上完成一次 AES-GCM 加密的
// 交换 / 等待 / 发布（形态由 exmode 决定）：加密密钥与 topic 后缀均由
// sessionUid 绑定派生，messageFilter 在解密后筛选预期消息。
// 返回对端载荷与命中的 broker 序号。
func MQTT_SecureExchangeWithSession[T any](ctx context.Context, signal SignalingSession, exmode int, sendData any, topicSalt, sessionUid string, timeout time.Duration, messageFilter func(T) (bool, error)) (recvData T, recvIndex int, err error) {
	var zero T
	if signal == nil {
		return zero, -1, fmt.Errorf("nil MQTT signal session")
	}

	myKey := deriveKey("mqtt-exchange-gonc-v2.2.0", sessionUid)
	infoBytes, _ := json.Marshal(sendData)
	encPayload, _ := encryptAES(myKey[:], infoBytes)
	encPayloadBytes, _ := json.Marshal(encPayload)

	decoder := func(data string) (T, error) {
		var zero T
		var remoteSecurePayload securePayload
		verIncomp := "possible version incompatibility with the peer"
		if err = json.Unmarshal([]byte(data), &remoteSecurePayload); err != nil {
			return zero, fmt.Errorf("failed to unmarshal remote secure payload: %w (%s)", err, verIncomp)
		}
		plain, err := decryptAES(myKey[:], &remoteSecurePayload)
		if err != nil {
			return zero, fmt.Errorf("failed to decrypt remote payload: %w (%s)", err, verIncomp)
		}
		var remotePayload T
		if err = json.Unmarshal(plain, &remotePayload); err != nil {
			return zero, fmt.Errorf("failed to unmarshal remote exchange payload: %w (%s)", err, verIncomp)
		}
		return remotePayload, nil
	}

	msgHandler := func(data string) (bool, error) {
		decodedData, err := decoder(data)
		if err != nil {
			return false, err
		}
		if messageFilter != nil {
			return messageFilter(decodedData)
		}
		return true, nil
	}

	remoteInfoRaw, srvIndex, _, err := signal.exchange(ctx, exmode, string(encPayloadBytes), topicSalt, sessionUid, timeout, msgHandler, signalNoPreferredBroker)
	if err != nil {
		return zero, srvIndex, err
	}
	remotePayload, err := decoder(remoteInfoRaw)
	return remotePayload, srvIndex, err
}

// mqttSecurePublishWithSession 在信令信道上单向发布一条加密消息
// （preferredBrokerIndex 可定向到此前命中的 broker）。
func mqttSecurePublishWithSession(ctx context.Context, signal SignalingSession, sendData any, topicSalt, sessionUid string, timeout time.Duration, preferredBrokerIndex int) (int, error) {
	if signal == nil {
		return -1, fmt.Errorf("nil MQTT signal session")
	}
	myKey := deriveKey("mqtt-exchange-gonc-v2.2.0", sessionUid)
	infoBytes, _ := json.Marshal(sendData)
	encPayload, _ := encryptAES(myKey[:], infoBytes)
	encPayloadBytes, _ := json.Marshal(encPayload)

	_, srvIndex, _, err := signal.exchange(ctx, exmodePublishOnly, string(encPayloadBytes), topicSalt, sessionUid, timeout, nil, preferredBrokerIndex)
	return srvIndex, err
}

// topicFromSaltAndSessionUid 拼出会话设置前缀 + salt 派生后缀的完整 topic。
func topicFromSaltAndSessionUid(ctx context.Context, topicSalt, sessionUid string) string {
	return SessionSettingsFromContext(ctx).TopicExchange + deriveKeyForTopic(topicSalt, sessionUid)
}

// MQTT_GenerateClientID 生成信令客户端 ID（不超过 23 字符，MQTT 3.1 限制）：
// 用途标记 + topic 派生前 8 位 + 种子随机 8 位。
func MQTT_GenerateClientID(topicDesc, sessionUid string, seed int64) string {
	if seed == 0 {
		seed = secure.MakeSeed()
	}

	clientID_L8 := deriveKeyForTopic("mqtt-topic-gonc-cid", sessionUid)[:8]
	uidNano_L8 := secure.GenerateSeededRandomString(8, seed)

	return fmt.Sprintf("%s-%s-%s", topicDesc[:2], clientID_L8, uidNano_L8)
}

// PunchingAddressInfo 是 STUN 探测得到的一个网络出口描述（LAN/NAT 地址
// 与 NAT 类型），地址交换的载荷单元。
type PunchingAddressInfo struct {
	Network string `json:"network"` // 网络名称, 例如 "tcp", "udp"
	NatType string `json:"nattype"` // NAT 类型
	Lan     string `json:"lan"`     // 局域网地址
	Nat     string `json:"nat"`     // 公网地址
}

// exchangeAddressPayload 是地址交换的加密载荷：地址列表、ECDHE 公钥与
// 能力列表（老版本对端自动忽略未知字段）。
type exchangeAddressPayload struct {
	// 地址信息列表
	Addresses []PunchingAddressInfo `json:"addrs"`
	// 公钥的 Base64 编码字符串
	PubKey string `json:"pk"`
	// [新增] 能力列表，用于版本协商（老版本会自动忽略此字段）
	Caps []string `json:"caps,omitempty"`
}

// RelayPacketConn 把 SOCKS5 中继的 UDP 会话包装成 PacketConn 参与打洞。
type RelayPacketConn struct {
	net.PacketConn
	// FallbackMode 置位表示该中继仅在穿透失败后的回退场景启用。
	FallbackMode bool
}

// hasCap 检查能力列表中是否包含指定能力
func hasCap(caps []string, cap string) bool {
	for _, c := range caps {
		if c == cap {
			return true
		}
	}
	return false
}

// lanProbeCandidate 是被降级为"仅 LAN 探测"的候选及其两端原始顺序
// （用于确定性挑选）。
type lanProbeCandidate struct {
	info        *P2PAddressInfo
	localOrder  int
	remoteOrder int
}

// buildBaseP2PCandidates 把本端与对端地址按同网络协议两两配对成候选并
// 按双方 NAT 类型剪枝：TCP 且双侧均非 easy 的组合不可打，symm×symm 与
// 非同网的例外降级为仅 LAN 探测候选（需对端支持且双侧皆私网地址）。
// 返回常规候选、LAN 探测候选与是否存在共同网络。
func buildBaseP2PCandidates(localAddresses, remoteAddresses []PunchingAddressInfo, peerSupportsLANProbe bool) (
	finalResults []*P2PAddressInfo,
	lanProbeCandidates []lanProbeCandidate,
	haveCommonNetwork bool,
) {
	for localOrder, myNetInfo := range localAddresses {
		network := myNetInfo.Network
		myNATType := myNetInfo.NatType
		myLAN := myNetInfo.Lan
		myNAT := myNetInfo.Nat

		for remoteOrder, remoteNetInfo := range remoteAddresses {
			if remoteNetInfo.Network != network {
				continue
			}
			haveCommonNetwork = true
			remoteNATType := remoteNetInfo.NatType
			remoteLAN := remoteNetInfo.Lan
			remoteNAT := remoteNetInfo.Nat

			item := &P2PAddressInfo{
				Network:       network,
				LocalLAN:      myLAN,
				LocalNAT:      myNAT,
				LocalNATType:  myNATType,
				RemoteLAN:     remoteLAN,
				RemoteNAT:     remoteNAT,
				RemoteNATType: remoteNATType,
			}

			if getNATTypePriority(myNATType) == 0 || getNATTypePriority(remoteNATType) == 0 {
				continue
			}

			sameNAT, similarLAN := CompareP2PAddresses(item)

			if myNATType == "symm" && remoteNATType == "symm" {
				if !sameNAT || !similarLAN {
					if peerSupportsLANProbe && strings.HasPrefix(network, "tcp") && bothPrivateLAN(myLAN, remoteLAN) {
						item.LANProbeOnly = true
						lanProbeCandidates = append(lanProbeCandidates, lanProbeCandidate{
							info:        item,
							localOrder:  localOrder,
							remoteOrder: remoteOrder,
						})
					}
					continue
				}
			}

			if strings.HasPrefix(network, "tcp") && (!sameNAT || !similarLAN) {
				if myNATType != "easy" && remoteNATType != "easy" {
					if peerSupportsLANProbe && bothPrivateLAN(myLAN, remoteLAN) {
						item.LANProbeOnly = true
						lanProbeCandidates = append(lanProbeCandidates, lanProbeCandidate{
							info:        item,
							localOrder:  localOrder,
							remoteOrder: remoteOrder,
						})
					}
					continue
				}
			}

			finalResults = append(finalResults, item)
		}
	}
	return finalResults, lanProbeCandidates, haveCommonNetwork
}

// canonicalLANProbeCandidateKey 生成方向无关的候选键：两端各自计算得到
// 同一键，取代旧版"按对端顺序"的挑选（需对端能力协商支持）。
func canonicalLANProbeCandidateKey(info *P2PAddressInfo) string {
	localEndpoint := info.LocalNATType + "\x00" + info.LocalLAN + "\x00" + info.LocalNAT
	remoteEndpoint := info.RemoteNATType + "\x00" + info.RemoteLAN + "\x00" + info.RemoteNAT
	if localEndpoint > remoteEndpoint {
		localEndpoint, remoteEndpoint = remoteEndpoint, localEndpoint
	}
	return info.Network + "\x00" + localEndpoint + "\x00" + remoteEndpoint
}

// selectLANProbeCandidate 选出唯一的 LAN 探测候选：对端支持规范化挑选时
// 按 canonical 键取最小，否则回退到按对端优先的顺序挑选。
func selectLANProbeCandidate(candidates []lanProbeCandidate, peerSupportsCanonical bool) *P2PAddressInfo {
	if len(candidates) == 0 {
		return nil
	}
	if !peerSupportsCanonical {
		selected := candidates[0]
		for _, candidate := range candidates[1:] {
			if candidate.remoteOrder < selected.remoteOrder ||
				(candidate.remoteOrder == selected.remoteOrder && candidate.localOrder < selected.localOrder) {
				selected = candidate
			}
		}
		return selected.info
	}

	selected := candidates[0].info
	selectedKey := canonicalLANProbeCandidateKey(selected)
	for _, candidate := range candidates[1:] {
		key := canonicalLANProbeCandidateKey(candidate.info)
		if key < selectedKey {
			selected = candidate.info
			selectedKey = key
		}
	}
	return selected
}

// DetectNATAddressInfo 是 DetectNATAddressInfoContext 的后台上下文便捷形态。
func DetectNATAddressInfo(networks []string, bind string, relayConn *RelayPacketConn, logWriter io.Writer) ([]PunchingAddressInfo, []*STUNResult, error) {
	return DetectNATAddressInfoContext(context.Background(), networks, bind, relayConn, logWriter)
}

// DetectNATAddressInfoContext 经 STUN 探测各网络的公网出口与 NAT 类型；
// relayConn 非 nil 时经中继探测，其 FallbackMode 下先直连后中继两轮
// 探测合并。中继侧结果的 NatType 标记为 "relay" 参与后续规划。
func DetectNATAddressInfoContext(ctx context.Context, networks []string, bind string, relayConn *RelayPacketConn, logWriter io.Writer) ([]PunchingAddressInfo, []*STUNResult, error) {
	if cause := context.Cause(ctx); cause != nil {
		return nil, nil, cause
	}
	Addresses := []PunchingAddressInfo{}
	var allResults, directResults, relayResults []*STUNResult
	var err error
	settings := SessionSettingsFromContext(ctx)

	p2pLogf(logWriter, "    Getting local public IP info via %d STUN servers...\n", len(settings.STUNServers))

	if relayConn == nil || !relayConn.FallbackMode {
		// 单轮 STUN 探测（无 relay 或直接使用 relay）
		if relayConn == nil {
			directResults, err = GetNetworksPublicIPsContext(ctx, networks, bind, 2828*time.Millisecond, nil)
		} else {
			relayResults, err = GetNetworksPublicIPsContext(ctx, networks, bind, 2828*time.Millisecond, relayConn)
		}
		allResults = append(directResults, relayResults...)
		if cause := context.Cause(ctx); cause != nil {
			return nil, allResults, cause
		}
		if err != nil {
			p2pLogf(logWriter, "    Failed to get public IP info: %v\n", err)
		} else {
			p2pLogf(logWriter, "    Received %d STUN responses\n", succeededSTUNResults(allResults))
		}
	} else {
		// Fallback 模式，尝试两轮：先直连STUN获取地址信息，再走 relay获取地址信息
		// 第一轮（直连）
		directResults, _ = GetNetworksPublicIPsContext(ctx, networks, bind, 2828*time.Millisecond, nil)
		if cause := context.Cause(ctx); cause != nil {
			return nil, directResults, cause
		}
		// 第二轮（使用中继）
		relayResults, err = GetNetworksPublicIPsContext(ctx, networks, bind, 2828*time.Millisecond, relayConn)
		// 合并
		allResults = append(directResults, relayResults...)
		if len(allResults) == 0 && err != nil {
			p2pLogf(logWriter, "    Failed to get public IP info: %v\n", err)
		} else {
			p2pLogf(logWriter, "    Received %d STUN responses\n", succeededSTUNResults(allResults))
			err = nil
		}
	}
	if cause := context.Cause(ctx); cause != nil {
		return nil, allResults, cause
	}

	if len(allResults) > 0 {
		analyzed := analyzeSTUNResults(directResults)
		for _, item := range analyzed {
			Addresses = append(Addresses, PunchingAddressInfo{
				Network: item.Network,
				NatType: item.NATType,
				Lan:     item.LAN,
				Nat:     item.NAT,
			})
		}
		analyzed = analyzeSTUNResults(relayResults)
		for _, item := range analyzed {
			Addresses = append(Addresses, PunchingAddressInfo{
				Network: item.Network,
				NatType: "relay",
				Lan:     item.LAN,
				Nat:     item.NAT,
			})
		}

		if len(Addresses) > 0 {
			addressesPrint(logWriter, Addresses)
		}
	}

	return Addresses, allResults, err
}

// Do_autoP2PEx 是 Do_autoP2PEx2 的后台上下文便捷形态（自建信令会话）。
func Do_autoP2PEx(networks []string, sessionUid string, timeout time.Duration, needSharedKey bool, relayConn *RelayPacketConn, logWriter io.Writer) ([]*P2PAddressInfo, *P2PSessionContext, error) {
	return Do_autoP2PEx2(context.Background(), networks, "", sessionUid, timeout, needSharedKey, relayConn, logWriter, nil)
}

// Do_autoP2PEx2 完成一次完整的地址交换与会话上下文构建：STUN 探测本端
// 出口 → 加密交换地址/公钥/能力 → ECDHE 派生共享密钥 → 规划器剪枝出
// 有序候选列表。
//
// 上游: Easy_P2P_MPWithOptions（主循环的地址准备阶段）
// 下游: DetectNATAddressInfoContext · MQTT_SecureExchangeWithSession →
//
//	PlanSession → SortP2PAddressInfos
//
// 不变量: signal 由调用方传入时生命周期归调用方，本函数自建的会话
//
//	返回前必须 Close；两侧无共同网络或无可用 NAT 组合即报错
func Do_autoP2PEx2(ctx context.Context, networks []string, bind, sessionUid string, timeout time.Duration, needSharedKey bool, relayConn *RelayPacketConn, logWriter io.Writer, signal SignalingSession) ([]*P2PAddressInfo, *P2PSessionContext, error) {
	if cause := context.Cause(ctx); cause != nil {
		return nil, nil, cause
	}

	myInfoForExchange := exchangeAddressPayload{
		Addresses: []PunchingAddressInfo{},
	}
	var err error
	localBindIP := ""
	if bind != "" {
		localBindIP, _, _ = net.SplitHostPort(bind)
	}
	if signal == nil {
		signal, err = NewMQTTSignalSession(ctx, MQTT_GenerateClientID(TopicDesc_Signal, sessionUid, 0), localBindIP, logWriter)
		if err != nil {
			return nil, nil, err
		}
		defer signal.Close()
	}

	if err := signal.prepareTopic(ctx, "gonc-exchange-address", sessionUid); err != nil {
		return nil, nil, fmt.Errorf("failed to prepare MQTT address topic: %w", err)
	}
	if err := signal.prepareTopic(ctx, "gonc-exchange-sync", sessionUid); err != nil {
		return nil, nil, fmt.Errorf("failed to prepare MQTT sync topic: %w", err)
	}
	if cause := context.Cause(ctx); cause != nil {
		return nil, nil, cause
	}

	myInfoForExchange.Addresses, _, _ = DetectNATAddressInfoContext(ctx, networks, bind, relayConn, logWriter)
	if cause := context.Cause(ctx); cause != nil {
		return nil, nil, cause
	}

	// 声明本端支持的特性（能力列表），用于和对端协商打洞策略等。老版本不发送这个字段，默认对方不支持这些能力。
	myInfoForExchange.Caps = []string{
		CapLANProbe,          // LAN 直连探测能力
		CapCanonicalLANProbe, // 方向无关的 LANProbeOnly 候选选择
		CapMultiExitUDPPunch, // 多出口并行UDP打洞能力
	}

	if os.Getenv("CAP_MEP_DEBUG") == "0" {
		for i, v := range myInfoForExchange.Caps {
			if v == CapMultiExitUDPPunch {
				myInfoForExchange.Caps[i] = "!" + v
				break
			}
		}
	}

	var priv *ecdsa.PrivateKey
	if needSharedKey && len(myInfoForExchange.Addresses) > 0 {
		priv, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to generate ECDSA key: %w", err)
		}
		pubBytes := elliptic.Marshal(elliptic.P256(), priv.PublicKey.X, priv.PublicKey.Y)
		myInfoForExchange.PubKey = base64.StdEncoding.EncodeToString(pubBytes)
	}
	if cause := context.Cause(ctx); cause != nil {
		return nil, nil, cause
	}

	settings := SessionSettingsFromContext(ctx)
	p2pLogf(logWriter, "    Exchanging address info with peer via %d MQTT servers...\n", len(settings.MQTTBrokerServers))
	var remotePayload exchangeAddressPayload
	var srvIndex int
	remotePayload, srvIndex, err = MQTT_SecureExchangeWithSession[exchangeAddressPayload](
		ctx, signal, EXMODE_mutual, myInfoForExchange, "gonc-exchange-address", sessionUid, timeout, nil)
	if err != nil {
		return nil, nil, err
	}

	if len(myInfoForExchange.Addresses) == 0 || len(remotePayload.Addresses) == 0 {
		return nil, nil, fmt.Errorf("no common usable network types with peer")
	}

	brokerServer, _, _ := ParseMQTTServerV3(settings.MQTTBrokerServers[srvIndex])
	p2pLogf(logWriter, "    Peer address exchanged via %s\n", brokerServer)

	addressesPrint(logWriter, remotePayload.Addresses)

	var sharedKey [32]byte
	if needSharedKey {
		if priv == nil || remotePayload.PubKey == "" {
			return nil, nil, fmt.Errorf("missing public key from peer for key exchange")
		}
		remotePubBytes, err := base64.StdEncoding.DecodeString(remotePayload.PubKey)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to decode peer's public key: %w", err)
		}
		x, y := elliptic.Unmarshal(elliptic.P256(), remotePubBytes)
		if x == nil {
			return nil, nil, fmt.Errorf("invalid peer public key")
		}
		sharedX, _ := priv.PublicKey.Curve.ScalarMult(x, y, priv.D.Bytes())
		sharedKey = sha256.Sum256(sharedX.Bytes())
	}

	localSupportsMultiExitUDPPunch := hasCap(myInfoForExchange.Caps, CapMultiExitUDPPunch)
	peerSupportsMultiExitUDPPunch := hasCap(remotePayload.Caps, CapMultiExitUDPPunch)
	peerSupportsLANProbe := hasCap(remotePayload.Caps, CapLANProbe)
	peerSupportsCanonicalLANProbe := hasCap(remotePayload.Caps, CapCanonicalLANProbe)
	LocalPublicIPv4Count := countUniquePublicIPs(myInfoForExchange.Addresses, "4")
	LocalPublicIPv6Count := countUniquePublicIPs(myInfoForExchange.Addresses, "6")
	RemotePublicIPv4Count := countUniquePublicIPs(remotePayload.Addresses, "4")
	RemotePublicIPv6Count := countUniquePublicIPs(remotePayload.Addresses, "6")
	relayAvailable := countRelayIPv4(myInfoForExchange.Addresses) > 0 || countRelayIPv4(remotePayload.Addresses) > 0

	plan := PlanSession(SessionPlanInput{
		LocalAddresses:                 myInfoForExchange.Addresses,
		RemoteAddresses:                remotePayload.Addresses,
		PeerSupportsLANProbe:           peerSupportsLANProbe,
		PeerSupportsCanonicalLANProbe:  peerSupportsCanonicalLANProbe,
		LocalSupportsMultiExitUDPPunch: localSupportsMultiExitUDPPunch,
		PeerSupportsMultiExitUDPPunch:  peerSupportsMultiExitUDPPunch,
		LocalPublicIPv4Count:           LocalPublicIPv4Count,
		LocalPublicIPv6Count:           LocalPublicIPv6Count,
		RemotePublicIPv4Count:          RemotePublicIPv4Count,
		RemotePublicIPv6Count:          RemotePublicIPv6Count,
	})
	finalResults := plan.Candidates
	if len(finalResults) == 0 {
		if !plan.HaveCommonNetwork {
			return nil, nil, fmt.Errorf("no common usable network types with peer")
		} else {
			return nil, nil, fmt.Errorf("no usable NAT types with peer")
		}
	}

	sessCtx := &P2PSessionContext{
		SharedKey:             sharedKey,
		Signal:                signal,
		LocalBindIP:           localBindIP,
		LocalPublicIPv4Count:  LocalPublicIPv4Count,
		LocalPublicIPv6Count:  LocalPublicIPv6Count,
		RemotePublicIPv4Count: RemotePublicIPv4Count,
		RemotePublicIPv6Count: RemotePublicIPv6Count,
		RelayAvailable:        relayAvailable,
		LocalCaps:             myInfoForExchange.Caps,
		RemoteCaps:            remotePayload.Caps,
	}
	return SortP2PAddressInfos(finalResults), sessCtx, nil
}

// Do_autoP2P 单网络便捷形态：交换地址并返回首个（最高优先级）候选。
func Do_autoP2P(network string, sessionUid string, stunServers, brokerServers []string, timeout time.Duration, needSharedKey bool, logWriter io.Writer) (*P2PAddressInfo, *P2PSessionContext, error) {
	p2pInfos, sessCtx, err := Do_autoP2PEx([]string{network}, sessionUid, timeout, needSharedKey, nil, logWriter)
	if err != nil {
		return nil, nil, err
	}

	return p2pInfos[0], sessCtx, nil
}

// addressesPrint 逐行打印出口地址清单（LAN 与 NAT 相同时合并显示）。
func addressesPrint(logWriter io.Writer, Addresses []PunchingAddressInfo) {
	for _, info := range Addresses {
		net := info.Network
		nattype := info.NatType
		lan := info.Lan
		nat := info.Nat
		if lan == nat {
			p2pLogf(logWriter, "      %-5s: %s (%s)\n", net, nat, nattype)
		} else {
			p2pLogf(logWriter, "      %-5s: LAN=%s | NAT=%s (%s)\n", net, lan, nat, nattype)
		}
	}
}

// extractIP 提取地址串的 IP 部分（去掉端口）。
func extractIP(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		// 不是 host:port 格式，尝试直接返回原始字符串
		if ip := net.ParseIP(addr); ip != nil {
			return addr
		}
		return ""
	}
	return host
}

// IsPeerSameLAN 判断连接的对端是否与本端同网段（取连接两侧 IP 比较）。
func IsPeerSameLAN(conn net.Conn) bool {
	localIP, _, err := net.SplitHostPort(conn.LocalAddr().String())
	if err != nil {
		return false
	}
	remoteIP, _, err := net.SplitHostPort(conn.RemoteAddr().String())
	if err != nil {
		return false
	}
	return IsSameLAN(localIP, remoteIP)
}

// IsSameLAN 判断两个 IP 是否同网段：环回互通；IPv4 按私有段类别或
// 前 24 位；IPv6 按私有时前 64 位前缀。
func IsSameLAN(ip1, ip2 string) bool {
	parsed1 := net.ParseIP(ip1)
	parsed2 := net.ParseIP(ip2)
	if parsed1 == nil || parsed2 == nil {
		return false
	}

	// 检查是否都是环回地址
	if parsed1.IsLoopback() && parsed2.IsLoopback() {
		return true
	}

	// IPv4 私有地址判断
	if parsed1.To4() != nil && parsed2.To4() != nil {
		if parsed1.IsPrivate() && parsed2.IsPrivate() {
			switch {
			case parsed1[12] == 10 && parsed2[12] == 10:
				return true // 10.0.0.0/8
			case parsed1[12] == 172 && parsed2[12] == 172 &&
				parsed1[13] >= 16 && parsed1[13] <= 31 &&
				parsed2[13] >= 16 && parsed2[13] <= 31:
				return parsed1[12] == parsed2[12] && parsed1[13] == parsed2[13]
			case parsed1[12] == 192 && parsed1[13] == 168 &&
				parsed2[12] == 192 && parsed2[13] == 168:
				return parsed1[12] == parsed2[12] && parsed1[13] == parsed2[13]
			}
		}
		parts1 := strings.Split(ip1, ".")
		parts2 := strings.Split(ip2, ".")
		if len(parts1) == 4 && len(parts2) == 4 {
			return parts1[0] == parts2[0] && parts1[1] == parts2[1] && parts1[2] == parts2[2]
		}
		return false
	}

	// IPv6 私有地址判断 (ULA, fc00::/7)
	if parsed1.IsPrivate() && parsed2.IsPrivate() {
		// 简单判断前 64 位是否相同（通常 IPv6 LAN 使用相同前缀）
		for i := 0; i < 8; i++ {
			if parsed1[i] != parsed2[i] {
				return false
			}
		}
		return true
	}
	return false
}

// CompareP2PAddresses 比较候选两侧：是否同一 NAT 出口（或 NAT IP 同网段）
// 与两侧 LAN 是否同网段——共同决定 TCP 打洞的可行路径。
func CompareP2PAddresses(info *P2PAddressInfo) (sameNATIP bool, similarLAN bool) {
	natIP1 := extractIP(info.LocalNAT)
	natIP2 := extractIP(info.RemoteNAT)
	sameNATIP = (natIP1 != "" && natIP2 != "" && natIP1 == natIP2)
	if !sameNATIP {
		// LAN MODE
		sameNATIP = IsSameLAN(natIP1, natIP2)
	}

	lanIP1 := extractIP(info.LocalLAN)
	lanIP2 := extractIP(info.RemoteLAN)
	similarLAN = IsSameLAN(lanIP1, lanIP2)
	return
}

// IsIPv6 判断 host:port 地址中的 IP 是否为 IPv6。
func IsIPv6(addr string) bool {
	ipStr, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(ipStr)
	return ip != nil && ip.To4() == nil
}

// SelectRole 决定本端在打洞中的角色（true=客户端主动发包，false=服务端
// 先等待）。easy/hard/symm 组合按矩阵定向（见下），对称情形以地址哈希
// 决胜保证两端收敛到互补角色；ROLE_DEBUG=C/S 可强制覆盖。
func SelectRole(p2pInfo *P2PAddressInfo, sessCtx *P2PSessionContext) bool {
	role := os.Getenv("ROLE_DEBUG")
	if role == "C" || role == "S" {
		return role == "C"
	}

	//easy  -  easy		go Compare
	//easy  -  hard		S - C
	//easy  -  symm		S - C

	//hard  -  easy		C - S
	//hard  -  hard		go Compare
	//hard  -  symm		C - S

	//symm  -  easy		C - S
	//symm  -  hard		S - C

	//relay和哪个NAT类型都不需要讲究谁先主动打，反正relay有公网ip，且假设不应该有防火墙
	//其他包括relay的	go Compare

	//return true means C, false means S

	if p2pInfo.LocalNATType == "easy" && p2pInfo.RemoteNATType == "hard" {
		return false
	} else if p2pInfo.LocalNATType == "hard" && p2pInfo.RemoteNATType == "easy" {
		return true
	} else if p2pInfo.LocalNATType == "easy" && p2pInfo.RemoteNATType == "symm" {
		return false
	} else if p2pInfo.LocalNATType == "symm" && p2pInfo.RemoteNATType == "easy" {
		return true
	} else if p2pInfo.LocalNATType == "hard" && p2pInfo.RemoteNATType == "symm" {
		return true
	} else if p2pInfo.LocalNATType == "symm" && p2pInfo.RemoteNATType == "hard" {
		return false
	} else {
		return strings.Compare(CalculateMD5(p2pInfo.LocalLAN+p2pInfo.LocalNAT), CalculateMD5(p2pInfo.RemoteLAN+p2pInfo.RemoteNAT)) <= 0
	}
}

// p2pInfoPrint 打印单条候选的连接详情（本端/对端 LAN 与 NAT 地址）。
func p2pInfoPrint(logWriter io.Writer, p2pInfo *P2PAddressInfo) {
	p2pLogf(logWriter, "  - %-14s: %s\n", "Network", p2pInfo.Network)
	if p2pInfo.LocalLAN == p2pInfo.LocalNAT {
		p2pLogf(logWriter, "  - %-14s: %s (NAT-%s)\n", "Local Address", p2pInfo.LocalLAN, p2pInfo.LocalNATType)
	} else {
		p2pLogf(logWriter, "  - %-14s: %s (LAN) / %s (NAT-%s)\n", "Local Address", p2pInfo.LocalLAN, p2pInfo.LocalNAT, p2pInfo.LocalNATType)
	}
	if p2pInfo.RemoteLAN == p2pInfo.RemoteNAT {
		p2pLogf(logWriter, "  - %-14s: %s (NAT-%s)\n", "Remote Address", p2pInfo.RemoteLAN, p2pInfo.RemoteNATType)
	} else {
		p2pLogf(logWriter, "  - %-14s: %s (LAN) / %s (NAT-%s)\n", "Remote Address", p2pInfo.RemoteLAN, p2pInfo.RemoteNAT, p2pInfo.RemoteNATType)
	}
}

// countUniquePublicIPs 统计不含 relay 的独立公网出口 IP 数量
// （ver 取 "4"/"6" 收窄协议族）。
func countUniquePublicIPs(infos []PunchingAddressInfo, ver string) int {
	uniqueIPs := make(map[string]struct{})

	for _, info := range infos {
		if !strings.HasSuffix(info.Network, ver) {
			continue
		}
		if info.NatType == "relay" {
			continue
		}
		host, _, err := net.SplitHostPort(info.Nat)
		if err != nil {
			host = info.Nat
		}
		uniqueIPs[host] = struct{}{}
	}

	return len(uniqueIPs)
}

// countRelayIPv4 统计中继侧独立 IPv4 出口数量。
func countRelayIPv4(infos []PunchingAddressInfo) int {
	uniqueIPs := make(map[string]struct{})

	for _, info := range infos {
		if !strings.HasSuffix(info.Network, "4") {
			continue
		}
		if info.NatType != "relay" {
			continue
		}
		host, _, err := net.SplitHostPort(info.Nat)
		if err != nil {
			host = info.Nat
		}
		uniqueIPs[host] = struct{}{}
	}

	return len(uniqueIPs)
}

// P2PConnInfo 是一次成功穿透的结果：建立的连接、协商出的共享密钥与
// 角色、中继使用情况。
type P2PConnInfo struct {
	Conns        []net.Conn // 打洞成功的连接（普通形态 1 条，多路径多条）
	SharedKey    [32]byte   // ECDHE 派生的会话共享密钥
	IsClient     bool       // 本端是否为客户端角色
	RelayUsed    bool       // 最终连接是否承载在中继上
	RelayMode    bool       // 是否处于中继回退形态
	NetworksUsed []string   // 实际使用的网络协议
	PeerAddress  string     // 对端地址
}

// EasyP2PMPOptions 是 Easy_P2P_MPWithOptions 的可选依赖与行为开关，
// 零值合法。
type EasyP2PMPOptions struct {
	Bind             string
	MultipathEnabled bool

	// RelayConn 是可选的调用方提供的中继传输。返回的连接可能由它承载，
	// 也可能在穿透清理中被关闭——调用方不能假定调用结束后它仍然打开。
	RelayConn *RelayPacketConn
	// LogWriter 接收诊断日志。nil 归一为 io.Discard。
	LogWriter io.Writer
	// Signal 非 nil 时归调用方所有；nil 时本 API 自建信令会话并负责关闭。
	Signal SignalingSession
}

// normalized 补齐零值默认（LogWriter → io.Discard）。
func (options EasyP2PMPOptions) normalized() EasyP2PMPOptions {
	if options.LogWriter == nil {
		options.LogWriter = io.Discard
	}
	return options
}

// Easy_P2P 单网络便捷形态（后台上下文、无中继、自建信令会话）。
func Easy_P2P(network, sessionUid string, relayConn *RelayPacketConn, logWriter io.Writer) (*P2PConnInfo, error) {
	connInfo, err := Easy_P2P_MP(context.Background(), network, "", sessionUid, false, relayConn, logWriter, nil)
	if err != nil {
		return nil, err
	}
	return connInfo, nil
}

// Easy_P2P_MP 显式参数形态，语义同 Easy_P2P_MPWithOptions。
func Easy_P2P_MP(ctx context.Context, network, bind, sessionUid string, multipathEnabled bool, relayConn *RelayPacketConn, logWriter io.Writer, signal SignalingSession) (*P2PConnInfo, error) {
	return Easy_P2P_MPWithOptions(ctx, network, sessionUid, EasyP2PMPOptions{
		Bind:             bind,
		MultipathEnabled: multipathEnabled,
		RelayConn:        relayConn,
		LogWriter:        logWriter,
		Signal:           signal,
	})
}

// Easy_P2P_MPWithOptions 是打洞主循环：只做两件事——问规划器、跑执行器。
// 规划器按（候选、回合、角色）三元组给出下一次尝试，TCP/UDP 执行器各按
// 机制打洞，成功即收集；尝试历史喂回规划器直至其判定停止。
//
// 上游: apps/p2p_orchestration.go · dialP2P（P2P 编排的拨号核心）
// 下游: NetworksForStun → Do_autoP2PEx2 → PlanNextAttempt（规划器）→
//
//	Auto_P2P_TCP_NAT_Traversal / Auto_P2P_UDP_NAT_Traversal
//
// 不变量: 至少一条连接成功才返回 P2PConnInfo；自建信令会话必须关闭；
//
//	角色以首次成功尝试的规划器决策为准
func Easy_P2P_MPWithOptions(ctx context.Context, network, sessionUid string, options EasyP2PMPOptions) (*P2PConnInfo, error) {
	options = options.normalized()
	bind := options.Bind
	multipathEnabled := options.MultipathEnabled
	relayConn := options.RelayConn
	logWriter := options.LogWriter
	signal := options.Signal

	// --- 1. 确定按序尝试的网络协议清单 ---
	networksToTryStun, err := NetworksForStun(network)
	if err != nil {
		return nil, err
	}

	p2pLogf(logWriter, "=== Checking NAT reachability ===\n")

	if signal == nil {
		localBindIP := ""
		if bind != "" {
			localBindIP, _, _ = net.SplitHostPort(bind)
		}
		signal, err = NewMQTTSignalSession(ctx, MQTT_GenerateClientID(TopicDesc_Signal, sessionUid, 0), localBindIP, logWriter)
		if err != nil {
			return nil, fmt.Errorf("failed to prepare MQTT signal session: %w", err)
		}
		defer signal.Close()
	}

	// --- 2. 一次性取得全部所需网络的地址信息 ---
	p2pInfos, sessCtx, err := Do_autoP2PEx2(ctx, networksToTryStun, bind, sessionUid, 25*time.Second, true, relayConn, logWriter, signal)
	if err != nil {
		// 地址信息都拿不到，后面无从谈起。
		return nil, fmt.Errorf("failed to exchange address info: %w", err)
	}
	if cause := context.Cause(ctx); cause != nil {
		return nil, cause
	}
	// Do_autoP2PEx返回的p2pInfos是优先考虑建立TCP来排序的。
	// 主循环只做一件事：问规划器、跑执行器。
	var p2pInfo *P2PAddressInfo
	var CorS []bool = []bool{false, true, false}
	var role int = 0 // 0: unknown, 1: client, 2: server
	var mconn []net.Conn
	var relayMode bool
	var networksUsed []string
	var history []AttemptOutcome
	askPlanner := func() AttemptPlan {
		return PlanNextAttempt(AttemptPlanInput{
			Candidates:     p2pInfos,
			RelayAvailable: sessCtx.RelayAvailable,
			Multipath:      multipathEnabled,
			History:        history,
			RoleDebug:      os.Getenv("ROLE_DEBUG"),
		})
	}

	for {
		decision := askPlanner()
		if decision.Stop {
			break
		}

		if err := ctx.Err(); err != nil {
			return nil, err
		}
		p2pInfo = decision.Candidate

		var conn net.Conn
		var err2 error
		if strings.HasPrefix(p2pInfo.Network, "tcp") {
			conn, _, err2 = Auto_P2P_TCP_NAT_Traversal(ctx, p2pInfo.Network, sessionUid, p2pInfo, sessCtx, decision.Round, logWriter)
		} else {
			var _relayMode bool
			conn, _, _relayMode, err2 = Auto_P2P_UDP_NAT_Traversal(ctx, p2pInfo.Network, sessionUid, p2pInfo, sessCtx, decision.Round, relayConn, logWriter)
			if err2 == nil && !relayMode {
				relayMode = _relayMode
			}
		}

		if err2 == nil {
			mconn = append(mconn, conn)
			if role == 0 {
				// 角色以规划器的（候选、回合、角色）三元组为准；
				// 执行器内部的同一角色矩阵与之恒等。
				if decision.IsClient {
					role = 1
				} else {
					role = 2
				}
			}
			networksUsed = append(networksUsed, p2pInfo.Network)
			history = append(history, AttemptOutcome{CandidateIndex: decision.CandidateIndex})
			continue
		}

		history = append(history, AttemptOutcome{CandidateIndex: decision.CandidateIndex, Err: err2})
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		p2pLogf(logWriter, "ERROR: %v\n", err2)
		// 规划器判定继续才等待重试节奏
		if askPlanner().Stop {
			break
		}
		if err := netx.WaitContext(ctx, time.Second); err != nil {
			return nil, err
		}
	}

	if len(mconn) > 0 {
		connInfo := &P2PConnInfo{
			Conns:        mconn,
			SharedKey:    sessCtx.SharedKey,
			IsClient:     CorS[role],
			RelayMode:    relayMode,
			RelayUsed:    relayConn != nil && p2pInfo != nil && p2pInfo.LocalNATType == "relay",
			NetworksUsed: networksUsed,
			PeerAddress:  mconn[0].RemoteAddr().String(),
		}
		return connInfo, nil
	}

	return nil, fmt.Errorf("direct P2P connection failed")
}

// generateRandomPorts 生成 count 个 1024–65535 的去重随机端口
// （加密随机种子，熵源失败退回时间种子）。
func generateRandomPorts(count int) []int {
	const (
		minPort = 1024
		maxPort = 65535
	)
	var seed int64
	err := binary.Read(rand.Reader, binary.BigEndian, &seed)
	if err != nil {
		// 回退到时间种子
		seed = time.Now().UnixNano()
	}
	r := mathrand.New(mathrand.NewSource(seed))
	ports := make([]int, count)
	used := make(map[int]struct{}, count) // 哈希去重

	for i := 0; i < count; {
		port := minPort + r.Intn(maxPort-minPort)
		if _, exists := used[port]; !exists {
			used[port] = struct{}{}
			ports[i] = port
			i++
		}
	}

	return ports
}

// Auto_P2P_UDP_NAT_Traversal 单候选的 UDP 打洞执行器：绑定本端 UDP 口、
// 信令同步回合后按角色互发打洞包（普通 PING / 随机源端口 RSP / 随机目的
// 端口 RDP / LAN 探测 / 中继专属节奏），读到对端打洞载荷即完成类三次
// 握手并重建为定向连接。
//
// 上游: Easy_P2P_MPWithOptions 主循环
// 下游: planUDPAttempt（策略）→ syncPunchRound → netx.BoundUDPConn ·
//
//	CreateUDPConnFromAddr → handOverConn
//
// 不变量: 打洞包内容为 sessionUid 派生指纹；成功返回的连接必已向对端
//
//	发包打通本机防火墙；relayConn 为共享连接时不得关闭它
func Auto_P2P_UDP_NAT_Traversal(ctx context.Context, network, sessionUid string, p2pInfo *P2PAddressInfo, sessCtx *P2PSessionContext, round int, relayConn *RelayPacketConn, logWriter io.Writer) (net.Conn, bool, bool, error) {
	isClient := SelectRole(p2pInfo, sessCtx)
	settings := SessionSettingsFromContext(ctx)

	plan := planUDPAttempt(p2pInfo, isClient, round, sessCtx.LocalPublicIPv4Count, settings.PunchingShortTTL)
	route := plan.Route
	remoteAddr := route.RemoteAddr
	randomSrcPort, randomDstPort := plan.Ports.RandomSrc, plan.Ports.RandomDst
	ttl := plan.TTL
	count := plan.PingCount
	udpLANProbeAddr := plan.LANProbe
	relayMode := plan.RelayMode
	punchPayload := []byte(deriveKeyForPayload(sessionUid, true))

	p2pLogf(logWriter, "=== Trying P2P Connection ===\n")

	localAddr, err := net.ResolveUDPAddr(network, p2pInfo.LocalLAN)
	if err != nil {
		return nil, false, false, fmt.Errorf("failed to resolve local address: %v", err)
	}
	remoteUDPAddr, err := net.ResolveUDPAddr(network, remoteAddr)
	if err != nil {
		return nil, false, false, fmt.Errorf("failed to resolve remote address: %v", err)
	}

	type AddrPair struct {
		Local  *net.UDPAddr
		Remote *net.UDPAddr
	}
	gotHoleCh := make(chan AddrPair, 1)
	recvChan := make(chan bool)
	errChan := make(chan error)

	// state 显式化写协程（重建 socket）与结果汇聚（读取连接/forceRebind）之间共享的尝试状态
	var state udpPunchState
	var isSharedUDPConn bool
	if relayConn != nil && p2pInfo.LocalNATType == "relay" {
		//本端用了relay的conn对象
		state.setConn(relayConn)
		isSharedUDPConn = true
	} else {
		uconn, err := net.ListenUDP(network, localAddr)
		if err != nil {
			return nil, false, false, fmt.Errorf("error binding UDP address: %v", err)
		}
		state.setConn(uconn)
	}

	buconn := netx.NewBoundUDPConn(state.conn(), "", isSharedUDPConn)
	buconn.SetSupportRebuild(true)
	var pickOnce sync.Once

	netx.SetUDPTTL(state.conn(), ttl)

	//端口监听准备好了，开始P2P

	if err := syncPunchRound(ctx, sessionUid, sessCtx, isClient, round, logWriter); err != nil {
		return nil, false, relayMode, err
	}

	// 打印详细连接信息
	p2pInfoPrint(logWriter, p2pInfo)
	p2pLogf(logWriter, "  - %-14s: %s (reason: %s)\n", "Best Route", remoteAddr, route.Reason)
	if isClient {
		p2pLogf(logWriter, "  - %-14s: sending PING every 1s (start immediately)\n", "Client Mode")
	} else {
		p2pLogf(logWriter, "  - %-14s: sending PING every 1s (start after 2s)\n", "Server Mode")
	}
	if udpLANProbeAddr != "" {
		p2pLogf(logWriter, "  - %-14s: enabled (target: %s)\n", "LAN Probe", udpLANProbeAddr)
	}
	p2pLogf(logWriter, "  - %-14s: %ds\n", "Timeout", count)

	ctxRound, cancel := context.WithTimeout(ctx, time.Duration(count)*time.Second)
	ctxStopPunching, stopPunching := context.WithCancel(ctxRound)
	defer cancel()
	defer stopPunching()

	// 读协程：收包，类似TCP三次握手等待TCP SYN+ACK
	go func() {
		buf := make([]byte, 1024)
		for {
			n, err := buconn.Read(buf)
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					return
				}
				select {
				case errChan <- err:
				default:
				}
				return
			}

			if bytes.Equal(buf[:n], punchPayload) {
				stopPunching()
				pickOnce.Do(func() {
					buconn.SetRemoteAddr(buconn.GetLastPacketRemoteAddr())
					netx.SetUDPTTL(state.conn(), 64)
					buconn.Write(punchPayload) //类似TCP三次握手收到SYN+ACK后，发送个ACK
					if err := netx.WaitContext(ctxRound, 250*time.Millisecond); err != nil {
						return
					}
					buconn.Write(punchPayload)
					select {
					case recvChan <- true:
					case <-ctxRound.Done():
					}
				})
				return
			}
		}
	}()

	// 写协程：按角色发包，类似TCP三次握手发送 SYN
	go func() {
		uconn := state.conn()
		// 用于收集换源端口时建立的临时连接，以便写协程退出时统一销毁
		var pingConns []*net.UDPConn
		defer func() {
			for _, c := range pingConns {
				if c != nil {
					c.Close()
				}
			}
		}()
		// 定义公共的PING发送函数
		sendPing := func(i int) bool {
			if os.Getenv("BIPA_DEBUG") == "1" {
				//only test birthday paradox
				return true
			}

			if _, err := uconn.WriteTo(punchPayload, remoteUDPAddr); err != nil {
				if errors.Is(err, os.ErrPermission) {
					if _, ok := uconn.(*net.UDPConn); ok {
						//ErrPermission可能是对方先发过来打洞包被macos防火墙拦住了，现在防火墙限制这个udp socket主动向对端这个地址发包了。
						var uconnR net.PacketConn
						p2pLogf(logWriter, "UDP sendto permission denied; try rebinding...\n")
						uconnR, err = buconn.Rebuild() //尝试关闭socket，重新创建，并立刻主动发包打通防火墙
						if err != nil {
							//无法重建socket，标志forceRebind，后续用dial+reuseport，本地地址用全零的方式重建
							stopPunching()
							pickOnce.Do(func() {
								state.requestForceRebind()
								buconn.SetRemoteAddr(remoteUDPAddr.String())
								select {
								case recvChan <- true:
								case <-ctxRound.Done():
								}
							})
							return true
						} else {
							state.setConn(uconnR)
							uconn = uconnR
							_, err = uconn.WriteTo(punchPayload, remoteUDPAddr)
							if err == nil {
								//重建socket且发送成功了
								goto SentPingOK
							}
						}
					}
				}
				select {
				case errChan <- err:
				default:
				}
				return false
			}
		SentPingOK:
			// [新增] 同时向对端的其他NAT地址发包（多出口IP场景）
			for _, altAddr := range p2pInfo.RemoteUDP4NATAlternative {
				altUDPAddr, err := net.ResolveUDPAddr(network, altAddr)
				if err == nil {
					uconn.WriteTo(punchPayload, altUDPAddr)
				}
			}
			// [新增] UDP LAN probe：向对端LAN地址也发一个包探测内网直连
			if udpLANProbeAddr != "" {
				lanUDPAddr, err := net.ResolveUDPAddr(network, udpLANProbeAddr)
				if err == nil {
					uconn.WriteTo(punchPayload, lanUDPAddr)
				}
			}
			addrCount := 1 + len(p2pInfo.RemoteUDP4NATAlternative)
			if udpLANProbeAddr != "" {
				addrCount++
			}
			p2pLogf(logWriter, "  ↑ Sent PING(TTL=%d) to %d IP (%d)\n", ttl, addrCount, i+1)
			return true
		}

		sendRDPPing := func() bool {
			remoteNatIP, _, _ := net.SplitHostPort(remoteAddr)
			// [新增] 收集所有远端IP（包括alternatives）
			remoteNatIPs := []string{remoteNatIP}
			for _, altAddr := range p2pInfo.RemoteUDP4NATAlternative {
				altIP, _, err := net.SplitHostPort(altAddr)
				if err == nil {
					remoteNatIPs = append(remoteNatIPs, altIP)
				}
			}
			select {
			case <-ctxStopPunching.Done():
				return false
			case <-ctxRound.Done():
				return false
			default:
				if randomDstPort {
					randDstPorts := generateRandomPorts(settings.PunchingRandomPortCount)
					netx.SetUDPTTL(uconn, ttl)
					totalSent := settings.PunchingRandomPortCount * len(remoteNatIPs)
					p2pLogf(logWriter, "  ↑ Sending Random Dst Ports hole-punching packets to %d IP. TTL=%d; total=%d\n", len(remoteNatIPs), ttl, totalSent)
					for _, rIP := range remoteNatIPs {
						for i := 0; i < settings.PunchingRandomPortCount; i++ {
							addrStr := net.JoinHostPort(rIP, strconv.Itoa(randDstPorts[i]))
							peerAddr, _ := net.ResolveUDPAddr(network, addrStr)
							uconn.WriteTo(punchPayload, peerAddr)
						}
					}
				}
			}
			return true
		}
		sendRSPPing := func(timeout time.Duration) bool {
			gotCh := make(chan bool)
			// 使用带缓冲的通道（容量1，只需要第一个成功的结果）
			ctxRSP, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()

			var wg sync.WaitGroup

			totalSent := settings.PunchingRandomPortCount * (1 + len(p2pInfo.RemoteUDP4NATAlternative))
			p2pLogf(logWriter, "  ↑ Sending Random Src Ports hole-punching packets to %d IP. TTL=%d; total=%d\n", 1+len(p2pInfo.RemoteUDP4NATAlternative), ttl, totalSent)

			randSrcPorts := generateRandomPorts(settings.PunchingRandomPortCount + 50)

			// Pre-allocate: 预分配保存绑定成功的连接
			conns := make([]*net.UDPConn, 0, settings.PunchingRandomPortCount)

			// 绑定端口直到凑够数量（被占用的端口跳过）
			for _, port := range randSrcPorts {
				sa := &net.UDPAddr{
					IP:   localAddr.IP,
					Port: port,
					Zone: localAddr.Zone,
				}
				conn, err := net.ListenUDP(network, sa)
				if err != nil {
					continue // Skip if port is occupied
				}
				netx.SetUDPTTL(conn, ttl)
				conns = append(conns, conn)
				// Stop once we have enough successful binds
				if len(conns) >= settings.PunchingRandomPortCount {
					break
				}
			}

			// [新增] 收集所有远端地址（包括alternatives）
			allRemoteUDPAddrs := []*net.UDPAddr{remoteUDPAddr}
			for _, altAddr := range p2pInfo.RemoteUDP4NATAlternative {
				altUA, err := net.ResolveUDPAddr(network, altAddr)
				if err == nil {
					allRemoteUDPAddrs = append(allRemoteUDPAddrs, altUA)
				}
			}

			// 用绑定成功的端口向全部远端地址发打洞包
			for _, conn := range conns {
				// Send punch packet to all remote addresses
				sent := false
				for _, ra := range allRemoteUDPAddrs {
					if _, err := conn.WriteToUDP(punchPayload, ra); err == nil {
						sent = true
					}
				}
				if !sent {
					conn.Close()
					continue
				}
			}

			for _, conn := range conns {
				if ctxStopPunching.Err() != nil || ctxRound.Err() != nil {
					break
				}
				wg.Add(1)
				go func(c *net.UDPConn) {
					defer wg.Done()
					defer c.Close()

					// 读取响应
					buf := make([]byte, 32)
					deadline := time.Now().Add(5 * time.Second)
					_ = c.SetDeadline(deadline)

					for {
						n, raddr, err := c.ReadFromUDP(buf)
						if err != nil {
							return // 超时或读取错误
						}

						// 检查是否为有效打洞包
						if !bytes.Equal(buf[:n], punchPayload) {
							continue
						}

						// 避免回复多个成功打出的洞
						// 只有第一个成功的协程会执行后续操作
						pickOnce.Do(func() {
							// 标记成功并发送确认包
							netx.SetUDPTTL(c, 64)
							_, _ = c.WriteToUDP(punchPayload, raddr)
							if err := netx.WaitContext(ctxRound, 250*time.Millisecond); err != nil {
								return
							}
							_, _ = c.WriteToUDP(punchPayload, raddr)

							// 获取本地地址并传递结果
							laddr := c.LocalAddr().(*net.UDPAddr)
							c.Close() // 通知gotHoleCh前确保socket关闭，这样那边确保可以绑定在此地址上
							select {
							case gotHoleCh <- AddrPair{laddr, raddr}:
							default:
							}
							select {
							case gotCh <- true:
							case <-ctxRSP.Done():
							case <-ctxRound.Done():
							}
						})
						break
					}
				}(conn)
			}

			// 等待第一个成功结果或超时
			result := false
			select {
			case <-gotCh:
				stopPunching()
				result = true
			case <-ctxRSP.Done():
			case <-ctxRound.Done():
			case <-time.After(timeout + 500*time.Millisecond): // 兜底超时
			}
			for _, conn := range conns {
				conn.Close()
			}
			return result
		}

		sendPingOnNewPort := func(i int) bool {
			freshAddr := &net.UDPAddr{IP: localAddr.IP, Port: 0}
			newConn, err := net.ListenUDP(network, freshAddr)
			if err == nil {
				// 存入切片，以便协程退出时集中清理
				pingConns = append(pingConns, newConn)
				netx.SetUDPTTL(newConn, ttl)

				// 向远端主地址发包
				newConn.WriteToUDP(punchPayload, remoteUDPAddr)

				p2pLogf(logWriter, "  ↑ Sent PING to relay using new fresh src port: %s (%d)\n", newConn.LocalAddr(), i+1)

				// 开启监听，独立运行，不阻塞当前的循环
				go func(c *net.UDPConn) {
					buf := make([]byte, 32)
					// 设置超时退出机制（参考发送策略设置了5秒的等待时间）
					_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))

					for {
						n, raddr, err := c.ReadFromUDP(buf)
						if err != nil {
							return // 读超时或者被 defer 强行 Close 会退出协程
						}
						if !bytes.Equal(buf[:n], punchPayload) {
							continue
						}

						pickOnce.Do(func() {
							netx.SetUDPTTL(c, 64)
							_, _ = c.WriteToUDP(punchPayload, raddr)
							if err := netx.WaitContext(ctxRound, 250*time.Millisecond); err != nil {
								return
							}
							_, _ = c.WriteToUDP(punchPayload, raddr)

							laddr := c.LocalAddr().(*net.UDPAddr)
							c.Close() // 提前关闭，方便主流程复用绑定该本地端口
							select {
							case gotHoleCh <- AddrPair{Local: laddr, Remote: raddr}:
							default:
							}
						})
						return
					}
				}(newConn)
				return true
			}
			return false
		}

		if p2pInfo.LocalNATType == "relay" && p2pInfo.RemoteNATType != "relay" && relayConn != nil {
			// 这里面让relayConn发包，是为了打通系统防火墙，使得relay发进来的包能进来。
			go func() {
				for {
					select {
					case <-ctxStopPunching.Done():
						return
					case <-ctxRound.Done():
						return
					default:
					}

					testUDPAddr, _ := net.ResolveUDPAddr("udp4", "127.0.0.1:65535")
					_, err := relayConn.WriteTo([]byte("\n"), testUDPAddr)
					if err != nil {
						return
					}
					if err := netx.WaitContext(ctxStopPunching, 2*time.Second); err != nil {
						return
					}
				}
			}()

			// relay是在公网，可直接接收punchPayload，不主动给对方NAT发包（避免触发对方NAT防火墙规则）
			p2pLogf(logWriter, "  Receiving punch packets from relay server...\n")
			return
		}

		if isClient {
			// 客户端：立即发 ping
		} else {
			// 服务端：2秒后发 ping
			if err := netx.WaitContext(ctxStopPunching, 2*time.Second); err != nil {
				return
			}
		}
		for i := 0; i < count; i++ {
			if i > 0 {
				if err := netx.WaitContext(ctxStopPunching, time.Second); err != nil {
					return
				}
			}
			select {
			case <-ctxStopPunching.Done():
				return
			case <-ctxRound.Done():
				return
			default:
				if i < 3 {
					//前面几次用普通方式打洞
					sendPing(i)
				} else {
					if isClient {
						if ttl < 64 {
							ttl += 1
						}
					}
					if randomSrcPort {
						sendRSPPing(udpRPPTimeout * time.Second)
					} else if randomDstPort {
						sendRDPPing()
						//大批量发的话，多等等，等回复，如果有回复立刻终止，否则持续大量，即使这批打洞成功，却被下批打爆NAT的映射表
						if err := netx.WaitContext(ctxStopPunching, time.Duration(udpRPPTimeout/2)*time.Second); err != nil {
							return
						}
					} else if p2pInfo.LocalNATType != "relay" && p2pInfo.RemoteNATType == "relay" {
						// relay模式下，前几个sendPing失败了，尝试换源端口
						sendPingOnNewPort(i)
					} else {
						sendPing(i)
					}
				}

			}
		}
	}()

	// 等待结果
	var errFin error
	var uconnBrandnew net.Conn
	select {
	case addrPair := <-gotHoleCh:
		if ctxErr := ctx.Err(); ctxErr != nil {
			errFin = ctxErr
			buconn.Close()
			break
		}
		if relayMode {
			p2pLogf(logWriter, "UDP relay connection established (RSP)!\n")
		} else {
			p2pLogf(logWriter, "P2P(UDP) connection established (RSP)!\n")
		}
		buconn.Close()
		if isSharedUDPConn {
			uconnBrandnew, err = newConnFromPacketConn(state.conn(), addrPair.Remote.String())
		} else {
			uconnBrandnew, err = CreateUDPConnFromAddr(addrPair.Local, addrPair.Remote, false)
		}
		if err != nil {
			errFin = fmt.Errorf("error binding UDP address: %v", err)
		} else {
			//这个新的socket立刻主动发包打通本机防火墙
			uconnBrandnew.Write(punchPayload)
		}
	case <-recvChan:
		if ctxErr := ctx.Err(); ctxErr != nil {
			errFin = ctxErr
			buconn.Close()
			break
		}
		if relayMode {
			p2pLogf(logWriter, "UDP relay connection established!\n")
		} else {
			p2pLogf(logWriter, "P2P(UDP) connection established!\n")
		}
		laddr := state.conn().LocalAddr()
		raddr := buconn.RemoteAddr()
		buconn.Close()
		if isSharedUDPConn {
			uconnBrandnew, err = newConnFromPacketConn(state.conn(), raddr.String())
		} else {
			uconnBrandnew, err = CreateUDPConnFromAddr(laddr, raddr, state.shouldForceRebind())
		}
		if err != nil {
			errFin = fmt.Errorf("error binding UDP address: %v", err)
		} else {
			//这个新的socket立刻主动发包打通本机防火墙
			uconnBrandnew.Write(punchPayload)
		}
	case errFin = <-errChan:
		buconn.Close()
	case <-ctxRound.Done():
		if ctxErr := ctx.Err(); ctxErr != nil {
			errFin = ctxErr
		} else {
			errFin = fmt.Errorf("timeout (%ds)", count)
		}
		buconn.Close()
	}
	cancel()
	stopPunching()
	if errFin == nil {
		var handOverErr error
		uconnBrandnew, handOverErr = handOverConn(ctx, uconnBrandnew)
		if handOverErr != nil {
			errFin = handOverErr
		}
	}
	if errFin != nil {
		return nil, false, relayMode, fmt.Errorf("P2P UDP hole punching failed: %w", errFin)
	}
	return uconnBrandnew, isClient, relayMode, nil
}

// newConnFromPacketConn 把 PacketConn 适配为定向 net.Conn（中继共享连接
// 复用既有适配层，不再嵌套包装）。
func newConnFromPacketConn(uconn net.PacketConn, raddr string) (*netx.ConnFromPacketConn, error) {
	//uconn如果已经是ConnFromPacketConn，修改配置后复用，不再嵌套
	if rpconn, ok := uconn.(*RelayPacketConn); ok {
		if conn, ok := rpconn.PacketConn.(*netx.ConnFromPacketConn); ok {
			err := conn.Config(false, raddr)
			if err != nil {
				return nil, err
			}
			return conn, nil
		}
	}

	return netx.NewConnFromPacketConn(uconn, false, raddr)
}

// CreateUDPConnFromAddr 以指定本地/远端地址建立定向 UDP 连接；
// forcelyBind 时以"仅绑端口 + reuseport 拨号"重建（原 IP 可能已被占用）。
func CreateUDPConnFromAddr(laddr, raddr net.Addr, forcelyBind bool) (net.Conn, error) {
	// 类型断言：必须是 *net.UDPAddr
	la, ok1 := laddr.(*net.UDPAddr)
	ra, ok2 := raddr.(*net.UDPAddr)
	if !ok1 || !ok2 {
		return nil, fmt.Errorf("both laddr and raddr must be *net.UDPAddr, got %T and %T", laddr, raddr)
	}

	if forcelyBind {
		//不能用laddr带IP的去Dial，因为可能地址被占用了，这里不指定IP
		localAddr, _ := net.ResolveUDPAddr("udp", net.JoinHostPort("", fmt.Sprintf("%d", la.Port)))
		d := &net.Dialer{
			LocalAddr: localAddr,
			Control:   netx.ControlUDP,
		}
		return d.Dial("udp", ra.String())
	}

	// 使用 net.DialUDP 绑定本地地址并连接远程地址
	conn, err := net.DialUDP("udp", la, ra)
	if err != nil {
		return nil, fmt.Errorf("DialUDP failed: %w", err)
	}
	return conn, nil
}

// Mqtt_P2P_Round_Sync 在信令信道上同步一次打洞回合（C#/S# 互换），
// 确保两端在同一候选、同一节奏上开打。
func Mqtt_P2P_Round_Sync(ctx context.Context, sessionUid string, sessCtx *P2PSessionContext, isClient bool, round int, timeout time.Duration, logWriter io.Writer) error {
	var msgSend string
	var msgNeed string
	if isClient {
		msgSend = fmt.Sprintf("C%d", round)
		msgNeed = fmt.Sprintf("S%d", round)
	} else {
		msgSend = fmt.Sprintf("S%d", round)
		msgNeed = fmt.Sprintf("C%d", round)
	}
	filter := func(msg string) (bool, error) {
		return msg == msgNeed, nil
	}

	p2pLogf(logWriter, "    Exchanging sync message for P2P round %d ...\n", round)
	if sessCtx == nil || sessCtx.Signal == nil {
		return fmt.Errorf("missing MQTT signal session")
	}
	msgRecv, _, err := MQTT_SecureExchangeWithSession(
		ctx, sessCtx.Signal, EXMODE_mutual, msgSend, "gonc-exchange-sync", sessionUid, timeout, filter)
	if err != nil {
		return fmt.Errorf("failed to exchange sync message: %v", err)
	}

	if string(msgRecv) != msgNeed {
		return fmt.Errorf("expected message '%s', but got '%s'", msgNeed, msgRecv)
	}
	return nil
}

// tcpActiveDialDelay 服务端侧主动拨号前的延迟：非客户端且非同网/探测
// 场景等 2 秒，让客户端侧的洞先形成。
func tcpActiveDialDelay(isClient, inSameLAN, lanProbeOnly bool) time.Duration {
	if isClient || inSameLAN || lanProbeOnly {
		return 0
	}
	return 2 * time.Second
}

// tcpUnsynchronizedSameLANRetryInterval 同网未同步场景的直连重试间隔。
const tcpUnsynchronizedSameLANRetryInterval = 250 * time.Millisecond

// tcpTraversalErrorGracePeriod 拨号侧终态错误的上报宽限期（给已完成打洞
// ACK、尚未提交的 accept 连接赢得竞速的机会）。
const tcpTraversalErrorGracePeriod = time.Second

// reportTraversalError 经宽限期后上报穿透错误（宽限期内上下文取消则放弃）。
func reportTraversalError(ctx context.Context, errCh chan<- error, err error, grace time.Duration) {
	if err == nil {
		return
	}
	if grace > 0 {
		timer := time.NewTimer(grace)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
	}
	select {
	case errCh <- err:
	case <-ctx.Done():
	}
}

// tcpPunchAckSelector 保证一次打洞只确认一条连接（双向 ACK 的单选闸）。
type tcpPunchAckSelector struct {
	mu       sync.Mutex
	selected bool
}

// trySelect 争取唯一确认资格；confirm 非 nil 时先通过确认写再占用资格。
func (s *tcpPunchAckSelector) trySelect(confirm func() error) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.selected {
		return false, nil
	}
	if confirm != nil {
		if err := confirm(); err != nil {
			return false, err
		}
	}
	s.selected = true
	return true, nil
}

// tcpPunchAckWriteError 归一确认写的短写错误（确认必须完整写出）。
func tcpPunchAckWriteError(written, expected int, writeErr error) error {
	if written == expected {
		return nil
	}
	if writeErr != nil {
		return writeErr
	}
	return io.ErrShortWrite
}

// tcpValidateThenHandshake 先验证对端身份再执行双向确认握手。
func tcpValidateThenHandshake(validate, handshake func() error) error {
	if err := validate(); err != nil {
		return err
	}
	return handshake()
}

// tcpTraversalTimeout 单次 TCP 尝试的总超时（LAN 探测与首回合同网更短）。
func tcpTraversalTimeout(round int, inSameLAN, lanProbeOnly bool) time.Duration {
	if lanProbeOnly {
		return 5 * time.Second
	}
	if round == 0 && inSameLAN {
		return 8 * time.Second
	}
	return 25 * time.Second
}

// Auto_P2P_TCP_NAT_Traversal 单候选的 TCP 打洞执行器：本端监听 + 按策略
// 并发拨号（直连 / 随机目的端口 RDP / 随机源端口 RSP / LAN 探测），多条
// 打通的连接经 punch-ACK 双向握手单选出唯一一条，其余关闭。
//
// 上游: Easy_P2P_MPWithOptions 主循环
// 下游: planTCPAttempt（策略）→ syncPunchRound → tcpPunchAckSelector ·
//
//	netx.WriteFullWithContext/ReadFullWithContext → handOverConn
//
// 不变量: 非 LAN 场景端口整体 +100 以避开 STUN 会话残留的洞；仅一个
//
//	punchAckSelector 胜者能提交 connChan；提交成功即取消全部在途尝试
func Auto_P2P_TCP_NAT_Traversal(ctx context.Context, network, sessionUid string, p2pInfo *P2PAddressInfo, sessCtx *P2PSessionContext, round int, logWriter io.Writer) (net.Conn, bool, error) {
	var err error
	const (
		MaxWorkers = 800 // 控制并发量，避免过多文件描述符
	)

	p2pLogf(logWriter, "=== Trying P2P Connection ===\n")
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	settings := SessionSettingsFromContext(ctx)

	isClient := SelectRole(p2pInfo, sessCtx)
	plan := planTCPAttempt(p2pInfo, isClient, round)
	route := plan.Route
	remoteAddr := route.RemoteAddr
	inSameLAN := route.InSameLAN
	lanProbeEnabled := plan.LANProbeEnabled
	activeDialDelay := plan.ActiveDialDelay
	unsynchronizedSameLAN := plan.UnsynchronizedSameLAN
	randomSrcPort, randomDstPort := plan.Ports.RandomSrc, plan.Ports.RandomDst
	sameNAT, similarLAN := route.SameNAT, route.SimilarLAN

	// 解析本端与对端地址
	localAddr, err := net.ResolveTCPAddr(network, p2pInfo.LocalLAN)
	if err != nil {
		return nil, false, fmt.Errorf("failed to resolve local address: %v", err)
	}
	origLocalPort := localAddr.Port
	localNatAddr, err := net.ResolveTCPAddr(network, p2pInfo.LocalNAT)
	if err != nil {
		return nil, false, fmt.Errorf("failed to resolve local address: %v", err)
	}

	remoteLANAddr, err := net.ResolveTCPAddr(network, p2pInfo.RemoteLAN)
	if err != nil {
		return nil, false, fmt.Errorf("failed to resolve remote address: %v", err)
	}
	remoteIP, remotePortStr, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return nil, false, fmt.Errorf("invalid remote address: %v", err)
	}

	remotePortInt, err := strconv.Atoi(remotePortStr)
	if err != nil {
		return nil, false, fmt.Errorf("invalid remote port: %v", err)
	}

	//这是对方通过STUN服务器获取的NAT端口，记下来后面避开使用，可能会因为STUN服务器断开连接（FIN、RST）导致用该洞的其他P2P连接中断（RST）。
	origRemotePortInt := remotePortInt

	if !inSameLAN {
		if p2pInfo.LocalNATType != "easy" && p2pInfo.RemoteNATType != "easy" {
			// [修改] LANProbeOnly 模式下跳过此检查
			if !lanProbeEnabled {
				return nil, false, fmt.Errorf("NAT type need at least one easy NAT for TCP hole punching")
			}
		}
		//换本地端口，因为之前这个端口连接过stun服务器，可能不久后会被STUN服务器关闭（FIN或RST）都可能影响在这个洞建立的其他会话。
		//p2p两端彼此约定增加100
		localAddr.Port = incPort(localAddr.Port, 100)
		p2pInfo.LocalLAN = localAddr.String()

		localNatAddr.Port = incPort(localNatAddr.Port, 100)
		p2pInfo.LocalNAT = localNatAddr.String()

		remoteLANAddr.Port = incPort(remoteLANAddr.Port, 100)
		p2pInfo.RemoteLAN = remoteLANAddr.String()
		remotePortInt = incPort(remotePortInt, 100)
		remoteAddr = net.JoinHostPort(remoteIP, strconv.Itoa(remotePortInt))
		p2pInfo.RemoteNAT = remoteAddr
	}

	timeoutMax := plan.TimeoutMax
	timeoutPerconn := int(plan.PerConnTimeout.Seconds())
	// 建立尝试上下文与结果通道
	parentCtx := ctx
	attemptCtx, cancelAttempts := context.WithCancel(parentCtx)
	defer cancelAttempts()
	type ConnWithTag struct {
		Conn net.Conn
		Tag  string
	}
	connChan := make(chan ConnWithTag)
	errChan := make(chan error, 1)
	reportErr := func(err error) {
		// Accept 与拨号并发进行：拨号侧的终态错误可能与"已完成打洞 ACK、
		// 尚未提交 connChan"的 accept 连接竞速。给每个 TCP 穿透一个短的、
		// 可取消的宽限期，让成功的提交赢得这场竞速。
		reportTraversalError(attemptCtx, errChan, err, tcpTraversalErrorGracePeriod)
	}
	punchAckPayload := []byte(deriveKeyForPayload(sessionUid, false))
	var punchAckSelector tcpPunchAckSelector
	var commitOnce sync.Once

	// 启动监听
	lc := net.ListenConfig{Control: netx.ControlTCP}
	listener, err := lc.Listen(attemptCtx, network, localAddr.String())
	if err != nil {
		return nil, false, fmt.Errorf("failed to listen: %v", err)
	}
	defer listener.Close()
	//端口监听准备好了，开始P2P

	if err := syncPunchRound(attemptCtx, sessionUid, sessCtx, isClient, round, logWriter); err != nil {
		return nil, false, err
	}

	// 打印连接详情
	p2pInfoPrint(logWriter, p2pInfo)
	// LAN 探测状态随详情显示
	if lanProbeEnabled {
		if p2pInfo.LANProbeOnly {
			p2pLogf(logWriter, "  - %-14s: enabled (LAN probe only mode)\n", "LAN Probe")
		} else {
			p2pLogf(logWriter, "  - %-14s: enabled\n", "LAN Probe")
		}
	}
	p2pLogf(logWriter, "  - %-14s: %s (reason: %s)\n", "Best Route", remoteAddr, route.Reason)
	if isClient {
		p2pLogf(logWriter, "  - %-14s: connect start immediately\n", "Active Mode")
	} else if activeDialDelay == 0 {
		p2pLogf(logWriter, "  - %-14s: connect start immediately\n", "Passive Mode")
	} else {
		p2pLogf(logWriter, "  - %-14s: connect start after %s\n", "Passive Mode", activeDialDelay)
	}

	tryCommit := func(conn net.Conn, tag string) bool {
		committed := false
		commitOnce.Do(func() {
			select {
			case connChan <- ConnWithTag{Conn: conn, Tag: tag}:
				committed = true
				cancelAttempts()
			case <-attemptCtx.Done():
			}
		})

		<-attemptCtx.Done()

		if !committed {
			_ = conn.Close()
		}
		return committed
	}

	//打洞有时候有多个连接都打洞成功了，通过doHandshake实现双向确认，共同选择同一条连接，其他关闭
	doHandshake := func(conn net.Conn, isClient bool, tag string) error {
		const (
			handshakeTimeout      = 5 * time.Second
			handshakePollInterval = 250 * time.Millisecond
		)
		buf := make([]byte, len(punchAckPayload))
		if isClient {
			//所有C主动发送Ack
			_, writeErr := netx.WriteFullWithContext(attemptCtx, conn, punchAckPayload, handshakeTimeout, handshakePollInterval)
			if writeErr != nil {
				return fmt.Errorf("connection(%s) failed to write: %w", tag, writeErr)
			}

			//然后进入等待S回复ACK。
			n, readErr := netx.ReadFullWithContext(attemptCtx, conn, buf, handshakeTimeout, handshakePollInterval)

			if readErr != nil {
				return fmt.Errorf("connection(%s) failed to read: %w", tag, readErr)
			}
			if !bytes.Equal(buf[:n], punchAckPayload) {
				return fmt.Errorf("connection(%s) got invalid punchAckPayload", tag)
			}

			// 正常来说，只有一个S会回复；只允许一个收到回复的C成功。
			selected, _ := punchAckSelector.trySelect(nil)
			if !selected {
				return fmt.Errorf("connection(%s) not selected", tag)
			}
		} else {
			// S端尝试接收C, 然后从收到ACK的连接里只挑选一个回复ACK。确保只有一个C收到ACK，其他C都会关闭连接。
			n, readErr := netx.ReadFullWithContext(attemptCtx, conn, buf, handshakeTimeout, handshakePollInterval)
			if readErr != nil {
				return fmt.Errorf("connection(%s) failed to read: %w", tag, readErr)
			}
			if !bytes.Equal(buf[:n], punchAckPayload) {
				return fmt.Errorf("connection(%s) got invalid punchAckPayload", tag)
			}

			selected, selectErr := punchAckSelector.trySelect(func() error {
				written, writeErr := netx.WriteFullWithContext(attemptCtx, conn, punchAckPayload, handshakeTimeout, handshakePollInterval)
				if confirmErr := tcpPunchAckWriteError(written, len(punchAckPayload), writeErr); confirmErr != nil {
					return fmt.Errorf("connection(%s) failed to write: %w", tag, confirmErr)
				}
				return nil
			})
			if selectErr != nil {
				return selectErr
			}
			if !selected {
				return fmt.Errorf("connection(%s) not selected", tag)
			}
		}

		return nil
	}

	// accept 循环：接连接、验对端身份、参与握手
	doAccept := func() {
		deadline := time.Now().Add(timeoutMax)
		listener.(*net.TCPListener).SetDeadline(deadline)
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				if attemptCtx.Err() != nil {
					return
				}
				if netErr, ok := acceptErr.(net.Error); ok && netErr.Timeout() {
					return
				}
				reportErr(acceptErr)
				return
			}

			candidateErr := tcpValidateThenHandshake(
				func() error {
					peerIP, _, splitErr := net.SplitHostPort(conn.RemoteAddr().String())
					if splitErr != nil {
						return splitErr
					}
					remoteLANIP := extractIP(p2pInfo.RemoteLAN)
					if peerIP == remoteIP ||
						(sameNAT && similarLAN && IsSameLAN(peerIP, remoteIP)) ||
						(sameNAT && remoteLANIP != "" && peerIP == remoteLANIP) ||
						(lanProbeEnabled && (peerIP == remoteLANIP || IsSameLAN(peerIP, localAddr.IP.String()))) {
						return nil
					}
					return fmt.Errorf("unexpected peer connection from %s", peerIP)
				},
				func() error {
					return doHandshake(conn, isClient, "accept")
				},
			)
			if candidateErr == nil {
				tryCommit(conn, "accept")
				return
			}

			conn.Close()
			if inSameLAN {
				continue
			}
			reportErr(candidateErr)
			return
		}
	}

	// 并发拨号
	doPunching := func() {
		if activeDialDelay > 0 {
			if err := netx.WaitContext(attemptCtx, activeDialDelay); err != nil {
				return
			}
		}

		// 工作池限制并发量
		var wg sync.WaitGroup
		workerChan := make(chan struct{}, MaxWorkers) // 并发信号量

		// 单连接尝试：拨号 → 握手 → 争取提交
		tryConnect := func(targetAddr string, localAddr *net.TCPAddr, reuseaddr bool, timeout_sec int, isClient bool, tag string) bool {
			defer wg.Done()
			<-workerChan // 归还 worker 槽位

			select {
			case <-attemptCtx.Done():
				return false
			default:
				dialer := &net.Dialer{
					Timeout: time.Duration(timeout_sec) * time.Second,
				}
				if localAddr != nil {
					dialer.LocalAddr = localAddr
					if reuseaddr {
						dialer.Control = netx.ControlTCP
					}
				}

				conn, err := dialer.DialContext(attemptCtx, network, targetAddr)
				if err != nil {
					return false
				}
				err = doHandshake(conn, isClient, tag)
				if err != nil {
					conn.Close()
					return false
				}

				if tryCommit(conn, tag) {
					return true
				}
			}
			return false
		}

		// [新增] === LAN 直连探测 ===
		if lanProbeEnabled {
			select {
			case <-attemptCtx.Done():
				return
			default:
			}
			remoteLANAddr := p2pInfo.RemoteLAN
			p2pLogf(logWriter, "  ↑ LAN probe: trying direct connect to peer LAN address %s ...\n", remoteLANAddr)
			workerChan <- struct{}{} // 占用 worker 槽位
			wg.Add(1)
			go func() {
				success := tryConnect(remoteLANAddr, localAddr, true, 3, isClient, "lan-probe")
				if success {
					p2pLogf(logWriter, "  ✓ LAN probe: direct LAN connection succeeded!\n")
				}
			}()

			if p2pInfo.LANProbeOnly {
				// LANProbeOnly 模式：只等 LAN 探测结果，不做公网打洞
				wg.Wait()
				select {
				case <-attemptCtx.Done():
					return
				default:
				}
				reportErr(fmt.Errorf("LAN probe failed, no other punching method available"))
				return
			}
		}

		//相同子网的，以及easy对easy的，就尝试一下直接连接
		triedDirectDial := false
		if inSameLAN || (p2pInfo.LocalNATType == "easy" && p2pInfo.RemoteNATType == "easy") {
			p2pLogf(logWriter, "  ↑ Trying direct dial to peer...\n")
			for {
				select {
				case <-attemptCtx.Done():
					return
				case workerChan <- struct{}{}: // 占用 worker 槽位
				}
				wg.Add(1)
				if tryConnect(remoteAddr, localAddr, true, timeoutPerconn, isClient, "dial") {
					return
				}
				triedDirectDial = true
				if !unsynchronizedSameLAN {
					break
				}
				if err := netx.WaitContext(attemptCtx, tcpUnsynchronizedSameLANRetryInterval); err != nil {
					return
				}
			}
			if !inSameLAN {
				if isClient {
					//easy - easy 失败，可能对方的洞口没开是不可以先碰的
					if err := netx.WaitContext(attemptCtx, 3*time.Second); err != nil {
						return
					}
					randomDstPort = true
				} else {
					randomSrcPort = true
				}
			}
		}

		for i := 0; i < 3 && (randomDstPort || randomSrcPort); i++ {
			select {
			case <-attemptCtx.Done():
				return
			default:
			}

			// Try random destination ports if needed
			if randomDstPort {
				randDstPorts := generateRandomPorts(settings.PunchingRandomPortCount)
				p2pLogf(logWriter, "  ↑ Trying %d Random Destination Ports concurrently...\n", len(randDstPorts))
				for _, port := range randDstPorts {
					if port == origRemotePortInt {
						//避开原来与STUN通讯的端口
						continue
					}
					select {
					case <-attemptCtx.Done():
						return
					case workerChan <- struct{}{}: // 占用 worker 槽位
						wg.Add(1)
						targetAddr := net.JoinHostPort(remoteIP, strconv.Itoa(port))
						go tryConnect(targetAddr, localAddr, true, timeoutPerconn, isClient, "RDP")
					}
				}
			}

			// Try random source ports if needed
			if randomSrcPort {
				randSrcPorts := generateRandomPorts(settings.PunchingRandomPortCount)
				p2pLogf(logWriter, "  ↑ Trying %d Random Source Ports concurrently...\n", settings.PunchingRandomPortCount)
				for _, port := range randSrcPorts {
					if port == origLocalPort {
						//避开原来与STUN通讯的端口
						continue
					}
					newLocalAddr := &net.TCPAddr{
						IP:   append([]byte(nil), localAddr.IP...),
						Port: port,
						Zone: localAddr.Zone,
					}

					select {
					case <-attemptCtx.Done():
						return
					case workerChan <- struct{}{}: // 占用 worker 槽位
						if !triedDirectDial {
							//第一个连接EASY目标可以稍等一下，万一对方没NAT没防火墙，是可以直接成功了，就不用并发打洞
							triedDirectDial = true
							wg.Add(1)
							done := make(chan struct{})
							go func() {
								defer close(done)
								tryConnect(remoteAddr, newLocalAddr, false, timeoutPerconn, isClient, "dial")
							}()
							select {
							case <-done:
								// tryConnect 提前完成了，不等待了
							case <-attemptCtx.Done():
								return
							case <-time.After(1500 * time.Millisecond):
								// 超时了，还没结束，那我们继续
							}
						} else {
							wg.Add(1)
							go tryConnect(remoteAddr, newLocalAddr, false, timeoutPerconn, isClient, "RSP")
						}
					}
				}
			}

			// 等待全部 worker 完成
			wg.Wait()
		}
		select {
		case <-attemptCtx.Done():
			return
		default:
		}
		reportErr(fmt.Errorf("all connection attempts failed"))
	}

	go doAccept()
	go doPunching()

	// 等待结果
	timer := time.NewTimer(timeoutMax)
	defer timer.Stop()
	select {
	case connInfo := <-connChan:
		cancelAttempts()
		conn, err := handOverConn(parentCtx, connInfo.Conn)
		if err != nil {
			return nil, false, err
		}
		connType := connInfo.Tag // 获取连接类型描述
		p2pLogf(logWriter, "P2P(TCP) connection established (%s)!\n", connType)
		return conn, isClient, nil
	case errCh := <-errChan:
		if err := parentCtx.Err(); err != nil {
			return nil, false, err
		}
		return nil, false, fmt.Errorf("P2P TCP hole punching failed: %w", errCh)
	case <-parentCtx.Done():
		return nil, false, parentCtx.Err()
	case <-timer.C:
		return nil, false, fmt.Errorf("P2P TCP hole punching failed: Timeout")
	}
}

// MqttWait 是 MqttWaitSession 的便捷形态（信令会话延后 5 秒自动关闭）。
func MqttWait(ctx context.Context, sessionUid, localIP string, timeout time.Duration, logWriter io.Writer) (string, error) {
	tid, signal, err := MqttWaitSession(ctx, sessionUid, localIP, timeout, logWriter)
	if signal != nil {
		go func() {
			time.Sleep(5 * time.Second)
			signal.Close()
		}()
	}
	return tid, err
}

// MqttWaitSession 会合等待形态：在 wait 主题上等对端的 SYN@salt 并回复
// ACK@salt；返回对端 salt（后续单对 topic 的原料）与保持打开的信令会话。
func MqttWaitSession(ctx context.Context, sessionUid, localIP string, timeout time.Duration, logWriter io.Writer) (string, SignalingSession, error) {
	uid := deriveKeyForTopic("mqtt-topic-gonc-wait", sessionUid)
	topicSalt := "nat-exchange-wait/" + uid
	topic := topicFromSaltAndSessionUid(ctx, topicSalt, sessionUid)
	clientID := MQTT_GenerateClientID(TopicDesc_Signal, sessionUid, 0)
	logger := termout.NewLog(logWriter, "[MQTT] ", log.LstdFlags|log.Lmsgprefix)
	settings := SessionSettingsFromContext(ctx)
	logger.Printf("Waiting for event on topic: %s across %d servers\n", topic, len(settings.MQTTBrokerServers))

	signal, err := NewMQTTSignalSession(ctx, clientID, localIP, logWriter)
	if err != nil {
		return "", nil, err
	}

	expectMsgPrefix := "SYN@"
	filterSYN := func(data string) (bool, error) {
		if !strings.HasPrefix(data, expectMsgPrefix) {
			return false, nil
		}
		return true, nil
	}

	recvData, srvIndex, err := MQTT_SecureExchangeWithSession(ctx, signal, EXMODE_waitOnly, "", topicSalt, sessionUid, timeout, filterSYN)
	if err != nil {
		signal.Close()
		return "", nil, err
	}
	brokerServer, _, _ := ParseMQTTServerV3(settings.MQTTBrokerServers[srvIndex])
	logger.Printf("Received event: %s, (via %s)\n", string(recvData), brokerServer)
	if !strings.HasPrefix(recvData, "SYN@") {
		signal.Close()
		return "", nil, fmt.Errorf("not the expected message")
	}
	tid := strings.TrimPrefix(recvData, "SYN@")
	msgACK := "ACK@" + tid

	logger.Printf("Publishing ACK for message(%s) on topic: %s across %d servers\n", recvData, topic, len(settings.MQTTBrokerServers))
	_, err = mqttSecurePublishWithSession(ctx, signal, msgACK, topicSalt, sessionUid, 15*time.Second, srvIndex)
	if err != nil {
		signal.Close()
		return "", nil, err
	}

	return tid, signal, err
}

// HelloPayload 是会合时随 salt 附带的双段载荷：控制键值对（cs 密码套件、
// mux/lan 能力协商）与应用段（App::Param）。
type HelloPayload struct {
	Control []string // 控制段，"key=value" 列表
	App     string   // 应用段名
	Param   string   // 应用段参数
}

// String 序列化为 ";k=v;…|App::Param" 形态（无内容时返回空串）。
func (h HelloPayload) String() string {
	a := h.AppString()
	if len(h.Control) == 0 && len(a) == 0 {
		return ""
	}
	c := ""
	if len(h.Control) != 0 {
		c = ";" + strings.Join(h.Control, ";")
	}
	if len(a) == 0 {
		return c
	} else {
		return c + "|" + a
	}
}

// CtrlString 只输出控制段（";" 连接，无前导分号）。
func (h HelloPayload) CtrlString() string {
	if len(h.Control) == 0 {
		return ""
	} else {
		return strings.Join(h.Control, ";")
	}
}

// AppString 只输出应用段（App::Param 形态）。
func (h HelloPayload) AppString() string {
	if h.App == "" {
		return ""
	}
	return h.App + "::" + h.Param
}

// SetControlValue 追加一个控制键值对。
func (h *HelloPayload) SetControlValue(key, val string) {
	h.Control = append(h.Control, key+"="+val)
}

// GetControlValue 取控制键值（键名大小写不敏感）。
func (h HelloPayload) GetControlValue(key string) (string, bool) {
	key = strings.ToLower(key)

	for _, c := range h.Control {
		kv := strings.SplitN(c, "=", 2)
		if len(kv) != 2 {
			continue
		}
		if strings.ToLower(kv[0]) == key {
			return kv[1], true
		}
	}
	return "", false
}

// HelloPayloadFromString 解析 wait 端收到的 salt 串：首段是真正的
// topicSalt，其后 ";k=v" 为控制段，"|" 后为应用段。
func HelloPayloadFromString(topicSalt string) HelloPayload {
	var hp HelloPayload

	if topicSalt == "" {
		return hp
	}

	// 拆 Control | App
	parts := strings.SplitN(topicSalt, "|", 2)
	if len(parts) != 2 && len(parts) != 1 {
		return hp
	}

	controlPart := parts[0]
	appPart := ""
	if len(parts) == 2 {
		appPart = parts[1]
	}

	// 解析 Control：以 ; 开头，按 ; 分割
	ctrls := strings.Split(controlPart, ";")
	for i, c := range ctrls {
		// skip first item which is the real topicSalt
		if i >= 1 && c != "" {
			hp.Control = append(hp.Control, c)
		}
	}

	// 解析 App::Param
	if appPart != "" {
		ap := strings.SplitN(appPart, "::", 2)
		hp.App = ap[0]
		if len(ap) == 2 {
			hp.Param = ap[1]
		}
	}

	return hp
}

// ParseMQTTHelloPayload 拆出 hello 串的控制段、应用段与应用名前缀。
func ParseMQTTHelloPayload(topicSalt string) (control, app, prefix string) {
	parts := strings.SplitN(topicSalt, "|", 2)
	if len(parts) != 2 {
		return
	}

	control = parts[0]
	app = parts[1]

	if p := strings.SplitN(app, "::", 2); len(p) == 2 {
		prefix = p[0]
	}
	return
}

// MQTTHello 是 MQTTHelloSession 的便捷形态（信令会话延后 5 秒自动关闭）。
func MQTTHello(ctx context.Context, sessionUid, localIP string, helloPayload HelloPayload, timeout time.Duration, logWriter io.Writer) (string, error) {
	tid, signal, err := MQTTHelloSession(ctx, sessionUid, localIP, helloPayload, timeout, logWriter)
	if signal != nil {
		go func() {
			time.Sleep(5 * time.Second)
			signal.Close()
		}()
	}
	return tid, err
}

// MQTTHelloSession 会合发起形态：生成随机 salt 附带 hello 载荷，在 wait
// 主题发布 SYN@salt 并等待 ACK@salt；返回 salt 与保持打开的信令会话。
func MQTTHelloSession(ctx context.Context, sessionUid, localIP string, helloPayload HelloPayload, timeout time.Duration, logWriter io.Writer) (string, SignalingSession, error) {
	uid := deriveKeyForTopic("mqtt-topic-gonc-wait", sessionUid)
	topicSalt := "nat-exchange-wait/" + uid
	topic := topicFromSaltAndSessionUid(ctx, topicSalt, sessionUid)
	clientID := MQTT_GenerateClientID(TopicDesc_Signal, sessionUid, 0)
	logger := termout.NewLog(logWriter, "[MQTT] ", log.LstdFlags|log.Lmsgprefix)
	settings := SessionSettingsFromContext(ctx)
	logger.Printf("Pushing Hello to topic %s across %d servers\n", topic, len(settings.MQTTBrokerServers))

	signal, err := NewMQTTSignalSession(ctx, clientID, localIP, logWriter)
	if err != nil {
		return "", nil, err
	}

	tid, err := secure.GenerateSecureRandomString(10)
	if err != nil {
		signal.Close()
		return "", nil, fmt.Errorf("generate salt failed: %v", err)
	}
	tid += helloPayload.String()
	msgSYN := "SYN@" + tid
	msgACK := "ACK@" + tid

	filterACK := func(data string) (bool, error) {
		if !strings.HasPrefix(data, "ACK@") {
			return false, nil
		}
		return true, nil
	}

	recvData, srvIndex, err := MQTT_SecureExchangeWithSession(ctx, signal, EXMODE_mutual, msgSYN, topicSalt, sessionUid, timeout, filterACK)
	if err != nil {
		signal.Close()
		return "", nil, err
	}
	if recvData != msgACK {
		signal.Close()
		return "", nil, fmt.Errorf("not the expected message")
	}

	brokerServer, _, _ := ParseMQTTServerV3(settings.MQTTBrokerServers[srvIndex])
	logger.Printf("Hello operation completed (via %s). tid: %s\n", brokerServer, tid)
	return tid, signal, nil
}

// getNetworkPriority 网络协议的排序优先级（越大越优先，TCP 优先于 UDP）。
func getNetworkPriority(network string) int {
	switch network {
	case "tcp6":
		return 4
	case "tcp4":
		return 3
	case "udp6":
		return 2
	case "udp4":
		return 1
	default:
		return 0 // 未知网络类型优先级最低
	}
}

// getNATTypePriority NAT 类型的排序优先级（easy > hard > symm > relay）。
func getNATTypePriority(natType string) int {
	switch natType {
	case "easy":
		return 4
	case "hard":
		return 3
	case "symm":
		return 2
	case "relay":
		return 1
	default:
		return 0 // 未知 NAT 类型优先级最低
	}
}

// SortP2PAddressInfos 返回按优先级排序的候选副本（不动原切片）：先按
// 网络协议、再按双方 NAT 类型组合分，最后以方向无关的地址序兜底，
// 确保两端收敛到同一顺序。
func SortP2PAddressInfos(addrs []*P2PAddressInfo) []*P2PAddressInfo {
	// 排序副本，避免改动调用方的原切片
	sortedAddrs := make([]*P2PAddressInfo, len(addrs))
	copy(sortedAddrs, addrs)

	sort.Slice(sortedAddrs, func(i, j int) bool {
		a := sortedAddrs[i]
		b := sortedAddrs[j]

		// nil 指针优先级最低
		if a == nil {
			return false
		}
		if b == nil {
			return true
		}

		// 1. 主要排序：网络类型优先级
		netPriorityA := getNetworkPriority(a.Network)
		netPriorityB := getNetworkPriority(b.Network)

		if netPriorityA != netPriorityB {
			return netPriorityA > netPriorityB // 优先级高的在前
		}

		// 2. 次要排序：双方 NAT 类型的组合分
		localNATPriorityA := getNATTypePriority(a.LocalNATType)
		remoteNATPriorityA := getNATTypePriority(a.RemoteNATType)
		combinedNATPriorityA := localNATPriorityA + remoteNATPriorityA

		localNATPriorityB := getNATTypePriority(b.LocalNATType)
		remoteNATPriorityB := getNATTypePriority(b.RemoteNATType)
		combinedNATPriorityB := localNATPriorityB + remoteNATPriorityB

		if combinedNATPriorityA != combinedNATPriorityB {
			return combinedNATPriorityA > combinedNATPriorityB // 组合分数高的在前
		}

		// 3. 确定性 tiebreaker：方向无关的地址排序，两端算出同一顺序
		addrA1, addrA2 := a.LocalNAT+"|"+a.LocalLAN, a.RemoteNAT+"|"+a.RemoteLAN
		if addrA1 > addrA2 {
			addrA1, addrA2 = addrA2, addrA1
		}
		addrB1, addrB2 := b.LocalNAT+"|"+b.LocalLAN, b.RemoteNAT+"|"+b.RemoteLAN
		if addrB1 > addrB2 {
			addrB1, addrB2 = addrB2, addrB1
		}
		if addrA1 != addrB1 {
			return addrA1 < addrB1
		}
		return addrA2 < addrB2
	})

	return sortedAddrs
}

// incPort 端口加法，越过 65535 回卷到 1024 起。
func incPort(port, add int) int {
	if port+add > 65535 {
		return 1024 + (port+add)%65535
	}
	return port + add
}

// ParseMQTTServerV3 解析 broker 规格：返回 paho 可用的 broker URL 与
// 拆出的查询参数集（_host/_port/_scheme 注入查询集，原查询串剥离）。
func ParseMQTTServerV3(input string) (string, url.Values, error) {
	safeParams := make(url.Values)
	u, err := url.Parse(input)
	if err != nil {
		return input, safeParams, err
	}

	q := u.Query()
	q.Set("_host", u.Hostname())
	q.Set("_port", u.Port())
	q.Set("_scheme", u.Scheme)
	// 构造 paho 能理解的 broker
	u.RawQuery = ""
	return u.String(), q, nil
}
