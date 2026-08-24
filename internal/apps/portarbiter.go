package apps

// 端口仲裁深模块：链路隧道（linkagent）本地监听端口的跨会话预占裁决。
// 协议处理器只问仲裁（Acquire/release），不内联操作注册表——抢占规则
// （Legacy 不可踢、指纹匹配才可踢、踢后 1 秒退避）与指纹生成全部收在
// 本文件。

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"time"
)

// portArbiter 裁决本地监听端口的跨会话预占。仲裁表是唯一的故意全局量
// （裁决必须跨会话可见），其余会话状态一律收进每会话配置。
type portArbiter struct {
	entries sync.Map // bindKey → *portOwner
}

// portOwner 是登记项：端口持有者指纹与其监听句柄（抢占时以关闭
// Listener 的方式驱逐旧会话）。
type portOwner struct {
	OwnerID  string       // 客户端指纹（空 = Legacy 持有者）
	Listener net.Listener // 监听句柄
}

// portRegistry 全进程唯一的端口仲裁器。
var portRegistry = &portArbiter{}

// errPortPreemptDenied 端口抢占被拒（Legacy 持有或指纹不匹配）。
var errPortPreemptDenied = errors.New("port preemption denied")

// normalizeBindKey 补齐 bindKey 的端口形态（缺 ":" 按通配口处理）。
func normalizeBindKey(bindKey string) string {
	if !strings.Contains(bindKey, ":") {
		return ":" + bindKey
	}
	return bindKey
}

// Acquire 仲裁并占用本地监听端口：先按指纹裁决能否踢掉现任持有者
// （Legacy 持有者不可被踢；新请求指纹与持有者匹配才允许抢占——关闭旧
// 监听强制旧会话退出、1 秒退避），通过后调用 bind 建立监听并登记，
// 返回监听句柄与释放函数（会话退出时调用，仅当持有者仍是自己时注销，
// 防僵尸条目）。
func (a *portArbiter) Acquire(bindKey, ownerID string, bind func() (net.Listener, error), logger *log.Logger) (net.Listener, func(), error) {
	bindKey = normalizeBindKey(bindKey)
	if val, loaded := a.entries.Load(bindKey); loaded {
		old := val.(*portOwner)

		canPreempt := false
		if old.OwnerID == "" {
			// 情况 A: 旧持有者是 Legacy 版（无指纹）——不可被踢，
			// 必须等其自行断开。
			if logger != nil {
				logger.Printf("[mux] Port %s is held by Legacy client. Preemption DENIED.", bindKey)
			}
		} else if ownerID != "" && ownerID == old.OwnerID {
			// 情况 B: 两侧指纹都在且相等——允许抢占。
			if logger != nil {
				logger.Printf("[mux] Port %s owner match (%s). Allowing preemption.", bindKey, ownerID)
			}
			canPreempt = true
		} else {
			// 指纹不匹配，或新请求没带指纹。
			if logger != nil {
				logger.Printf("[mux] Port %s locked by %s. Rejecting %s.", bindKey, old.OwnerID, ownerID)
			}
		}

		if !canPreempt {
			return nil, nil, errPortPreemptDenied
		}

		if logger != nil {
			logger.Printf("[mux] Preempting port %s...", bindKey)
		}
		if old.Listener != nil {
			old.Listener.Close() // 这会强制旧 Session 退出
		}
		a.entries.Delete(bindKey)
		time.Sleep(1 * time.Second)
	}

	ln, err := bind()
	if err != nil {
		return nil, nil, err
	}
	entry := &portOwner{OwnerID: ownerID, Listener: ln}
	a.entries.Store(bindKey, entry)
	release := func() {
		if v, ok := a.entries.Load(bindKey); ok && v.(*portOwner) == entry {
			a.entries.Delete(bindKey)
		}
	}
	return ln, release, nil
}

// generateNetworkFingerprint 生成纯网络特征指纹（无 Hostname/Username），
// 作为抢占裁决的持有者标识。
func generateNetworkFingerprint(localAddr string) string {
	// 1. 获取出口网卡特征 (MAC 或 接口名)
	netIdentity := getOutboundInterfaceIdentity(localAddr)

	// 2. 生成 SHA256 哈希 (仅依赖网络身份)
	// 加一个固定的盐值 (Salt) 防止彩虹表，虽然这里没传密码，但好习惯
	raw := fmt.Sprintf("mux_salt_v1|%s", netIdentity)
	hash := sha256.Sum256([]byte(raw))

	// 返回前 16 位 Hex
	return fmt.Sprintf("%x", hash)[:16]
}

// getOutboundInterfaceIdentity 获取出口网卡的唯一标识 (MAC 或 Name+Index)。
func getOutboundInterfaceIdentity(localAddr string) string {
	localIP, _, err := net.SplitHostPort(localAddr)
	if err != nil {
		return getFallbackIdentity("")
	}

	ifaces, _ := net.Interfaces()
	for _, iface := range ifaces {
		addrs, _ := iface.Addrs()
		for _, addr := range addrs {
			var ip net.IP
			switch v := addr.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}

			if ip.String() == localIP {
				// 优先返回 MAC
				if len(iface.HardwareAddr) > 0 {
					return fmt.Sprintf("%s|%s|a", localIP, iface.HardwareAddr.String())
				}
				// VPN/Tun 接口无 MAC，返回 "Name"
				return fmt.Sprintf("%s|%s|b", localIP, iface.Name)
			}
		}
	}
	return getFallbackIdentity(localIP)
}

// getFallbackIdentity 兜底方案。
func getFallbackIdentity(localIP string) string {
	ifaces, _ := net.Interfaces()
	for _, i := range ifaces {
		if i.Flags&net.FlagLoopback == 0 && len(i.HardwareAddr) > 0 {
			return fmt.Sprintf("%s|%s|c", localIP, i.HardwareAddr.String())
		}
	}
	if len(ifaces) > 0 {
		return fmt.Sprintf("%s|%s|d", localIP, ifaces[0].Name)
	}
	return fmt.Sprintf("%s||e", localIP)
}
